# Chapter 7: TCP/IP, Sockets & the Receive Path

> *"TCP is not a protocol for moving bytes. It is a protocol for agreeing,
> byte by byte, on what has been received - and the receive path is where
> that agreement is enforced, at line rate, in softirq context."*

Chapters 5-6 put eBPF on the packet path. This chapter puts the *protocol*
under a microscope: what the kernel actually does with a TCP segment from
the moment GRO hands it over until `recvfrom` returns your bytes. This is
the layer where sockets, conntrack, timers, retransmits, and backpressure
live - and it is the layer eBPF observes through kprobes and tracepoints
and modifies through sockmap (Chapter 8) and cgroup hooks (Chapter 9). A
systems engineer who cannot trace a segment through this path is debugging
blind.

## 7.1 The Socket: The Kernel's File of the Network

A socket is a pair of queues - receive and send - wrapped in state, owned
by a file descriptor, and created by the `socket()` syscall. The receive
path of Chapter 1 ends here: the stack queues the incoming data into the
socket's receive buffer (`sk_rcvbuf`), and your `recvfrom` copies it out.
The crucial fact for everything that follows: **the socket is where the
kernel's protocol processing meets the process's syscalls**, and every
eBPF program that touches sockets - sockmap, socket filters, cgroup hooks -
is attached at this meeting point.

A TCP socket's state machine matters less for this book than its *queues*:
`sk_receive_queue` (data waiting for `recv`), `sk_write_queue` (data
waiting for the network), and the out-of-order queue. The receive queue is
an `sk_buff_head`, and the queue discipline is the lock discipline: the
socket lock protects it, and the softirq that delivers the segment takes
that lock. Contention on the socket lock - one flow per socket, one CPU per
flow via RSS - is why TCP throughput is fundamentally single-queue per
socket, and why sockmap's redirection (Chapter 8) is such a big deal: it
moves the socket-level decision into the kernel without touching the queue.

## 7.2 The Receive Path, From GRO to recvfrom

![The TCP receive path: GRO merge, IP/netfilter, TCP processing, socket queue, syscall copy - and where kprobes and tracepoints observe it](../../assets/ch07_tcp_receive_path.svg)

Follow one segment through the path of Chapter 1, now with protocol detail:

1. **GRO** (Chapter 1) merges back-to-back segments of one flow into a
   larger `skb`. The TCP layer usually sees *runs*, not segments.
2. **Protocol dispatch** routes the `skb` by ethertype to the IP layer;
   netfilter hooks fire (`PREROUTING`, conntrack, `INPUT`). Conntrack
   creates or updates the connection entry - the table Cilium replaces
   with BPF maps in Chapter 11.
3. **TCP processing** (`tcp_v4_rcv`) looks up the socket by the 4-tuple
   (`src ip, src port, dst ip, dst port`) in the per-netns listen/established
   hash tables. The segment is validated: sequence numbers, checksum,
   window. **ACKs are handled immediately** - the receive window slides,
   timers are updated - and then the data is queued.
4. **The socket queue**: the data lands in `sk_receive_queue`, and if a
   process is blocked in `recvfrom`, it is woken. The kernel copies the
   data out under the socket lock and releases the `skb`.
5. **Your syscall**: `recvfrom` returns; the bytes are in your buffer. The
   default path cost - from NIC to your buffer - is the 2-10 us of
   Chapter 1.

The two things eBPF observes here are **function entry points** (kprobes)
and **tracepoints** - kernel-instrumented points with stable, documented
argument blocks. The most useful for network debugging: `tcp:tcp_rcv_space_adjust` (receive buffer behaviour), `tcp:tcp_retransmit_skb` (the
retransmit event, i.e. the network is losing), `sock:inet_sock_set_state`
(every socket state transition - the backbone of Cilium's Hubble flow
logging), and `skb:kfree_skb` (every dropped packet, with the drop reason).

## 7.3 A Tracing Program: Watching Retransmits with Aya

```rust
// code/ch07_tcp_receive_path/kernel/src/main.rs
// Observe the receive path: count TCP retransmits per destination with a
// tracepoint program, and stream a summary event for every retransmit.
#![no_std]
#![no_main]

use aya_bpf::{
    macros::{map, tracepoint},
    maps::{HashMap, RingBuf},
    programs::TracePointContext,
};

// Per-destination retransmit counter, keyed by dst ip (host byte order).
#[map]
static RETRANS: HashMap<u32, u32> = HashMap::with_max_entries(4096, 0);

// One event per retransmit, shipped to userspace through the ring.
#[repr(C)]
pub struct RetransEvent {
    pub dst_ip: u32,
    pub saddr: u32,
    pub daddr: u32,
    pub ts: u64,
}
#[map]
static EVENTS: RingBuf = RingBuf::with_max_entries(4096, 0);

// tcp:tcp_retransmit_skb fires on every retransmission, in softirq
// context, with a stable argument block: (sk, skb).
#[tracepoint]
pub fn tcp_retransmit_skb(ctx: TracePointContext) -> i32 {
    // Read the socket pointer (arg 0) and the skb pointer (arg 1) from
    // the tracepoint block; both are 8-byte pointers at the start.
    let sk: u64 = unsafe { ctx.read_at(0)? };
    let _skb: u64 = unsafe { ctx.read_at(8)? };

    // Extract the destination address from struct sock. In real code
    // this uses aya_bpf::bindings::sock with CO-RE relocations
    // (Chapter 2); the shape - reading fields at known offsets - is
    // what matters for the model.
    let dst_ip = unsafe { sk_daddr(&sk) };

    // Count retransmits per destination, then emit one event.
    let mut n = RETRANS.get(&dst_ip).copied().unwrap_or(0);
    n += 1;
    let _ = RETRANS.insert(&dst_ip, &mut n, 0);

    if let Ok(entry) = EVENTS.reserve::<RetransEvent>(0) {
        unsafe {
            entry.write(RetransEvent {
                dst_ip,
                saddr: 0, // simplified; the capstone fills the full tuple
                daddr: dst_ip,
                ts: aya_bpf::helpers::bpf_ktime_get_ns(),
            });
        }
        entry.submit(0);
    }
    0
}

// struct sock stores the destination address in its common (c) fields;
// the offset is a kernel-version-dependent detail that CO-RE resolves.
// Simplified here to keep the program readable.
#[inline(always)]
unsafe fn sk_daddr(sk: &u64) -> u32 {
    let p = *sk as *const u8;
    u32::from_be(*(p.add(32) as *const u32))
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
```

This is the *observability* face of eBPF: the program does not change the
path, it reports on it. The retransmit event is the signal that the
network is losing packets - the single most important metric for any
TCP-dependent system, and the reason Cilium's Hubble and every serious
network observability stack are built on exactly these tracepoints.

## 7.4 GRO, GSO and the Segment Illusion

Chapter 1 introduced GRO/GSO as a cost optimisation; here is the protocol
consequence. Because GRO merges segments before TCP sees them, the TCP
layer's receive window accounting and ACK generation work on *merged*
runs; because GSO re-segments on transmit, the wire sees standard MTU
frames again. The practical rule for eBPF writers: **an `skb` at tc ingress
may represent several wire segments**, so per-segment assumptions (one
ACK per skb, one header per skb) are wrong. Read the lengths and count
segments from the headers, never assume.

## 7.5 Backpressure: What Happens When You Are Slow

The receive path has a built-in negotiation between the stack and your
process, and it is the last piece of the model. If your process does not
read fast enough, the socket's receive buffer fills; the stack stops
accepting data for that socket (the window closes, the sender throttles)
and eventually drops. **This is not a failure; it is the protocol working.**
TCP is a flow-control protocol; the receive buffer *is* the flow-control
mechanism. When you see `recvfrom` latency climbing, the question is never
"why is the kernel slow" but "where is the queue filling" - and the answer
is either your process's read loop, the socket buffer size, or the NIC
queue of Chapter 1. eBPF sees all three: the socket queues via sockmap
(Chapter 8), the cgroup's socket usage via cgroup hooks (Chapter 9), and
the NIC queues via XDP/tc counters.

## Summary

- A socket is **two queues plus state, owned by an fd** - the meeting
  point of kernel protocol processing and process syscalls.
- The receive path is **GRO -> IP/netfilter/conntrack -> TCP lookup and
  queue -> socket lock -> syscall copy**, and eBPF observes each stage
  through tracepoints (`tcp_retransmit_skb`, `inet_sock_set_state`,
  `kfree_skb`).
- **kprobes/tracepoints** are the observability hooks: they report, they
  do not modify - and they are what Hubble and every serious network
  observability stack are built on.
- **GRO merges segments; GSO re-segments.** An `skb` is not a segment;
  read lengths from headers, never assume.
- Backpressure is **the protocol working**: the receive buffer is the
  flow-control mechanism, and slow readers throttle the sender by design.

**Next:** Chapter 8 changes the path instead of reporting on it - sockmap
and SK_MSG, eBPF's in-kernel socket redirect, the mechanism behind
Cilium's service mesh.
