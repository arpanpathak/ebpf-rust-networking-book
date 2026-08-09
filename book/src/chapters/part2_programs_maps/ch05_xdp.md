# Chapter 5: XDP - eBPF at Line Rate

> *"XDP does not see packets. It sees bytes that used to be packets, before
> the kernel spent any time on them - and that is exactly its power."*

The XDP hook is where eBPF earns its reputation. Attached at the very front
of the receive path - in the driver's poll context, *before* an `skb` is
allocated, before GRO, before netfilter, before anything that costs money -
an XDP program sees the raw DMA'd frame and must decide its fate in the
per-packet budget of Chapter 1. Drop, pass, transmit back out the same
interface, or redirect to another interface, another CPU, or an AF_XDP
socket. This chapter is the practical XDP reference: the program, the
actions, the packet-parsing discipline, and the Aya attach path.

## 5.1 Where XDP Runs and What It Sees

Recall the path of Chapter 1: the NIC DMAs a frame into the ring; the
driver's NAPI poll loop wakes; normally the driver builds an `skb` and hands
it to the stack. **XDP runs in that poll loop, on the raw frame**, before
the `skb` exists. The program receives a context with two pointers - `data`
and `data_end` - delimiting the frame in DMA memory, plus the receive
queue's index. Everything the program needs (MAC addresses, IP headers,
ports) it must parse itself from those bytes, with the bounds discipline of
Chapter 2: every read checked against `data_end`.

Three properties follow:

1. **No allocation.** The frame is in memory the NIC filled; the program
   neither allocates nor frees. This is why an XDP drop can cost ~100 ns
   while the same drop in the stack costs thousands.
2. **No stack, no protocol state.** There is no `skb`, no routing decision,
   no conntrack entry, no socket. XDP is *pre-protocol*. If your decision
   needs connection state, either build it in maps yourself or use a later
   hook.
3. **The driver must support it.** XDP attaches to a driver's native path
   (`native` mode). Generic XDP exists as a fallback that runs in the
   stack, and offloaded XDP runs in the NIC's firmware; for performance you
   want native, and `ethtool -L` tells you whether your NIC and driver
   support it.

## 5.2 The Actions: A Decision, Not a Filter

![The XDP hook: driver poll context, the five actions, and where each leads - drop, pass, tx, redirect, aborted](../../assets/ch05_xdp.svg)

An XDP program returns one of five actions, and the action is the whole
output of the program:

| Action | Value | Meaning |
| --- | --- | --- |
| `XDP_ABORTED` | 0 | error: trace and drop |
| `XDP_DROP` | 1 | discard in the driver; nothing more happens |
| `XDP_TX` | 3 | transmit back out the *same* interface |
| `XDP_PASS` | 2 | hand the frame to the normal stack path |
| `XDP_REDIRECT` | 4 | send to another interface, CPU, or AF_XDP socket |

The framing that matters: **XDP is a decision point, not a packet filter.**
`DROP` is the DDoS use case (drop bad traffic at the NIC, before it costs
anything). `REDIRECT` is the load-balancing use case (steer a packet to a
backend interface without the stack touching it) and the AF_XDP use case
(hand the frame to a userspace poller, zero-copy). `PASS` is the honest
fallback: "I looked, I do not want to deal with this packet - let the stack
have it."

```rust
// code/ch05_xdp/kernel/src/main.rs
// The canonical XDP program shape: parse the frame with checked bounds,
// decide, return an action. This is the skeleton every later XDP program
// in the book (Chapters 11, 16) extends.
#![no_std]
#![no_main]

use aya_bpf::{
    macros::{map, xdp},
    maps::HashMap,
    programs::XdpContext,
};
use aya_bpf::bindings::xdp_action::*;
use core::mem;

// A backend table: keyed by (dst port), the value says where to send.
#[repr(C)]
pub struct Backend {
    pub ifindex: u32,     // redirect target interface
    pub cpu: u32,         // redirect target CPU (for XDP_REDIRECT)
}
#[map]
static BACKENDS: HashMap<u16, Backend> = HashMap::with_max_entries(64, 0);

// Ethernet and IPv4 headers, as C-layout structs (aya_bpf::bindings).
// The kernel side parses the frame through these, mirroring the manual
// walk of Chapter 1.
#[inline(always)]
fn eth_proto(ctx: &XdpContext) -> Result<u16, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    // Bounds check FIRST, exactly as the verifier demands: we may read
    // the ethertype only if 14 bytes are available.
    if start + mem::size_of::<aya_bpf::bindings::ethhdr>() > end {
        return Err(());
    }
    let eth = unsafe { &*(start as *const aya_bpf::bindings::ethhdr) };
    Ok(u16::from_be(eth.h_proto)) // ethertype is big-endian on the wire
}

#[xdp]
pub fn backend_lb(ctx: XdpContext) -> u32 {
    // Only handle IPv4 (ethertype 0x0800); everything else passes.
    let proto = match eth_proto(&ctx) {
        Ok(p) => p,
        Err(_) => return XDP_PASS,
    };
    if proto != 0x0800 {
        return XDP_PASS;
    }

    // Parse the IPv4 header to reach the transport header. With no
    // options (IHL = 5), the TCP/UDP port starts at offset 14 + 20 = 34.
    // The bounds check covers both headers at once.
    let start = ctx.data();
    let end = ctx.data_end();
    const IP_HDR_OFF: usize = 14;
    const TCP_HDR_OFF: usize = IP_HDR_OFF + 20;
    if start + TCP_HDR_OFF + 2 > end {
        return XDP_PASS; // truncated: not ours to judge, let the stack see it
    }

    // dst port is bytes 2-3 of the TCP header (big-endian).
    let dst_port = u16::from_be(unsafe { *(start as *const u8).add(TCP_HDR_OFF + 2) as u16 });

    // Look up the backend. Hash lookup can fail (Chapter 4): no entry
    // means "not a service we know" - pass it on.
    match BACKENDS.get(&dst_port) {
        Some(be) => unsafe {
            // XDP_REDIRECT to the target interface. The helper returns
            // the action to return from the program.
            aya_bpf::helpers::bpf_redirect(be.ifindex as u32, 0)
        },
        None => XDP_PASS,
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
```

Read the program as a conversation with the verifier. Every parse step
begins with a bounds check; every lookup handles the NULL case; every
branch that cannot decide returns `XDP_PASS` rather than dropping a packet
that might be legitimate. This *fail-open* discipline - pass when unsure -
is what separates a network program from a network accident.

## 5.3 The Bounds Discipline: data, data_end, and the Verifier

The single most common verifier rejection in XDP programming is the one
shown in Chapter 2: reading past `data_end`. The rule is absolute: **every
packet access must be provably within `[data, data_end]`**. In practice
that means the program structure is fixed:

```
check: start + offset + size <= data_end      -> then read
```

Aya's `XdpContext` exposes `data()` and `data_end()`, and the pattern above
- compute the needed extent, compare, then dereference - is the pattern the
verifier accepts. Two subtleties that bite:

- **Helper calls can invalidate packet pointers.** After a call that may
  reallocate or grow the frame (e.g. `bpf_xdp_adjust_head`), the old
  `data` pointer is no longer usable and must be recomputed. Aya's types
  enforce this: the context's data pointers are only valid until such a
  call, and the compiler (like the verifier) complains if you hold them
  across one.
- **Do not parse twice what you can parse once.** Each bounds check costs
  a comparison; a frame with three headers wants three checks, not nine.
  Parse the headers in order, carrying the offset forward - the pattern
  the capstone uses.

## 5.4 AF_XDP: The Zero-Copy Path to Userspace

XDP's most powerful redirect target is **AF_XDP**: a socket type that gives
userspace zero-copy access to the frames XDP redirects to it. The
architecture is the rings of Chapter 1 done twice: the NIC's RX ring, and
a set of *UMEM* rings (fill, rx, tx, completion) shared between kernel and
userspace. An XDP program does `XDP_REDIRECT` into an AF_XDP socket's rx
ring; userspace reads frames directly from the UMEM without a copy, and
recycles buffers through the fill ring.

AF_XDP is the escape hatch that keeps XDP honest: when your packet
processing outgrows what the verifier's instruction budget allows, or when
you need userspace libraries for parsing (TLS, HTTP/2, your own L7), you do
not leave the kernel - you redirect *into userspace* and keep the zero-copy
path. This is exactly the architecture of modern high-performance proxies
and of Cilium's service mesh when L7 processing must happen (Chapter 12).

## 5.5 Attaching XDP from Aya

```rust
// code/ch05_xdp/userspace/src/main.rs
// Userspace side: load, attach to an interface, populate the backend
// table, and read the drop/pass counters.
use aya::{maps::HashMap, programs::Xdp, Ebpf};
use std::error::Error;

#[repr(C)]
pub struct Backend { pub ifindex: u32, pub cpu: u32 }

fn main() -> Result<(), Box<dyn Error>> {
    let iface = std::env::args().nth(1).unwrap_or_else(|| "eth0".into());

    let mut ebpf = Ebpf::load(include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel"))?;

    // Attach in native mode. XdpFlags::default() picks native; on drivers
    // without native support you would get an error naming the mode.
    let program: &mut Xdp = ebpf.program_mut("backend_lb")?.try_into()?;
    program.load()?;
    program.attach(&iface, aya::programs::XdpFlags::default())?;
    println!("XDP attached to {iface}");

    // Populate the backend table: port 8080 -> interface eth1, cpu 0.
    let mut backends: HashMap<_, u16, Backend> = ebpf.map_mut("BACKENDS")?.try_into()?;
    backends.insert(8080, Backend { ifindex: 2, cpu: 0 }, 0)?;
    println!("backend table: port 8080 -> ifindex 2");
    Ok(())
}
```

Note what is *not* in this program: no packet code. The control plane fills
maps; the data plane makes decisions. Keeping the two planes separate is
the Chapter 13 methodology in miniature - and it is why the capstone can
reconfigure a running data path by updating a map, not by reloading a
program.

## 5.6 XDP in Production: DDoS, LB, and the Security Story

XDP's production track record is the strongest argument for learning it:
Facebook's Katran (an XDP load balancer) and Cloudflare's DDoS mitigation
both drop or redirect tens of millions of packets per second on commodity
hardware - numbers the stack cannot touch because every packet the stack
sees has already paid for an `skb`. Katran in particular is the production
ancestor of the capstone's XDP load balancer: hash the flow tuple, look up
a backend in a map, `XDP_REDIRECT` to the backend's interface. The DDoS
story is even simpler: a `HASH` map of bad addresses, `XDP_DROP` on match,
fail-open otherwise. Both are *the same program shape* you just wrote -
parse, look up, act - at a scale that only the front-of-the-path hook can
reach.

## Summary

- XDP runs **in the driver's poll loop, on the raw DMA'd frame**, before
  `skb` allocation - no allocation, no stack, no protocol state.
- The output is one of **five actions**: `ABORTED`, `DROP`, `PASS`, `TX`,
  `REDIRECT`. It is a decision point, not a filter.
- **Bounds discipline is the whole game**: every read checked against
  `data_end`, helper calls invalidate packet pointers, parse-once.
- `REDIRECT` to **AF_XDP** gives userspace zero-copy access - the escape
  hatch for L7 processing beyond the verifier's budget.
- Attach from Aya is `XdpFlags::default()` on an interface; **control
  plane (maps) and data plane (program) stay separate**.
- Production XDP (Katran, Cloudflare) is the same shape you wrote, at
  tens of Mpps - the proof that the front-of-path hook is worth it.

**Next:** Chapter 6 crosses to the other side of the path - the traffic
control hooks that run after the stack has allocated the `skb`.
