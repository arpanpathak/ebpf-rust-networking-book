# Chapter 9: cgroup eBPF - Socket Filtering & Resource Control

> *"The cgroup is where the kernel learns which process is which. Put an
> eBPF program there and it learns which *group* is which - and can govern
> every socket they open, connect, or use."*

Sockmap (Chapter 8) governs sockets one connection at a time. This chapter
governs them *by the container*: the **cgroup hooks**, attached to a
cgroup (v2, in modern kernels) and running on every socket operation made
by any process in that group. Socket filters that see every packet of every
socket in the group; connect/accept hooks that can rewrite addresses before
the connection exists; sockopt hooks that police `setsockopt`; and the
cgroup bandwidth controller that rate-limits the group's traffic. This is
the hook family that makes per-pod network policy possible - and the last
piece of the socket-layer story before Part IV turns to Kubernetes, where
all of it is applied.

## 9.1 The cgroup: The Kernel's Grouping Primitive

A **cgroup** (control group) is the kernel's mechanism for grouping
processes and governing them as a unit: CPU shares, memory limits, and -
since cgroup v2 and BPF - network behaviour. Every process belongs to
exactly one cgroup in the hierarchy; in Kubernetes, the container runtime
places each pod in its own cgroup (that is how `kubectl` knows what to
kill, and how the OOM killer knows what to blame). For eBPF, the cgroup is
a **scope**: attach a program to the cgroup's socket hooks and it runs for
*every socket created or used by any process in that group*.

The attachment mechanism is the same link-based one as everything else
(Chapter 3): the userspace side opens the cgroup by path (`/sys/fs/cgroup/...`),
attaches the program with a *type* (`BPF_CGROUP_INET_INGRESS`, etc.), and
the kernel invokes the program at the matching socket operation.

## 9.2 The Hook Family, By Socket Lifecycle

![The cgroup hooks along a socket's life: connect, accept, filter on ingress/egress, sockopt, and the bandwidth controller around the whole group](../../assets/ch09_cgroup_hooks.svg)

A socket lives through stages, and cgroup eBPF has a hook at almost every
stage:

| Hook (Aya type) | Runs when | Sees | Use case |
| --- | --- | --- | --- |
| `CgroupSkb` (ingress/egress) | packet received/sent by a socket in the group | the packet's skb | per-group packet filtering (the pod-level policy hook) |
| `CgroupSockAddr` (bind/connect) | `bind()` / `connect()` on a group socket | the address being bound/connected to | rewriting destinations, blocking by address |
| `CgroupSock` (post_create) | socket created by a group process | the new socket | group-wide limits, tagging |
| `CgroupSockopt` | `getsockopt` / `setsockopt` | the option being read or written | policing socket configuration |
| `CgroupSysctl` | sysctl read/write | the knob | kernel-parameter policy |

For this book's purposes - and for Cilium's - the two that matter most are
`CgroupSkb` (the per-group packet filter, which is how pod network policy
is enforced on the socket layer) and `CgroupSockAddr` (which is how
Cilium's socket-level load balancing rewrites service addresses at
`connect()` time).

## 9.3 CgroupSkb: The Group's Packet Filter

The `CgroupSkb` program is the cgroup analogue of the socket filter of
Chapter 6, but at group scope: one program, every packet of every socket
in the group, ingress and egress. The verdict is the familiar one - return
`1` to allow, `0` to drop - and the program receives the packet plus the
socket's identity through the context.

```rust
// code/ch09_cgroup_hooks/kernel/src/main.rs
// Pod-level egress filtering, cgroup style: allow only connections to a
// policy table; count and report everything else. The kernel side of a
// per-pod network policy engine.
#![no_std]
#![no_main]

use aya_bpf::{
    macros::{map, cgroup_skb},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::CgroupSkbContext,
};

// The policy: key = (dst ip) and the value says allow (1) or deny (0).
#[map]
static POLICY: HashMap<u32, u8> = HashMap::with_max_entries(1024, 0);

// Counters: per-interface index, per-CPU, so the hot path never contends.
#[map]
static PKTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(8, 0);

// One event per denied packet, shipped to the control plane.
#[repr(C)]
pub struct DenyEvent { pub dst_ip: u32, pub proto: u8, pub ts: u64 }
#[map]
static DENIES: RingBuf = RingBuf::with_max_entries(2048, 0);

// BPF_F_INGRESS-like direction comes from the attach type, not the
// program; this program handles egress (a send on a group socket).
#[cgroup_skb]
pub fn egress_filter(ctx: CgroupSkbContext) -> i32 {
    // Bounds check first, as always: eth header + IPv4 header.
    let data = match ctx.data() { Some(d) => d, None => return 1 };
    let end = ctx.data_end();
    const ETH_IP: usize = 14 + 20;
    if data + ETH_IP > end {
        return 1; // truncated: allow, the stack will handle it
    }

    // Protocol byte and dst ip from the IPv4 header.
    let proto = unsafe { *((data as *const u8).add(14 + 9)) };
    let dst_ip = u32::from_be(unsafe { *((data as *const u8).add(14 + 16) as *const u32) });

    // Count everything, then apply policy.
    if let Some(slot) = PKTS.get_ptr_mut(0) {
        unsafe { *slot += 1 };
    }

    match POLICY.get(&dst_ip) {
        Some(1) => 1,                 // allowlisted destination
        Some(_) => {
            // Denied: emit an event and drop.
            if let Ok(entry) = DENIES.reserve::<DenyEvent>(0) {
                unsafe {
                    entry.write(DenyEvent {
                        dst_ip,
                        proto,
                        ts: aya_bpf::helpers::bpf_ktime_get_ns(),
                    });
                }
                entry.submit(0);
            }
            0 // drop
        }
        None => 1,                    // fail-open: not in policy, allow
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
```

The design choices are the book's standing rules applied at group scope:
bounds-checked parsing, per-CPU counters on the hot path, the ring buffer
for events, and **fail-open policy** (a missing entry allows, never blocks).
The one new idea is the *scope*: the same program, attached to a pod's
cgroup, governs every socket that pod owns - which is exactly the semantic
Kubernetes network policy needs (Chapter 12 shows Cilium's implementation).

## 9.4 CgroupSockAddr: Rewriting Connections at connect()

The `CgroupSockAddr` hook runs inside `connect()` (and `bind()`), *before*
the connection exists, and it can rewrite the address the kernel will use.
This is how socket-level load balancing works: the program sees
"connecting to service 10.96.0.10:80" and rewrites it to "connecting to
backend 10.1.2.3:8080" - the kernel then opens the real connection, and no
packet-level NAT or proxy is needed at all. The rewrites are recorded in a
map so that replies and subsequent packets can be correlated.

The difference from the tc/NAT approach (Chapter 6) is fundamental:
**packet-level NAT rewrites packets that already exist; socket-level
redirection rewrites the connection before it exists.** The former runs on
the data path and must see both directions; the latter runs once, at
connect, and the kernel's own socket plumbing does the rest. Cilium uses
both - `CgroupSockAddr` for new connections, packet-level eBPF for the
rest - and Part IV returns to the split.

## 9.5 Bandwidth: The Group as a Rate-Limited Entity

The final cgroup capability in this book is **bandwidth control**: eBPF
programs attached to the cgroup that implement token-bucket shaping for
the group's traffic, and the kernel's `max`/`high` rate limits exposed
through the cgroup filesystem. The token bucket is the classic shape - a
bucket that refills at the configured rate, drains per packet, and drops
(egress) or delays packets when empty - implemented in a BPF program with a
per-cgroup map for the bucket state. The design lesson is the one that
repeats through this book: the *state* (tokens, timestamps) lives in maps,
the *decision* (allow/delay/drop) is per-packet, and the *policy* (rates)
comes from userspace.

## 9.6 Attaching to a Pod: The Kubernetes Connection

In Kubernetes, each pod's processes live in a cgroup, so the attach is: find
the pod's cgroup path (via the container runtime or `/sys/fs/cgroup`),
attach the program with the right type, and the program now governs that
pod. Aya's `CgroupSkb` and friends attach to an open cgroup fd; the
userspace side resolves the path, attaches, and fills the policy maps:

```rust
// code/ch09_cgroup_hooks/userspace/src/main.rs
// Attach the egress filter to a pod's cgroup and fill its policy.
use aya::programs::CgroupSkb;
use aya::Ebpf;
use std::error::Error;
use std::fs::File;

fn main() -> Result<(), Box<dyn Error>> {
    // The pod's cgroup, e.g. the one kind or containerd created for it.
    let cgroup_path = std::env::args().nth(1)
        .unwrap_or_else(|| "/sys/fs/cgroup/kubepods/pod-demo".into());
    let cgroup = File::open(&cgroup_path)?;

    let mut ebpf = Ebpf::load(include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel"))?;
    let prog: &mut CgroupSkb = ebpf.program_mut("egress_filter")?.try_into()?;
    prog.load()?;
    // Attach for egress. The same program object can attach to ingress
    // with a second link - direction is an attach-time property.
    prog.attach(cgroup.try_clone()?, aya::programs::CgroupSkbAttachType::Egress)?;
    println!("egress filter attached to {cgroup_path}");

    // Policy: allow 10.0.0.0/24-ish by explicit entries; fail-open for
    // everything else (the kernel side's None arm).
    let mut policy: aya::maps::HashMap<_, u32, u8> = ebpf.map_mut("POLICY")?.try_into()?;
    policy.insert(0x0a000001, 1, 0)?; // 10.0.0.1 allowed
    println!("policy: 10.0.0.1 allowed, everything else passes (fail-open)");
    Ok(())
}
```

That is the complete per-pod data path: the cgroup scopes the program, the
map carries the policy, the ring reports the denials. Chapter 12 shows
Cilium scaling this from one pod to a whole cluster - but the primitive is
exactly the one you just attached.

## Summary

- **cgroups are the kernel's grouping primitive** and the scope for a
  family of socket hooks: one program governs every socket of every
  process in the group.
- The hooks map to the socket lifecycle: `CgroupSkb` filters packets,
  `CgroupSockAddr` rewrites connects, `CgroupSockopt` polices options.
- `CgroupSkb` is the **per-group packet filter**: bounds-checked parse,
  policy map, per-CPU counters, ring events, fail-open.
- `CgroupSockAddr` **rewrites the connection before it exists** - the
  socket-level LB mechanism, distinct from packet-level NAT.
- Bandwidth control is a **token bucket in BPF maps**, with rates from
  userspace.
- Attaching to a pod is **attaching to its cgroup**: the primitive behind
  per-pod network policy, ready to be scaled by Part IV.

**Next:** Part IV steps out of the single host and into the cluster -
Chapter 10 is the Kubernetes networking model: CNI, kube-proxy, and the
service abstraction eBPF was built to replace.
