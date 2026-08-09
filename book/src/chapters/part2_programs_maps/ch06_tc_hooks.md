# Chapter 6: Traffic Control & the Socket Filter Hooks

> *"XDP sees the packet before the kernel believes in it. tc sees the
> packet after the kernel has invested in it - and that investment buys you
> the whole protocol stack on both sides of the filter."*

Chapter 5 took the hook at the front door. This chapter takes the hooks
*between* the stack's halves: the **traffic control** (tc) layer, which
runs egress *after* the stack has produced an `skb` and ingress *before*
the stack consumes it, plus the classic **socket filter** hook where the
Berkeley Packet Filter was born. Where XDP is a pre-protocol decision
point, tc is a post-protocol inspection point: it sees `skb`s with routing,
conntrack and socket context - and it can modify, redirect, drop, or rate
them. This is the hook Cilium uses for most of its data path, and the hook
where the trade-offs between "as early as possible" and "as informed as
possible" become concrete.

## 6.1 The Two Worlds of Traffic Control

The tc subsystem predates eBPF by decades: it is the kernel's queueing and
shaping machinery (`tc qdisc`, `tc filter`). Its eBPF integration gave the
ancient `clsact` class a modern superpower: an eBPF program attached as a
**classifier** can decide a packet's fate *and* return an action the
kernel obeys. The modern attach point is the **`clsact` qdisc**, which
provides two hook points per interface:

- **ingress**: runs on receive, after GRO and the early driver path, on
  the way to protocol dispatch (Chapter 1's `netif_receive_skb`).
- **egress**: runs on transmit, after the stack has produced the `skb`
  (routing, socket, TCP segmentation decisions all made), before the
  driver's transmit path.

Each hook runs an ordered list of filters; a `clsact` eBPF classifier
returns `TC_ACT_OK` (accept), `TC_ACT_SHOT` (drop), `TC_ACT_REDIRECT`
(redirect), or a few rarer actions, and may *edit* the `skb` in place.

## 6.2 XDP vs tc: The Decision Table

Every networking eBPF design eventually asks: XDP or tc? The answer is a
table, not a preference:

| Dimension | XDP (Chapter 5) | tc |
| --- | --- | --- |
| Runs on | raw DMA frame, in the driver poll | `skb`, after GRO |
| Sees | headers only, hand-parsed | full `skb`: routing, sockets, conntrack |
| Can edit | headers via `adjust_head` | anything, with `bpf_skb_store_bytes` |
| Can redirect | interface, CPU, AF_XDP | interface, socket (sockmap), netdev |
| Cost per packet | ~100 ns drop, ~0.5-1 us redirect | ~1-5 us end to end |
| Needs | driver native support | any NIC (generic path) |
| Conntrack / L4-L7 | no | yes, through helpers |

The rule of thumb that the rest of the book uses: **drop as early as you
can justify; decide as late as you must.** If the decision is "is this
address on the ban list?" - XDP. If the decision is "does this connection
belong to this pod's policy?" - tc, because the socket and conntrack state
that makes the answer correct only exists there.

## 6.3 The tc Program in Aya

```rust
// code/ch06_tc_hooks/kernel/src/main.rs
// A tc ingress classifier: inspect the skb, enforce a per-connection
// allowlist stored in a hash map, and redirect accepted traffic into a
// sockmap (preview of Chapter 8).
#![no_std]
#![no_main]

use aya_bpf::{
    macros::{map, classifier},
    maps::HashMap,
    programs::SchedClassifierContext,
};
use aya_bpf::bindings::tc_actions::*;

// The allowlist: key = (dst ip, dst port) as one u64; value = action.
#[repr(C)]
pub struct Rule { pub action: u32 } // 1 = allow, 0 = drop

#[map]
static ALLOW: HashMap<u64, Rule> = HashMap::with_max_entries(1024, 0);

#[classifier]
pub fn ingress_check(ctx: SchedClassifierContext) -> i32 {
    // The skb context: unlike XDP we have protocol helpers, but we still
    // walk headers for the tuple. The cb (control block) area is 32
    // bytes of per-skb scratch we may use to pass data to the egress hook.
    let data = match ctx.data() { Some(d) => d, None => return TC_ACT_OK };
    let end = ctx.data_end();

    // Minimum Ethernet + IPv4 header before we can read the protocol.
    const ETH_IP: usize = 14 + 20;
    if data + ETH_IP > end {
        return TC_ACT_OK; // truncated; the stack will sort it out
    }

    // The IPv4 protocol byte at offset 14 + 9; only handle TCP (6) here.
    let proto = unsafe { *((data as *const u8).add(14 + 9)) };
    if proto != 6 {
        return TC_ACT_OK;
    }

    // Build the tuple key from dst ip (offset 14+16) and dst port
    // (offset 14+20+2 for TCP, no options). One composite key, as
    // Chapter 4 recommends for a fixed-shape table.
    let dst_ip = u32::from_be(unsafe { *((data as *const u8).add(14 + 16) as *const u32) });
    let dst_port = u16::from_be(unsafe { *((data as *const u8).add(14 + 20 + 2) as *const u16) });
    let key = ((dst_ip as u64) << 16) | dst_port as u64;

    match ALLOW.get(&key) {
        Some(rule) if rule.action == 1 => TC_ACT_OK,
        Some(_) => TC_ACT_SHOT,        // allowlist says drop
        None => TC_ACT_OK,             // fail-open: not in the list, pass
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
```

The program is the XDP shape of Chapter 5 with one crucial difference: it
runs on an `skb`, so everything the stack already did - GRO merging,
validation, routing - is behind it, and the socket-level helpers of later
chapters (redirect into a sockmap, edit the skb) are available to it. Note
also the *fail-open* choice in the last match arm: an allowlist whose table
is empty would otherwise block the entire interface. That decision - what
happens when the map is empty, stale, or half-written - is a control-plane
contract, and Chapter 14 tests exactly this case.

## 6.4 Attaching tc from Aya: The clsact Dance

tc attachment requires creating the `clsact` qdisc first; Aya wraps this
but the sequence is worth seeing once, because it is the most common attach
failure in the book:

```rust
// code/ch06_tc_hooks/userspace/src/main.rs
// Userspace side: create the clsact qdisc, attach the classifier to
// ingress, and fill the allowlist.
use aya::programs::{tc::SchedClassifierAttachMode, SchedClassifier};
use aya::Ebpf;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let iface = std::env::args().nth(1).unwrap_or_else(|| "eth0".into());

    // The clsact qdisc must exist before any eBPF classifier can attach.
    // This is a tc(8) operation; Aya exposes it as a helper on the
    // SchedClassifier program.
    let mut ebpf = Ebpf::load(include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel"))?;

    let program: &mut SchedClassifier = ebpf.program_mut("ingress_check")?.try_into()?;
    program.load()?;
    // Create clsact, then attach to ingress (egress uses the same call
    // with SchedClassifierAttachMode::Egress).
    program.attach(&iface, SchedClassifierAttachMode::Ingress)?;
    println!("tc ingress classifier attached to {iface}");

    // Fill the allowlist: allow 10.0.0.1:443.
    let mut allow: aya::maps::HashMap<_, u64, Rule> = ebpf.map_mut("ALLOW")?.try_into()?;
    let key = ((10u32 << 16) | 1) as u64 << 16 | 443u64; // 10.0.0.1:443
    allow.insert(key, Rule { action: 1 }, 0)?;
    println!("allowlist: 10.0.0.1:443 allowed");
    Ok(())
}
```

The `clsact` requirement is why tc eBPF demos always show a `tc qdisc add
dev eth0 clsact` step: the qdisc is the hook's *mount point*. If you forget
it, attach fails with a clear error; if you attach to a veth or a bond,
check that the underlying driver supports clsact on that device type.

## 6.5 Editing the skb: bpf_skb_store_bytes and the Verifier's Rules

Unlike XDP, a tc program can *modify* the packet: `bpf_skb_store_bytes`
writes into the `skb` with the kernel managing the buffer, and
`bpf_skb_change_proto` / `bpf_skb_adjust_room` grow or shrink it. This is
the machinery of NAT, encapsulation (VXLAN/Geneve), and policy rewriting.
The verifier's rules are the price: after a *change* helper, the old packet
pointers are invalid (Chapter 5's rule, applied to `skb`), and the checksum
helpers (`bpf_l4_csum_replace`) must be called in the right order. The
discipline is identical to XDP - recompute bounds after every mutation -
and the consequence of getting it wrong is a packet the kernel forwards
with a stale checksum, which is worse than dropping it.

Cilium's use of these helpers is the reference implementation to study:
the `bpf_lxc` program that implements pod policy edits and redirects is a
few hundred lines of exactly this shape - parse, lookup policy in maps,
edit if needed, return the action. Chapter 11 walks it.

## 6.6 The Socket Filter: Where BPF Was Born

The oldest BPF hook is the **socket filter**: a program attached to a
socket that runs on every packet *queued to that socket*, and whose return
value decides how many bytes of the packet the socket sees (return `0` to
drop it, return the header length to peek, return the full length to
accept). This is the direct descendant of the original 1992 Berkeley Packet
Filter of `tcpdump`: the filter language that grew into eBPF. In Aya it is
the `SockFilter` program type, attached per socket.

Its role today is modest but real: cheap per-socket filtering (drop
traffic before userspace sees it), traffic accounting, and the cgroup
variant (Chapter 9) that filters *every* socket in a cgroup at once. The
important lesson is historical: the socket filter is where the *idea* of
running a small, verified program inside the kernel's data path was proven
safe enough to generalise into everything else in this book. When someone
asks "why does the kernel trust eBPF?", the honest answer begins "because
it has been running packet filters since 1992."

## Summary

- **tc is the post-stack hook**: ingress before protocol dispatch, egress
  after the stack has produced the `skb`, attached via the `clsact`
  qdisc.
- The XDP-vs-tc table: **drop early, decide late**. XDP is pre-protocol
  and cheap; tc sees routing, sockets and conntrack and can edit packets.
- The tc program is the XDP shape **plus skb editing**: `bpf_skb_store_bytes`
  and friends, with pointer invalidation and checksum rules as the price.
- The `clsact` qdisc must exist before attach - the classic tc attach
  failure, wrapped by Aya but worth understanding.
- The **socket filter** is the ancestor of it all: per-socket, decide how
  many bytes the socket sees, since 1992.

**Next:** Part III leaves the packet alone and goes deep into the protocol
layer - Chapter 7 is the full TCP/IP receive path, from the ACK in the NIC
to the `recvfrom` in your hand.
