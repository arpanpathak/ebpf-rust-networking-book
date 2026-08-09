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
    // walk headers for the tuple.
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
