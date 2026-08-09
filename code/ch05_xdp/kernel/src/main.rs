// The canonical XDP program shape: parse once, look up once, act.
// Fail-open everywhere - an unparseable or unknown packet passes (Ch.5.2).
#![no_std]
#![no_main]

mod parse;

use aya_bpf::{
    macros::{map, xdp},
    maps::HashMap,
    programs::XdpContext,
};
use aya_bpf::bindings::xdp_action::*;

const MAX_BACKENDS: u32 = 64;

// Backend table: key = dst port, value = where to send it.
#[repr(C)]
pub struct Backend {
    pub ifindex: u32, // redirect target interface
    pub cpu: u32,     // redirect target CPU (reserved)
}
#[map]
static BACKENDS: HashMap<u16, Backend> = HashMap::with_max_entries(MAX_BACKENDS, 0);

#[xdp]
pub fn backend_lb(ctx: XdpContext) -> u32 {
    // Turn (data, data_end) into a slice once; all parsing is slice reads.
    let frame = unsafe { parse::frame(ctx.data(), ctx.data_end()) };

    // Parse once (eth + ip + tcp). None means "not ours": pass it on.
    let Some(t) = parse::tcp_tuple(frame) else {
        return XDP_PASS;
    };

    // One map lookup by dst port. Hash lookups can fail (Ch.4): no entry
    // means "not a service we know" - pass it on.
    match BACKENDS.get(&t.dport) {
        Some(be) => aya_bpf::helpers::bpf_redirect(be.ifindex, 0),
        None => XDP_PASS,
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
