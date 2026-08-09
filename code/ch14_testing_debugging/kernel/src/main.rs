// The kernel program: a thin shell over the host-testable parse module.
#![no_std]
#![no_main]

mod parse;

use aya_bpf::{macros::xdp, programs::XdpContext};
use aya_bpf::bindings::xdp_action::*;

#[xdp]
pub fn xdp_parse(ctx: XdpContext) -> u32 {
    let frame = unsafe { parse::frame(ctx.data(), ctx.data_end()) };

    // One pure function call: None means non-TCP or truncated - pass.
    match parse::dst_port(frame) {
        Some(port) if port == parse::SERVICE_PORT => XDP_DROP, // demo rule
        _ => XDP_PASS,
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
