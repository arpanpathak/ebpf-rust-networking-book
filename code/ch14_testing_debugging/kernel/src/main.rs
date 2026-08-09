// The kernel side, written so its parse logic is testable: the bounds
// discipline lives in parse.rs, a pure function over a byte slice that
// compiles into this program AND into the host test harness.
#![no_std]
#![no_main]

mod parse;

use aya_bpf::macros::xdp;
use aya_bpf::programs::XdpContext;

#[xdp]
pub fn xdp_parse(ctx: XdpContext) -> u32 {
    let data = match ctx.data() { Some(d) => d, None => return 2 }; // PASS
    let end = ctx.data_end();
    // Slice the frame, reusing the same total function the tests use.
    let frame = unsafe { core::slice::from_raw_parts(data as *const u8, (end - data) as usize) };
    match parse::dst_port(frame) {
        Some(p) if p == 8080 => 1, // DROP (demo: a rule)
        _ => 2,                    // PASS
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
