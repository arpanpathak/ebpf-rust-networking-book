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
