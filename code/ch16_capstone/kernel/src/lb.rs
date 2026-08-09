// The XDP load balancer: hash the flow tuple, pick a backend, redirect.
#![no_std]

use aya_bpf::{
    macros::{map, xdp},
    maps::Array,
    programs::XdpContext,
};
use aya_bpf::bindings::xdp_action::*;

#[repr(C)]
pub struct Backend { pub ifindex: u32, pub flags: u32 }
#[map]
static BACKENDS: Array<Backend> = Array::with_max_entries(8, 0);

// A simple 32-bit hash of the 4-tuple: multiply + xor, enough to spread
// flows across backends without the verifier's help (no loops needed).
#[inline(always)]
fn flow_hash(src: u32, dst: u32, sport: u16, dport: u16) -> u32 {
    let mut h = src ^ dst;
    h = h.wrapping_mul(0x9e37_79b9);
    h ^= (sport as u32) << 16 | dport as u32;
    h.wrapping_mul(0x9e37_79b9)
}

#[xdp]
pub fn lb(ctx: XdpContext) -> u32 {
    let start = ctx.data();
    let end = ctx.data_end();

    // One bounds check for eth + ip headers, then one for the ports
    // (Chapter 5's parse-once rule).
    const ETH_IP: usize = 14 + 20;
    if start + ETH_IP + 4 > end {
        return XDP_PASS;
    }
    if unsafe { *((start as *const u8).add(12)) as u16 } != 0x0008 {
        return XDP_PASS; // not IPv4 (ethertype bytes are BE)
    }
    let src = u32::from_be(unsafe { *((start as *const u8).add(14 + 12) as *const u32) });
    let dst = u32::from_be(unsafe { *((start as *const u8).add(14 + 16) as *const u32) });
    let sport = u16::from_be(unsafe { *((start as *const u8).add(34) as *const u16) });
    let dport = u16::from_be(unsafe { *((start as *const u8).add(36) as *const u16) });

    // Pick a backend by the hash; Array lookup cannot fail (Chapter 4).
    let idx = flow_hash(src, dst, sport, dport) % 8;
    let backend = unsafe { &*BACKENDS.get_ptr(idx) };
    if backend.ifindex == 0 {
        return XDP_PASS; // empty slot: not a backend we know
    }
    unsafe { aya_bpf::helpers::bpf_redirect(backend.ifindex, 0) }
}
