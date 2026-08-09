// Pure, total packet parsing: no unsafe, no kernel calls, no allocation.
// The program turns (data, data_end) into a slice ONCE, then all parsing
// is ordinary slice logic - bounds-checked, idiomatic, host-testable.
// The same module is exercised by `cargo test` on the host (Ch.14).
use core::mem::size_of;

// Build a slice over the DMA'd frame. The verifier accepts this because
// the length is derived from data_end - data (Ch.2's bounds discipline).
// The `unsafe` is the only one in this module and its invariant is
// exactly: data and data_end delimit the packet, guaranteed by the hook.
#[inline(always)]
pub unsafe fn frame<'a>(start: usize, end: usize) -> &'a [u8] {
    debug_assert!(end >= start, "data_end must not precede data");
    core::slice::from_raw_parts(start as *const u8, end - start)
}

// Bounds-checked readers. Each one is total (no panics) and returns None
// for a truncated frame - the parse functions fail open on None.
#[inline(always)]
pub fn u8_at(f: &[u8], off: usize) -> Option<u8> {
    f.get(off).copied()
}

#[inline(always)]
pub fn u16_be(f: &[u8], off: usize) -> Option<u16> {
    let s = f.get(off..off + size_of::<u16>())?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

#[inline(always)]
pub fn u32_be(f: &[u8], off: usize) -> Option<u32> {
    let s = f.get(off..off + size_of::<u32>())?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

// ---- Chapter 6's parse layer: one composite key for the allowlist ------

pub const ETH_IP: usize = 14 + 20;
pub const PROTO_TCP: u8 = 6;

/// The allowlist key for a frame: dst ip (32 bits) | dst port (16 bits),
/// packed into one u64 so the map lookup is a single hash (Ch.4.6).
pub fn allow_key(frame: &[u8]) -> Option<u64> {
    if u16_be(frame, 12)? != 0x0800 || u8_at(frame, 14 + 9)? != PROTO_TCP {
        return None;
    }
    let dst_ip = u64::from(u32_be(frame, 14 + 16)?);
    let dst_port = u64::from(u16_be(frame, ETH_IP + 2)?);
    Some((dst_ip << 16) | dst_port)
}
