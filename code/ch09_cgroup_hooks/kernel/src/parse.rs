// Pure, total packet parsing: no unsafe, no kernel calls, no allocation.
// The program turns (data, data_end) into a slice ONCE, then all parsing
// is ordinary slice logic - bounds-checked, idiomatic, host-testable.
// The same module is exercised by `cargo test` on the host (Ch.14).
use core::mem::size_of;

// Build a slice over the DMA'd frame. The verifier accepts this because
// the length is derived from data_end - data (Ch.2's bounds discipline).
#[inline(always)]
pub unsafe fn frame<'a>(start: usize, end: usize) -> &'a [u8] {
    debug_assert!(end >= start, "data_end must not precede data");
    core::slice::from_raw_parts(start as *const u8, end - start)
}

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

// ---- Chapter 9's parse layer: the egress decision, one pure function ---

pub const ETH_IP: usize = 14 + 20;
pub const ALLOW: u8 = 1;

/// Classify an egress frame: None = not IPv4 (or truncated), Some(dst_ip).
pub fn dst_ip(frame: &[u8]) -> Option<u32> {
    if u16_be(frame, 12)? != 0x0800 {
        return None;
    }
    u32_be(frame, 14 + 16)
}
