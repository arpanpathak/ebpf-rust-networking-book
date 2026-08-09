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

// ---- Chapter 5's parse layer: the 4-tuple, in one pure function --------

#[repr(C)]
pub struct Tuple {
    pub src: u32,   // host byte order
    pub dst: u32,
    pub sport: u16,
    pub dport: u16,
}

pub const ETH_IP: usize = 14 + 20; // eth + ipv4 header extent

/// Parse an IPv4/TCP frame into its 4-tuple, or None if the frame is not
/// IPv4/TCP or is truncated. Every access is a bounds-checked slice read.
pub fn tcp_tuple(frame: &[u8]) -> Option<Tuple> {
    // ethertype at offset 12: only IPv4 (0x0800) is ours to judge.
    if u16_be(frame, 12)? != 0x0800 {
        return None;
    }
    // protocol byte at 14 + 9: only TCP (6) has ports at a fixed offset.
    if u8_at(frame, 14 + 9)? != 6 {
        return None;
    }
    let tcp = ETH_IP;
    Some(Tuple {
        src: u32_be(frame, 14 + 12)?,
        dst: u32_be(frame, 14 + 16)?,
        sport: u16_be(frame, tcp)?,
        dport: u16_be(frame, tcp + 2)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_frame(dport: u16) -> Vec<u8> {
        let mut f = vec![0u8; ETH_IP + 8];
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4
        f[14 + 9] = 6;                                      // TCP
        f[ETH_IP + 2..ETH_IP + 4].copy_from_slice(&dport.to_be_bytes());
        f
    }

    #[test]
    fn parses_tcp_tuple() {
        let t = tcp_tuple(&tcp_frame(8080)).expect("valid tcp frame");
        assert_eq!(t.dport, 8080);
    }

    #[test]
    fn rejects_truncated() {
        let short = tcp_frame(8080);
        assert_eq!(tcp_tuple(&short[..ETH_IP + 1]), None);
    }

    #[test]
    fn rejects_non_tcp() {
        let mut f = tcp_frame(8080);
        f[14 + 9] = 17; // UDP
        assert_eq!(tcp_tuple(&f), None);
    }
}
