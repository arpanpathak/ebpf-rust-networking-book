// The parse logic as a pure, total function: no panics, no BPF, no kernel.
// Compiled into the kernel program AND into the host tests, so the bounds
// discipline is verified before the verifier ever sees it (Chapter 14.4).
// Returns the dst port if this is an IPv4/TCP frame, None otherwise.
pub fn dst_port(frame: &[u8]) -> Option<u16> {
    const ETH_HDR: usize = 14;
    const IP_HDR: usize = 20;
    // The bounds checks that the verifier demands, in slice form.
    if frame.len() < ETH_HDR + IP_HDR + 2 {
        return None; // too short to hold eth+ip+tcp-port
    }
    // Ethertype must be IPv4 (0x0800, big-endian on the wire).
    if frame[12] != 0x08 || frame[13] != 0x00 {
        return None;
    }
    // Protocol byte must be TCP (6).
    if frame[ETH_HDR + 9] != 6 {
        return None;
    }
    Some(u16::from_be([frame[ETH_HDR + IP_HDR + 2], frame[ETH_HDR + IP_HDR + 3]]))
}

#[cfg(test)]
mod tests {
    use super::dst_port;

    #[test]
    fn rejects_truncated_frames() {
        let short = vec![0u8; 14 + 10]; // eth + 10 bytes of IP header
        assert_eq!(dst_port(&short), None);
    }

    #[test]
    fn rejects_non_tcp() {
        let mut frame = vec![0u8; 14 + 20 + 8];
        frame[12..14].copy_from_slice(&[0x08, 0x00]); // IPv4
        frame[14 + 9] = 17;                           // UDP, not TCP
        assert_eq!(dst_port(&frame), None);
    }

    #[test]
    fn finds_tcp_port() {
        let mut frame = vec![0u8; 14 + 20 + 8];
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame[14 + 9] = 6;                            // TCP
        frame[14 + 20 + 2..14 + 20 + 4].copy_from_slice(&[0x1f, 0x90]); // 8080 BE
        assert_eq!(dst_port(&frame), Some(8080));
    }
}
