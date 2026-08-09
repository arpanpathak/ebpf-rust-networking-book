// Host-run tests against the exact slice function the kernel program
// uses. No kernel, no BPF - the verifier's bounds discipline, checked
// by the Rust test harness first (Chapter 14.4).
#[path = "../src/parse.rs"]
mod parse;

#[test]
fn rejects_truncated_frames() {
    let short = vec![0u8; 14 + 10]; // eth + 10 bytes of IP header
    assert_eq!(parse::dst_port(&short), None);
}

#[test]
fn rejects_non_tcp() {
    let mut frame = vec![0u8; 14 + 20 + 8];
    frame[12..14].copy_from_slice(&[0x08, 0x00]); // IPv4
    frame[14 + 9] = 17;                           // UDP, not TCP
    assert_eq!(parse::dst_port(&frame), None);
}

#[test]
fn finds_tcp_port() {
    let mut frame = vec![0u8; 14 + 20 + 8];
    frame[12..14].copy_from_slice(&[0x08, 0x00]);
    frame[14 + 9] = 6;                            // TCP
    frame[14 + 20 + 2..14 + 20 + 4].copy_from_slice(&[0x1f, 0x90]); // 8080 BE
    assert_eq!(parse::dst_port(&frame), Some(8080));
}
