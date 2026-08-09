// Host-run tests against the EXACT module the kernel program uses.
// No kernel, no BPF - the verifier's bounds discipline, checked by the
// Rust test harness first (Ch.14.4).
#[path = "../src/parse.rs"]
mod parse;

fn tcp_frame(dport: u16) -> Vec<u8> {
    let mut f = vec![0u8; parse::ETH_IP + 8];
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    f[14 + 9] = 6;                                      // TCP
    f[parse::ETH_IP + 2..parse::ETH_IP + 4].copy_from_slice(&dport.to_be_bytes());
    f
}

#[test]
fn rejects_truncated_frames() {
    let short = tcp_frame(8080);
    assert_eq!(parse::dst_port(&short[..parse::ETH_IP + 1]), None);
}

#[test]
fn rejects_non_tcp() {
    let mut f = tcp_frame(8080);
    f[14 + 9] = 17; // UDP
    assert_eq!(parse::dst_port(&f), None);
}

#[test]
fn finds_tcp_port() {
    assert_eq!(parse::dst_port(&tcp_frame(8080)), Some(8080));
}
