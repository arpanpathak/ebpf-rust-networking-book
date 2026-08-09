// Chapter 1 demo - walk an Ethernet frame with bounds-checked slice
// helpers. Portable: compiles and runs anywhere (no kernel, no BPF).
// Build: rustc parse_frame.rs && ./parse_frame
use std::net::Ipv4Addr;

const ETH_HDR_LEN: usize = 14;  // dst MAC 6 + src MAC 6 + ethertype 2
const IP_HDR_LEN: usize = 20;   // IPv4 without options
const ETH_P_IP: u16 = 0x0800;   // IPv4 ethertype (big-endian on the wire)
const PROTO_UDP: u8 = 17;

// The same bounds-checked readers the kernel-side programs use (net.rs).
fn u16_be(f: &[u8], off: usize) -> Option<u16> {
    let s = f.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}
fn u32_be(f: &[u8], off: usize) -> Option<u32> {
    let s = f.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parse an IPv4 frame into (src, dst, protocol), or None if it is not
/// an IPv4 frame or is truncated. Pure and total - never panics.
fn parse_ipv4(frame: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, u8)> {
    // ethertype at offset 12; anything that is not IPv4 is not ours.
    if u16_be(frame, 12)? != ETH_P_IP {
        return None;
    }
    let proto = frame.get(ETH_HDR_LEN + 9)?;
    let src = Ipv4Addr::from(u32_be(frame, ETH_HDR_LEN + 12)?);
    let dst = Ipv4Addr::from(u32_be(frame, ETH_HDR_LEN + 16)?);
    Some((src, dst, *proto))
}

fn main() {
    // Build a synthetic 60-byte frame: eth header + IPv4 header + payload.
    let mut frame = vec![0u8; ETH_HDR_LEN + IP_HDR_LEN + 20];
    frame[12..14].copy_from_slice(&ETH_P_IP.to_be_bytes());
    frame[ETH_HDR_LEN + 0] = 0x45;                  // IPv4, IHL = 5 words
    frame[ETH_HDR_LEN + 8] = 64;                    // TTL
    frame[ETH_HDR_LEN + 9] = PROTO_UDP;
    frame[ETH_HDR_LEN + 12..ETH_HDR_LEN + 16].copy_from_slice(&[192, 168, 1, 10]);
    frame[ETH_HDR_LEN + 16..ETH_HDR_LEN + 20].copy_from_slice(&[10, 0, 0, 1]);

    match parse_ipv4(&frame) {
        Some((src, dst, proto)) => {
            println!("ethertype = 0x{ETH_P_IP:04x} (IPv4)");
            println!("protocol = {proto}, src = {src}, dst = {dst}");
            println!("packet parse complete; no syscall, no copy, just a header walk");
        }
        None => println!("not an IPv4 frame (or truncated)"),
    }
}
