// Chapter 1 demo - walk an Ethernet frame with explicit bounds checks.
// Portable: compiles and runs anywhere (no kernel, no BPF).
// Build: rustc parse_frame.rs && ./parse_frame
use std::net::Ipv4Addr;

// An Ethernet frame starts with a 14-byte header: 6 bytes destination
// MAC, 6 bytes source MAC, 2 bytes ethertype (network byte order).
const ETH_HDR_LEN: usize = 14;   // bytes
const ETH_P_IP: u16 = 0x0800;    // IPv4 ethertype (big-endian on the wire)

fn main() {
    // A synthetic 60-byte frame: eth header + IPv4 header + 20 bytes payload.
    // In a real system this buffer is DMA'd by the NIC; here we build it.
    let mut frame: Vec<u8> = Vec::with_capacity(60);
    frame.extend_from_slice(&[0u8; 14]);        // eth header (MACs zeroed)
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes()); // ethertype = IPv4

    // IPv4 header: version(4 bits) + IHL(4 bits) in the first byte,
    // total length in bytes 2-3, protocol in byte 9.
    frame.push(0x45);                            // IPv4, IHL = 5 words (20 B)
    frame.extend_from_slice(&(20u16).to_be_bytes()); // total length = 20 + 0 payload
    frame.extend_from_slice(&[0u8; 5]);          // id, flags, frag (ignored)
    frame.push(64);                              // TTL
    frame.push(17);                              // protocol = UDP
    frame.extend_from_slice(&[0u8; 2]);          // header checksum (ignored)
    frame.extend_from_slice(&[192, 168, 1, 10]); // src IP
    frame.extend_from_slice(&[10, 0, 0, 1]);     // dst IP
    frame.extend_from_slice(&[0u8; 20]);         // payload (zeroed)

    // Walk the headers with checked slices, mirroring how XDP programs
    // use (data, data_end) bounds (Chapter 5).
    let eth = &frame[0..ETH_HDR_LEN];
    let ethertype = u16::from_be_bytes([eth[12], eth[13]]);
    println!("ethertype = 0x{ethertype:04x} (IPv4 = 0x{ETH_P_IP:04x})");

    assert_eq!(ethertype, ETH_P_IP, "we only walk IPv4 in this demo");

    // IPv4: first byte packs version and header length in 4-bit fields.
    let ip = &frame[ETH_HDR_LEN..];
    let version = ip[0] >> 4;                    // high nibble
    let ihl_words = (ip[0] & 0x0f) as usize;     // low nibble, in 4-byte words
    let proto = ip[9];
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    println!("version = {version}, ihl = {ihl_words} words ({} B)", ihl_words * 4);
    println!("protocol = {proto}, total length = {total_len} B");

    // The bounds check that eBPF programs write by hand: never index
    // past data_end. Here the same discipline with the Vec length.
    assert!(frame.len() >= ETH_HDR_LEN + ihl_words * 4, "frame truncated");

    let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    println!("{src} -> {dst}");
    println!("packet parse complete; no syscall, no copy, just a header walk");
}
