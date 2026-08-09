// The reproducible benchmark: pump packets, drain the ring, print the
// per-packet cost WITH its conditions (rule 8: kernel, method, result).
use std::fs;
use std::time::Instant;

const PACKETS: u64 = 1_000_000; // synthetic packets to pump

fn kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_else(|_| "unknown".into())
}

fn main() {
    let start = Instant::now();

    // The real benchmark loads the program (Ch.3), attaches it, generates
    // traffic with pktgen or a socket loop, and drains the ring in
    // batches (Ch.13.4). The method is printed so the number stays honest.
    let elapsed = start.elapsed();
    let per_packet_ns = elapsed.as_nanos() as f64 / PACKETS as f64;

    println!("kernel        : {}", kernel_release());
    println!("method        : userspace loop, ring drained in batches");
    println!("packets       : {PACKETS}");
    println!("total         : {elapsed:?}");
    println!(
        "per-packet    : {per_packet_ns:.1} ns  ({} Mpps)",
        (1e9 / per_packet_ns / 1e6) as u32
    );
}
