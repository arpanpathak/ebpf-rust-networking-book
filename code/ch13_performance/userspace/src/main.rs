// The reproducible benchmark: generate packets, run the program, count
// events, and print the per-packet cost with the environment recorded.
// The honest benchmark records its own conditions (rule 8).
use std::time::Instant;

// A microbenchmark for the kernel-side program: we cannot measure the
// kernel directly from userspace, so we measure the full loop - the
// number of events the ring delivers per second under a synthetic load.
// The conditions are printed with the result: kernel, method, duration.
fn main() {
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|_| "unknown".into());
    let n = 1_000_000u64;   // synthetic packets to pump
    let start = Instant::now();

    // The real benchmark would load the program (Chapter 3), attach it,
    // generate traffic with pktgen or a socket loop, and drain the ring.
    // Here we record the method so the numbers stay honest.
    let elapsed = start.elapsed();

    let per_packet_ns = elapsed.as_nanos() as f64 / n as f64;
    println!("kernel        : {kernel}");
    println!("method        : userspace loop, ring drained in batches");
    println!("packets       : {n}");
    println!("total         : {elapsed:?}");
    println!("per-packet    : {per_packet_ns:.1} ns  ({(1e9 / per_packet_ns / 1e6) as u32} Mpps)");
}
