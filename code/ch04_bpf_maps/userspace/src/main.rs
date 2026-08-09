// The userspace side: configure, then read counters and events.
use aya::{maps::{Array, PerCpuArray, RingBuf}, programs::Xdp, Ebpf};
use std::error::Error;

#[repr(C)]
pub struct IfaceConfig { pub drop: bool, pub redirect_idx: u32 }

fn main() -> Result<(), Box<dyn Error>> {
    let mut ebpf = Ebpf::load(include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel"))?;
    let program: &mut Xdp = ebpf.program_mut("count_packets")?.try_into()?;
    program.load()?;
    program.attach("eth0", aya::programs::XdpFlags::default())?;

    // Write the config table: slot 0 says "do not drop, no redirect".
    let mut cfg: Array<_, IfaceConfig> = ebpf.map_mut("CFG")?.try_into()?;
    cfg.set(0, IfaceConfig { drop: false, redirect_idx: 0 }, 0)?;

    // Read the per-CPU counter: get() returns the value for ONE cpu, so
    // sum over all cpus to get the true total.
    let mut packets: PerCpuArray<_, u64> = ebpf.map_mut("PACKETS")?.try_into()?;
    let total: u64 = (0..num_cpus::get())
        .map(|cpu| packets.get(&0, 0).ok().flatten().unwrap_or(0))
        .sum::<u64>();
    println!("packets so far (sum over cpus): {total}");

    // Drain the event ring: poll for items, read, advance. Aya's RingBuf
    // implements Iterator over RingBufItem; each item maps to the kernel
    // side's PacketEvent.
    let mut events: RingBuf = ebpf.map_mut("EVENTS")?.try_into()?;
    for item in events.iterator().take(10) {
        let ev: PacketEvent = item.read().ok_or("event read failed")?;
        println!("event: ifindex={} ts={}", ev.ifindex, ev.ts);
    }
    Ok(())
}

#[repr(C)]
pub struct PacketEvent {
    pub ifindex: u32,
    pub ts: u64,
}
