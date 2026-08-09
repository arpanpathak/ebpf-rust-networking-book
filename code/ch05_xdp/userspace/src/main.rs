// Userspace side: load, attach to an interface, populate the backend
// table, and read the drop/pass counters.
use aya::{maps::HashMap, programs::Xdp, Ebpf};
use std::error::Error;

#[repr(C)]
pub struct Backend { pub ifindex: u32, pub cpu: u32 }

fn main() -> Result<(), Box<dyn Error>> {
    let iface = std::env::args().nth(1).unwrap_or_else(|| "eth0".into());

    let mut ebpf = Ebpf::load(include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel"))?;

    // Attach in native mode. XdpFlags::default() picks native; on drivers
    // without native support you would get an error naming the mode.
    let program: &mut Xdp = ebpf.program_mut("backend_lb")?.try_into()?;
    program.load()?;
    program.attach(&iface, aya::programs::XdpFlags::default())?;
    println!("XDP attached to {iface}");

    // Populate the backend table: port 8080 -> interface eth1, cpu 0.
    let mut backends: HashMap<_, u16, Backend> = ebpf.map_mut("BACKENDS")?.try_into()?;
    backends.insert(8080, Backend { ifindex: 2, cpu: 0 }, 0)?;
    println!("backend table: port 8080 -> ifindex 2");
    Ok(())
}
