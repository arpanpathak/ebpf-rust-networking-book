// Userspace side: load, attach, fill the backend table.
use aya::{maps::HashMap, programs::Xdp, Ebpf};
use std::error::Error;

const KERNEL_ELF: &[u8] =
    include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel");
const DEFAULT_IFACE: &str = "eth0";
const SERVICE_PORT: u16 = 8080;
const BACKEND_IFINDEX: u32 = 2;

#[repr(C)]
pub struct Backend {
    pub ifindex: u32,
    pub cpu: u32,
}

fn main() -> Result<(), Box<dyn Error>> {
    let iface = std::env::args().nth(1).unwrap_or_else(|| DEFAULT_IFACE.to_string());

    let mut ebpf = Ebpf::load(KERNEL_ELF)?;
    let program: &mut Xdp = ebpf.program_mut("backend_lb")?.try_into()?;
    program.load()?;
    program.attach(&iface, aya::programs::XdpFlags::default())?;
    println!("XDP attached to {iface}");

    let mut backends: HashMap<_, u16, Backend> = ebpf.map_mut("BACKENDS")?.try_into()?;
    backends.insert(
        SERVICE_PORT,
        Backend { ifindex: BACKEND_IFINDEX, cpu: 0 },
        0,
    )?;
    println!("backend table: port {SERVICE_PORT} -> ifindex {BACKEND_IFINDEX}");
    Ok(())
}
