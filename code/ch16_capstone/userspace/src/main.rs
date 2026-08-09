// The control plane: load, attach all three programs, fill maps, drain
// the flow ring. Chapter 3's lifecycle, run three times (Ch.16.3).
mod observer;

use aya::{
    maps::{Array, RingBuf, SockHash},
    programs::{SockMap, TracePoint, Xdp},
    Ebpf,
};
use common::{Backend, FlowEvent};
use std::error::Error;
use std::time::Duration;

const KERNEL_ELF: &[u8] =
    include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel");
const DEFAULT_IFACE: &str = "eth0";
const BACKEND_IFINDEX: u32 = 2;
const POLL_INTERVAL: Duration = Duration::from_millis(100);

fn main() -> Result<(), Box<dyn Error>> {
    let iface = std::env::args().nth(1).unwrap_or_else(|| DEFAULT_IFACE.to_string());
    let mut ebpf = Ebpf::load(KERNEL_ELF)?;

    // --- Chapter 5: the XDP load balancer ---
    let lb: &mut Xdp = ebpf.program_mut("lb")?.try_into()?;
    lb.load()?;
    lb.attach(&iface, aya::programs::XdpFlags::default())?;

    // --- Chapter 8: the sockmap mesh ---
    let mesh: &mut SockMap = ebpf.program_mut("msg_redirect")?.try_into()?;
    mesh.load()?;
    mesh.attach(&aya::programs::SockMapAttachType::MsgVerdict)?;

    // --- Chapter 7: the flow tracepoint ---
    let flow: &mut TracePoint = ebpf.program_mut("sched_process_exec")?.try_into()?;
    flow.load()?;
    flow.attach("sched", "sched_process_exec")?;

    // --- Chapter 4: fill the maps (the control-plane half) ---
    let mut backends: Array<_, Backend> = ebpf.map_mut("BACKENDS")?.try_into()?;
    backends.set(0, Backend { ifindex: BACKEND_IFINDEX, flags: 0 }, 0)?;
    println!("lb: backend[0] = ifindex {BACKEND_IFINDEX}");

    let _conns: SockHash<_, u32> = ebpf.map_mut("CONNS")?.try_into()?;
    // (In production the mesh accepts a connection, dials the backend,
    // and inserts both sockets - Chapter 8's control-plane pattern.)

    // --- Chapter 4/12: drain the flow ring like a one-node Hubble ---
    let mut flows: RingBuf = ebpf.map_mut("FLOWS")?.try_into()?;
    println!("capstone running: lb + mesh + flow observer on {iface}; Ctrl-C to exit");

    loop {
        std::thread::sleep(POLL_INTERVAL);
        for item in flows.iterator() {
            let ev: FlowEvent = item.read()?;
            observer::log(&ev);
        }
    }
}
