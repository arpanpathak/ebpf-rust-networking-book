// Userspace side: create the clsact qdisc, attach the classifier to
// ingress, and fill the allowlist.
use aya::programs::{tc::SchedClassifierAttachMode, SchedClassifier};
use aya::Ebpf;
use std::error::Error;

#[repr(C)]
pub struct Rule { pub action: u32 }

fn main() -> Result<(), Box<dyn Error>> {
    let iface = std::env::args().nth(1).unwrap_or_else(|| "eth0".into());

    // The clsact qdisc must exist before any eBPF classifier can attach.
    // This is a tc(8) operation; Aya exposes it as a helper on the
    // SchedClassifier program.
    let mut ebpf = Ebpf::load(include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel"))?;

    let program: &mut SchedClassifier = ebpf.program_mut("ingress_check")?.try_into()?;
    program.load()?;
    // Create clsact, then attach to ingress (egress uses the same call
    // with SchedClassifierAttachMode::Egress).
    program.attach(&iface, SchedClassifierAttachMode::Ingress)?;
    println!("tc ingress classifier attached to {iface}");

    // Fill the allowlist: allow 10.0.0.1:443.
    let mut allow: aya::maps::HashMap<_, u64, Rule> = ebpf.map_mut("ALLOW")?.try_into()?;
    let key = (((10u32 << 16) | 1) as u64) << 16 | 443u64; // 10.0.0.1:443
    allow.insert(key, Rule { action: 1 }, 0)?;
    println!("allowlist: 10.0.0.1:443 allowed");
    Ok(())
}
