// Attach the egress filter to a pod's cgroup and fill its policy.
use aya::{maps::HashMap, programs::CgroupSkb, Ebpf};
use std::error::Error;
use std::fs::File;

const KERNEL_ELF: &[u8] =
    include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel");
const DEFAULT_CGROUP: &str = "/sys/fs/cgroup/kubepods/pod-demo";
const ALLOWED_DST: u32 = 0x0a00_0001; // 10.0.0.1
const ALLOW: u8 = 1;

fn main() -> Result<(), Box<dyn Error>> {
    let cgroup_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_CGROUP.to_string());
    let cgroup = File::open(&cgroup_path)?;

    let mut ebpf = Ebpf::load(KERNEL_ELF)?;
    let prog: &mut CgroupSkb = ebpf.program_mut("egress_filter")?.try_into()?;
    prog.load()?;
    prog.attach(cgroup.try_clone()?, aya::programs::CgroupSkbAttachType::Egress)?;
    println!("egress filter attached to {cgroup_path}");

    let mut policy: HashMap<_, u32, u8> = ebpf.map_mut("POLICY")?.try_into()?;
    policy.insert(ALLOWED_DST, ALLOW, 0)?;
    println!("policy: 10.0.0.1 allowed, everything else passes (fail-open)");
    Ok(())
}
