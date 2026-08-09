// Attach the egress filter to a pod's cgroup and fill its policy.
use aya::programs::CgroupSkb;
use aya::Ebpf;
use std::error::Error;
use std::fs::File;

fn main() -> Result<(), Box<dyn Error>> {
    // The pod's cgroup, e.g. the one kind or containerd created for it.
    let cgroup_path = std::env::args().nth(1)
        .unwrap_or_else(|| "/sys/fs/cgroup/kubepods/pod-demo".into());
    let cgroup = File::open(&cgroup_path)?;

    let mut ebpf = Ebpf::load(include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel"))?;
    let prog: &mut CgroupSkb = ebpf.program_mut("egress_filter")?.try_into()?;
    prog.load()?;
    // Attach for egress. The same program object can attach to ingress
    // with a second link - direction is an attach-time property.
    prog.attach(cgroup.try_clone()?, aya::programs::CgroupSkbAttachType::Egress)?;
    println!("egress filter attached to {cgroup_path}");

    // Policy: allow 10.0.0.0/24-ish by explicit entries; fail-open for
    // everything else (the kernel side's None arm).
    let mut policy: aya::maps::HashMap<_, u32, u8> = ebpf.map_mut("POLICY")?.try_into()?;
    policy.insert(0x0a000001, 1, 0)?; // 10.0.0.1 allowed
    println!("policy: 10.0.0.1 allowed, everything else passes (fail-open)");
    Ok(())
}
