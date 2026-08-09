// The userspace side: load the ELF, attach the program, read the map.
// This compiles and runs on Linux with the kernel module loaded.
use aya::{
    maps::HashMap,
    programs::TracePoint,
    Ebpf,
};
use std::error::Error;

// The same #[repr(C)] layout as the kernel side; from the 'common' crate.
use common::SleepEvent;

fn main() -> Result<(), Box<dyn Error>> {
    // 1. Load the ELF we compiled in the kernel crate. include_bytes!
    //    embeds it at compile time; Ebpf::load parses the ELF, creates
    //    the maps, and runs BPF_PROG_LOAD for every program - the moment
    //    the verifier speaks (Chapter 2). A failure here is a verifier
    //    rejection, and the error carries the log.
    let mut ebpf = Ebpf::load(include_bytes!("../../kernel/target/bpfel-unknown-none/release/kernel"))
        .map_err(|e| format!("load failed (verifier?): {e}"))?;

    // 2. Attach the tracepoint program. TracePoint::attach names the
    //    kernel tracepoint; the program is found by its function name.
    let program: &mut TracePoint = ebpf.program_mut("sched_process_exec")?.try_into()?;
    program.load()?;
    program.attach("sched", "sched_process_exec")?;
    println!("attached sched/sched_process_exec; Ctrl-C to exit");

    // 3. Read the map the kernel side writes. The name must match the
    //    kernel side's #[map] name exactly.
    let mut sleeps: HashMap<_, u32, SleepEvent> = ebpf.map_mut("SLEEPS")?.try_into()?;

    // 4. Poll the map until interrupted: print every sleep recorded.
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let keys: Vec<u32> = sleeps.keys().collect::<Result<_, _>>()?;
        for key in keys {
            if let Some(ev) = sleeps.get(&key, 0)? {
                let comm = String::from_utf8_lossy(&ev.comm);
                println!("pid {} ({}) recorded a sleep", ev.pid, comm.trim_end_matches('\0'));
            }
        }
    }
}
