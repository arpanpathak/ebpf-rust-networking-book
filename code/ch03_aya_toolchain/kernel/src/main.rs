// The kernel side of the canonical Aya example: a tracepoint program that
// counts 'sleep' calls, plus the hash map that userspace reads.
#![no_std]
#![no_main]

use aya_bpf::{
    macros::{map, tracepoint},
    maps::HashMap,
    programs::TracePointContext,
};
use aya_log_ebpf::info;

// The shared contract: what the map stores. Defined in the 'common' crate
// so userspace sees exactly the same layout (#[repr(C)] keeps the
// compiler from reordering fields).
#[repr(C)]
pub struct SleepEvent {
    pub pid: u32,
    pub comm: [u8; 16],
}

// A HASH map keyed by the traced process's pid. Kernel and userspace both
// refer to it by this name, which is also the ELF section name.
#[map]
static SLEEPS: HashMap<u32, SleepEvent> = HashMap::with_max_entries(1024, 0);

// The tracepoint macro names the kernel tracepoint this program attaches
// to: sched/sched_process_exec fires when a process execs. The context
// carries the tracepoint's raw argument block.
#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> i32 {
    match try_sched_process_exec(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sched_process_exec(ctx: TracePointContext) -> Result<i32, i32> {
    // Tracepoint arguments arrive as a packed byte block; aya-bpf gives
    // us checked helpers to read fields. The layout of the block for
    // sched/sched_process_exec is defined by the kernel's tracepoint
    // header (include/trace/events/sched.h).
    let pid: u32 = unsafe { ctx.read_at(8)? };   // 'pid' field of the tracepoint
    let comm: [u8; 16] = unsafe { ctx.read_at(16)? }; // 'comm' field

    // Log through the BPF ring buffer; aya-log decodes it in userspace.
    info!(&ctx, "exec pid {}", pid);

    // Record the event in the map; userspace reads it at its leisure.
    let mut ev = SleepEvent { pid, comm };
    let _ = SLEEPS.insert(&pid, &mut ev, 0); // flags = 0: plain insert

    Ok(0)
}

// No panic handler in the kernel: with panic = "abort" any panic aborts
// the program and the verifier/loader reports it. We never reach it.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
