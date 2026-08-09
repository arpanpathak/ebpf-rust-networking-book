// A minimal runtime-security probe: stream execve events to the ring.
// The Falco/Tetragon shape in miniature - kernel produces, userspace
// decides (Ch.15.4).
#![no_std]
#![no_main]

use aya_bpf::{
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};

const PID_OFF: usize = 0;   // sched/sched_process_exec argument block
const COMM_OFF: usize = 16;

#[repr(C)]
pub struct ExecEvent {
    pub pid: u32,       // pid of the exec'ing process
    pub uid: u32,       // user id (filled by the real agent from the task)
    pub comm: [u8; 16], // process name
}
#[map]
static EXECS: RingBuf = RingBuf::with_max_entries(8192, 0);

#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> i32 {
    let Ok(ev) = try_exec(&ctx) else {
        return 0; // truncated tracepoint block: skip
    };
    let Ok(entry) = EXECS.reserve::<ExecEvent>(0) else {
        return 0; // ring full: drop the event
    };
    unsafe { entry.write(ev) };
    entry.submit(0);
    0
}

fn try_exec(ctx: &TracePointContext) -> Result<ExecEvent, i32> {
    let pid: u32 = unsafe { ctx.read_at(PID_OFF)? };
    let comm: [u8; 16] = unsafe { ctx.read_at(COMM_OFF)? };
    Ok(ExecEvent { pid, uid: 0, comm })
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
