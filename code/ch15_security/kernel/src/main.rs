// A minimal runtime-security probe: trace every execve with the process
// identity, and let userspace decide what to do with the stream.
// This is the Falco/Tetragon shape in miniature - the kernel produces,
// userspace decides.
#![no_std]
#![no_main]

use aya_bpf::{
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};

#[repr(C)]
pub struct ExecEvent {
    pub pid: u32,        // pid of the exec'ing process
    pub ppid: u32,       // parent pid
    pub uid: u32,        // user id
    pub comm: [u8; 16],  // process name
}
#[map]
static EXECS: RingBuf = RingBuf::with_max_entries(8192, 0);

// sched:sched_process_exec fires on every execve, with a stable argument
// block: (pid, old_pid, comm, ...). The pid fields are in the first
// 16 bytes of the tracepoint data.
#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> i32 {
    let pid: u32 = unsafe { ctx.read_at(0)? };
    let _old_pid: u32 = unsafe { ctx.read_at(4)? };
    let comm: [u8; 16] = unsafe { ctx.read_at(16)? };

    if let Ok(entry) = EXECS.reserve::<ExecEvent>(0) {
        unsafe {
            entry.write(ExecEvent {
                pid,
                ppid: 0, // filled from the task in the real agent
                uid: 0,  // ditto
                comm,
            });
        }
        entry.submit(0);
    }
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
