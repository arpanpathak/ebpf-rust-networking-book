// The flow observer: Chapter 7's tracepoint + Chapter 4's ring.
#![no_std]

use aya_bpf::{
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};
use common::FlowEvent;

const PID_OFF: usize = 0;

#[map]
static FLOWS: RingBuf = RingBuf::with_max_entries(8192, 0);

fn try_pid(ctx: &TracePointContext) -> Result<u32, i32> {
    unsafe { ctx.read_at(PID_OFF) }
}

// Demo wiring: attach to sched/sched_process_exec and map the pid into
// dst_ip so the ring has something real to ship. A production mesh would
// emit from the sockmap events instead (Ch.16.3).
#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> i32 {
    let Ok(pid) = try_pid(&ctx) else {
        return 0; // truncated tracepoint block: skip
    };
    let Ok(entry) = FLOWS.reserve::<FlowEvent>(0) else {
        return 0; // ring full: drop the event
    };
    unsafe {
        entry.write(FlowEvent {
            src_ip: 0,
            dst_ip: pid, // simplified demo mapping
            src_port: 0,
            dst_port: 0,
            verdict: 1,
            ts: aya_bpf::helpers::bpf_ktime_get_ns(),
        });
    }
    entry.submit(0);
    0
}
