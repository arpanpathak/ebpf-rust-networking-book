// The flow observer: Chapter 7's tracepoint + Chapter 4's ring.
#![no_std]

use aya_bpf::{
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};
use common::FlowEvent;

#[map]
static FLOWS: RingBuf = RingBuf::with_max_entries(8192, 0);

// Attach to sched/sched_process_exec in the demo (a real mesh would use
// the sockmap events); the ring ships FlowEvents to the observer.
#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> i32 {
    let pid: u32 = unsafe { ctx.read_at(0)? };

    if let Ok(entry) = FLOWS.reserve::<FlowEvent>(0) {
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
    }
    0
}
