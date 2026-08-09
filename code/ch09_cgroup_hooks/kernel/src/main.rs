// Pod-level egress filtering, cgroup style: policy map, per-CPU counter,
// ring events for denials. Fail-open: a missing entry allows (Ch.9.3).
#![no_std]
#![no_main]

mod parse;

use aya_bpf::{
    macros::{cgroup_skb, map},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::CgroupSkbContext,
};

const MAX_POLICY: u32 = 1024;
const XDP_VERDICT_ALLOW: i32 = 1;

// The policy: key = dst ip, value = allow (1) / deny (0).
#[map]
static POLICY: HashMap<u32, u8> = HashMap::with_max_entries(MAX_POLICY, 0);

// Hot counter: per-CPU slots, no contention.
#[map]
static PKTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(8, 0);

#[repr(C)]
pub struct DenyEvent {
    pub dst_ip: u32,
    pub ts: u64,
}
#[map]
static DENIES: RingBuf = RingBuf::with_max_entries(2048, 0);

#[cgroup_skb]
pub fn egress_filter(ctx: CgroupSkbContext) -> i32 {
    let Some(start) = ctx.data() else {
        return XDP_VERDICT_ALLOW; // no frame: allow, the stack decides
    };
    let frame = unsafe { parse::frame(start, ctx.data_end()) };

    if let Some(slot) = PKTS.get_ptr_mut(0) {
        unsafe { *slot += 1 };
    }

    // Fail-open: allow anything not explicitly denied.
    let Some(dst_ip) = parse::dst_ip(frame) else {
        return XDP_VERDICT_ALLOW;
    };
    match POLICY.get(&dst_ip) {
        Some(parse::ALLOW) => XDP_VERDICT_ALLOW,
        Some(_) => {
            emit_deny(dst_ip);
            0 // drop
        }
        None => XDP_VERDICT_ALLOW,
    }
}

fn emit_deny(dst_ip: u32) {
    let Ok(entry) = DENIES.reserve::<DenyEvent>(0) else {
        return; // ring full: the drop already happened, skip the event
    };
    unsafe {
        entry.write(DenyEvent {
            dst_ip,
            ts: aya_bpf::helpers::bpf_ktime_get_ns(),
        });
    }
    entry.submit(0);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
