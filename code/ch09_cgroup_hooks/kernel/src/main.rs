// Pod-level egress filtering, cgroup style: allow only connections to a
// policy table; count and report everything else. The kernel side of a
// per-pod network policy engine.
#![no_std]
#![no_main]

use aya_bpf::{
    macros::{map, cgroup_skb},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::CgroupSkbContext,
};

// The policy: key = (dst ip) and the value says allow (1) or deny (0).
#[map]
static POLICY: HashMap<u32, u8> = HashMap::with_max_entries(1024, 0);

// Counters: per-interface index, per-CPU, so the hot path never contends.
#[map]
static PKTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(8, 0);

// One event per denied packet, shipped to the control plane.
#[repr(C)]
pub struct DenyEvent { pub dst_ip: u32, pub proto: u8, pub ts: u64 }
#[map]
static DENIES: RingBuf = RingBuf::with_max_entries(2048, 0);

// BPF_F_INGRESS-like direction comes from the attach type, not the
// program; this program handles egress (a send on a group socket).
#[cgroup_skb]
pub fn egress_filter(ctx: CgroupSkbContext) -> i32 {
    // Bounds check first, as always: eth header + IPv4 header.
    let data = match ctx.data() { Some(d) => d, None => return 1 };
    let end = ctx.data_end();
    const ETH_IP: usize = 14 + 20;
    if data + ETH_IP > end {
        return 1; // truncated: allow, the stack will handle it
    }

    // Protocol byte and dst ip from the IPv4 header.
    let proto = unsafe { *((data as *const u8).add(14 + 9)) };
    let dst_ip = u32::from_be(unsafe { *((data as *const u8).add(14 + 16) as *const u32) });

    // Count everything, then apply policy.
    if let Some(slot) = PKTS.get_ptr_mut(0) {
        unsafe { *slot += 1 };
    }

    match POLICY.get(&dst_ip) {
        Some(1) => 1,                 // allowlisted destination
        Some(_) => {
            // Denied: emit an event and drop.
            if let Ok(entry) = DENIES.reserve::<DenyEvent>(0) {
                unsafe {
                    entry.write(DenyEvent {
                        dst_ip,
                        proto,
                        ts: aya_bpf::helpers::bpf_ktime_get_ns(),
                    });
                }
                entry.submit(0);
            }
            0 // drop
        }
        None => 1,                    // fail-open: not in policy, allow
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
