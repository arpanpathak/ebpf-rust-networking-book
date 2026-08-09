// Observe the receive path: count TCP retransmits per destination with a
// tracepoint program, and stream a summary event for every retransmit.
#![no_std]
#![no_main]

use aya_bpf::{
    macros::{map, tracepoint},
    maps::{HashMap, RingBuf},
    programs::TracePointContext,
};

// Per-destination retransmit counter, keyed by dst ip (host byte order).
#[map]
static RETRANS: HashMap<u32, u32> = HashMap::with_max_entries(4096, 0);

// One event per retransmit, shipped to userspace through the ring.
#[repr(C)]
pub struct RetransEvent {
    pub dst_ip: u32,
    pub saddr: u32,
    pub daddr: u32,
    pub ts: u64,
}
#[map]
static EVENTS: RingBuf = RingBuf::with_max_entries(4096, 0);

// tcp:tcp_retransmit_skb fires on every retransmission, in softirq
// context, with a stable argument block: (sk, skb).
#[tracepoint]
pub fn tcp_retransmit_skb(ctx: TracePointContext) -> i32 {
    // Read the socket pointer (arg 0) and the skb pointer (arg 1) from
    // the tracepoint block; both are 8-byte pointers at the start.
    let sk: u64 = unsafe { ctx.read_at(0)? };
    let _skb: u64 = unsafe { ctx.read_at(8)? };

    // Extract the destination address from struct sock. In real code
    // this uses aya_bpf::bindings::sock with CO-RE relocations
    // (Chapter 2); the shape - reading fields at known offsets - is
    // what matters for the model.
    let dst_ip = unsafe { sk_daddr(&sk) };

    // Count retransmits per destination, then emit one event.
    let mut n = RETRANS.get(&dst_ip).copied().unwrap_or(0);
    n += 1;
    let _ = RETRANS.insert(&dst_ip, &mut n, 0);

    if let Ok(entry) = EVENTS.reserve::<RetransEvent>(0) {
        unsafe {
            entry.write(RetransEvent {
                dst_ip,
                saddr: 0, // simplified; the capstone fills the full tuple
                daddr: dst_ip,
                ts: aya_bpf::helpers::bpf_ktime_get_ns(),
            });
        }
        entry.submit(0);
    }
    0
}

// struct sock stores the destination address in its common (c) fields;
// the offset is a kernel-version-dependent detail that CO-RE resolves.
// Simplified here to keep the program readable.
#[inline(always)]
unsafe fn sk_daddr(sk: &u64) -> u32 {
    let p = *sk as *const u8;
    u32::from_be(*(p.add(32) as *const u32))
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
