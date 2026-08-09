// Observe the receive path: count TCP retransmits per destination, and
// ship one event per retransmit through the ring buffer.
#![no_std]
#![no_main]

use aya_bpf::{
    macros::{map, tracepoint},
    maps::{HashMap, RingBuf},
    programs::TracePointContext,
};

const MAX_DESTS: u32 = 4096;
// struct sock: skc_daddr sits at offset 32 in the common fields on the
// kernels this book targets; CO-RE resolves it in production code (Ch.2).
const SK_DADDR_OFF: usize = 32;

// Per-destination retransmit counter, keyed by dst ip (host byte order).
#[map]
static RETRANS: HashMap<u32, u32> = HashMap::with_max_entries(MAX_DESTS, 0);

#[repr(C)]
pub struct RetransEvent {
    pub dst_ip: u32,
    pub ts: u64,
}
#[map]
static EVENTS: RingBuf = RingBuf::with_max_entries(4096, 0);

// tcp:tcp_retransmit_skb fires on every retransmission, in softirq
// context, with a stable argument block: (sk, skb).
#[tracepoint]
pub fn tcp_retransmit_skb(ctx: TracePointContext) -> i32 {
    let Ok(dst_ip) = try_retransmit(&ctx) else {
        return 0; // truncated tracepoint block: nothing to record
    };

    // Count, then emit one event. Both map ops are best-effort.
    let mut n = RETRANS.get(&dst_ip).unwrap_or_default() + 1;
    let _ = RETRANS.insert(&dst_ip, &mut n, 0);

    let Ok(entry) = EVENTS.reserve::<RetransEvent>(0) else {
        return 0; // ring full: drop the event, keep counting
    };
    unsafe {
        entry.write(RetransEvent {
            dst_ip,
            ts: aya_bpf::helpers::bpf_ktime_get_ns(),
        });
    }
    entry.submit(0);
    0
}

fn try_retransmit(ctx: &TracePointContext) -> Result<u32, i32> {
    let sk: u64 = unsafe { ctx.read_at(0)? };
    // Reach the socket's destination field as an unaligned u32 read; the
    // offset is a kernel-version detail CO-RE resolves in production.
    let p = (sk as *const u8).add(SK_DADDR_OFF) as *const u32;
    Ok(u32::from_be(unsafe { p.read_unaligned() }))
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
