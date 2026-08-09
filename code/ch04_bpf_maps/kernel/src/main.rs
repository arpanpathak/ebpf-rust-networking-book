// Map choice in practice: an ARRAY for fixed config, a PERCPU_ARRAY for a
// hot counter, and a RINGBUF for events - the three default answers.
#![no_std]
#![no_main]

use aya_bpf::{
    macros::{map, xdp},
    maps::{Array, PerCpuArray, RingBuf},
    programs::XdpContext,
};

// A fixed configuration table: one slot per interface. Array lookup
// cannot fail, so the verifier lets us use the pointer directly.
#[repr(C)]
pub struct IfaceConfig {
    pub drop: bool,      // drop packets on this interface?
    pub redirect_idx: u32, // XDP_TX via this queue (0 = none)
}
#[map]
static CFG: Array<IfaceConfig> = Array::with_max_entries(8, 0);

// A hot counter: per-CPU slots mean the kernel side never contends, and
// userspace sums the CPUs on read. Counts packets per interface.
#[map]
static PACKETS: PerCpuArray<u64> = PerCpuArray::with_max_entries(8, 0);

// The event stream: lock-free, batched, the modern replacement for
// perf buffers. Kernel writes events, userspace polls the read side.
#[map]
static EVENTS: RingBuf = RingBuf::with_max_entries(4096, 0);

#[xdp]
pub fn count_packets(ctx: XdpContext) -> u32 {
    // The interface index comes from the context, not the packet.
    let ifindex = ctx.if_index() as u32 % 8;

    // PERCPU_ARRAY: bump this CPU's slot for this interface. The
    // &mut at the end hands the pointer back; Aya tracks the
    // reference so the verifier sees a balanced program.
    if let Some(slot) = PACKETS.get_ptr_mut(ifindex) {
        unsafe { *slot += 1 };
    }

    // ARRAY: read config without a possible NULL check.
    if let Some(cfg) = CFG.get_ptr(ifindex) {
        if unsafe { (*cfg).drop } {
            return 1; // XDP_DROP
        }
    }

    // RINGBUF: reserve, fill, commit - one event per packet.
    if let Ok(entry) = EVENTS.reserve::<PacketEvent>(0) {
        unsafe {
            entry.write(PacketEvent { ifindex, ts: 0 });
        }
        entry.submit(0);
    }

    2 // XDP_PASS: let the stack have the packet
}

#[repr(C)]
pub struct PacketEvent {
    pub ifindex: u32,
    pub ts: u64, // filled by the caller in the real capstone
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
