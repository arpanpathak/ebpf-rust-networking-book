// A tc ingress classifier: one composite-key lookup against an allowlist.
#![no_std]
#![no_main]

mod parse;

use aya_bpf::{
    macros::{classifier, map},
    maps::HashMap,
    programs::SchedClassifierContext,
};
use aya_bpf::bindings::tc_actions::*;

const MAX_RULES: u32 = 1024;
const ACTION_ALLOW: u32 = 1;

#[repr(C)]
pub struct Rule {
    pub action: u32, // 1 = allow, 0 = drop
}
#[map]
static ALLOW: HashMap<u64, Rule> = HashMap::with_max_entries(MAX_RULES, 0);

#[classifier]
pub fn ingress_check(ctx: SchedClassifierContext) -> i32 {
    // tc contexts hand the frame as an Option; a missing skb is not ours
    // to judge - the stack sorts it out.
    let Some(start) = ctx.data() else {
        return TC_ACT_OK;
    };
    let frame = unsafe { parse::frame(start, ctx.data_end()) };

    // Parse the composite key; None means non-TCP or truncated - pass.
    let Some(key) = parse::allow_key(frame) else {
        return TC_ACT_OK;
    };

    // Fail-open: a missing entry allows. An allowlist that was never
    // populated must not black-hole the interface (Ch.6.3).
    match ALLOW.get(&key) {
        Some(rule) if rule.action == ACTION_ALLOW => TC_ACT_OK,
        Some(_) => TC_ACT_SHOT,
        None => TC_ACT_OK,
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
