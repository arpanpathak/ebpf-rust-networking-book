// The sockmap mesh: Chapter 8's SK_MSG verdict, verbatim in spirit.
#![no_std]

use aya_bpf::{
    macros::{map, sk_msg},
    maps::SockHash,
    programs::SkMsgContext,
};
use aya_bpf::bindings::bpf_msg_action::*;

// Key = connection id, value = the peer socket (both directions in the
// same map under distinct keys, filled by the control plane).
#[map]
static CONNS: SockHash<u32> = SockHash::with_max_entries(65536, 0);

#[sk_msg]
pub fn msg_redirect(ctx: SkMsgContext) -> i32 {
    let conn_id = unsafe { ctx.cb(0) as u32 };

    let rc = unsafe {
        aya_bpf::helpers::bpf_msg_redirect_hash(
            &ctx as *const SkMsgContext as *const _,
            &CONNS as *const _ as *const _,
            &conn_id as *const u32 as *const _,
            0,
        )
    };
    if rc == SK_MSG_PASS || rc == SK_MSG_REDIRECT {
        rc as i32
    } else {
        SK_MSG_PASS // fail-open: never eat data on a lookup miss
    }
}
