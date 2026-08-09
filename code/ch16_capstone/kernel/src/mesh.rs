// The sockmap mesh: Chapter 8's SK_MSG verdict, verbatim in spirit.
#![no_std]

use aya_bpf::{
    macros::{map, sk_msg},
    maps::SockHash,
    programs::SkMsgContext,
};
use aya_bpf::bindings::bpf_msg_action::*;

const MAX_CONNS: u32 = 65536;

#[map]
static CONNS: SockHash<u32> = SockHash::with_max_entries(MAX_CONNS, 0);

#[sk_msg]
pub fn msg_redirect(ctx: SkMsgContext) -> i32 {
    let conn_id = unsafe { ctx.cb(0) as u32 };
    let rc = unsafe {
        aya_bpf::helpers::bpf_msg_redirect_hash(
            &mut ctx as *mut SkMsgContext as *mut _,
            &mut CONNS as *mut SockHash<u32> as *mut _,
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
