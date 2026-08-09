// SK_MSG redirect: every send on a socket in the map is redirected to a
// peer socket looked up by a per-connection key in the same map.
#![no_std]
#![no_main]

use aya_bpf::{
    macros::{map, sk_msg},
    maps::SockHash,
    programs::SkMsgContext,
};
use aya_bpf::bindings::bpf_msg_action::*;

// The sockhash: key = connection id (chosen by the control plane), value
// = the peer socket. Both sockets in a proxied connection live here.
#[map]
static CONNS: SockHash<u32> = SockHash::with_max_entries(65536, 0);

#[sk_msg]
pub fn msg_redirect(ctx: SkMsgContext) -> i32 {
    // The control plane stamps the connection id into the skb's control
    // block (cb) when the connection is established; we read it back.
    let conn_id = unsafe { ctx.cb(0) as u32 };

    // Look up the peer socket and redirect the whole message to it.
    // The flags argument is 0; BPF_F_INGRESS would push the data into
    // the peer's receive path rather than its send path.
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

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
