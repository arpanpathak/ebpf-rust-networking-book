// The Hubble-style observer: enrich and print one FlowEvent.
use common::FlowEvent;

pub fn log(ev: &FlowEvent) {
    println!(
        "flow: {:08x}:{} -> {:08x}:{} verdict={} ts={}",
        ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port, ev.verdict, ev.ts
    );
}
