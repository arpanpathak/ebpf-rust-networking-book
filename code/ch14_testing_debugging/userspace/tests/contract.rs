// The contract test: the shared struct's layout is the agreement between
// kernel and userspace. If this fails, every map read is garbage (Ch.14.5).
#[test]
fn contract_layout_is_stable() {
    use core::mem::{align_of, size_of};

    // The ring event of Chapter 9: fixed size, C layout, no surprises.
    #[repr(C)]
    struct DenyEvent {
        dst_ip: u32,
        proto: u8,
        ts: u64,
    }
    assert_eq!(size_of::<DenyEvent>(), 16);
    assert_eq!(align_of::<DenyEvent>(), 8);
}
