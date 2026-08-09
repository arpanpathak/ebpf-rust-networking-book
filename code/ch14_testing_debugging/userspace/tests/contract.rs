// The contract test: the shared struct's layout is the agreement between
// kernel and userspace. If this test fails, every map read is garbage.
#[test]
fn contract_layout_is_stable() {
    use core::mem::{align_of, size_of};
    // Event struct used by the ring (Chapter 4): fixed size, no padding
    // surprises, C layout. The magic numbers are the *agreed* layout.
    #[repr(C)]
    struct DenyEvent { dst_ip: u32, proto: u8, ts: u64 }
    assert_eq!(size_of::<DenyEvent>(), 16);
    assert_eq!(align_of::<DenyEvent>(), 8);
}
