// The shared contract of the Chapter 3 workspace: every type that crosses
// the kernel/userspace boundary lives here, #[repr(C)], fixed-size.
#![no_std]

// One event the kernel side records and the userspace side reads.
#[repr(C)]
pub struct SleepEvent {
    pub pid: u32,
    pub comm: [u8; 16],
}
