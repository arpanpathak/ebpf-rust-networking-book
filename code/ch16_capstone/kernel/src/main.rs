// The capstone kernel crate: three programs, one shared contract.
#![no_std]
#![no_main]

mod flow;
mod lb;
mod mesh;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
