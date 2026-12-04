#![no_std]
#![no_main]
#![feature(const_option_ops)]
#![feature(const_trait_impl)]
#![feature(likely_unlikely)]
use core::panic::PanicInfo;
#[cfg(not(test))]
use kernel_api::util::panic_common;

extern crate alloc;

static MOD_NAME: &str = option_env!("CARGO_PKG_NAME").unwrap_or(module_path!());

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}

mod control;
mod volume;
mod reader_pool;

mod block_dev;
pub use control::DriverEntry;
