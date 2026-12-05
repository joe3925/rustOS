use crate::alloc::string::ToString;
use crate::error::{kernel_capture_error_backtrace, kernel_resolve_error_context_module};
use crate::export;
use crate::get_rva;
use crate::idt::interrupt_impl::*;
use crate::scheduling::runtime::runtime::KernelExecutorPlatform;
use crate::static_handlers::*;
use crate::util::panic_common;
use crate::util::random_number;
use crate::vec;
use alloc::string::String;
use alloc::vec::Vec;
#[allow(non_upper_case_globals)]
const try_steal_blocking_one: extern "C" fn() -> bool =
    kernel_executor::runtime::runtime::try_steal_blocking_one::<KernelExecutorPlatform>;


macro_rules! define_exports {
    ($( $(#[$attr:meta])* fn $name:ident $(<$($lt:lifetime),*>)? (
        $($arg:ident: $ty:ty),* $(,)?
    ) -> $result:ty; )*) => {
        $( const _: $(for<$($lt),*>)? unsafe extern "C" fn($($ty),*) -> $result = $name; )*
        export! { $($name),* }
    };
}

kernel_abi::kernel_exports!(define_exports);
