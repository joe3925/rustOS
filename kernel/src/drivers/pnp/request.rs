//! DPC (Deferred Procedure Call) queue and request routing delegation.
//!
//! Request routing logic is now in the `kernel_routing` crate which compiles per-driver.
//! This module only contains DPC queue functionality that requires kernel internals.

use crate::scheduling::runtime::runtime::KernelExecutorPlatform;
use kernel_executor::runtime::runtime::spawn_detached;
use super::manager::PnpManager;

pub type DpcFn = extern "C" fn(usize);

impl PnpManager {
    pub fn queue_dpc(&self, func: DpcFn, arg: usize) {
        spawn_detached::<KernelExecutorPlatform, _>(async move {
            func(arg);
        });
    }
}
