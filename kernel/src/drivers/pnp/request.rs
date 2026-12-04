//! DPC (Deferred Procedure Call) queue and request routing delegation.
//!
//! Request routing logic is now in the `kernel_routing` crate which compiles per-driver.
//! This module only contains DPC queue functionality that requires kernel internals.

use alloc::collections::vec_deque::VecDeque;
use crate::drivers::pnp::manager::PNP_MANAGER;
use crate::scheduling::runtime::runtime::KernelExecutorPlatform;
use kernel_executor::runtime::runtime::spawn_detached;
use lazy_static::lazy_static;
use spin::Mutex;
use super::manager::PnpManager;

#[derive(Clone, Copy)]
pub struct Dpc {
    pub func: DpcFn,
    pub arg: usize,
}

pub type DpcFn = extern "C" fn(usize);

lazy_static! {
    static ref GLOBAL_DPCQ: Mutex<VecDeque<Dpc>> = Mutex::new(VecDeque::new());
}

impl PnpManager {
    pub fn queue_dpc(&self, func: extern "C" fn(usize), arg: usize) {
        GLOBAL_DPCQ.lock().push_back(Dpc { func, arg });
        spawn_detached::<KernelExecutorPlatform, _>(PNP_MANAGER.run_one_dpc());
    }

    async fn run_one_dpc(&self) {
        let dpc_opt = { GLOBAL_DPCQ.lock().pop_front() };
        let Some(dpc) = dpc_opt else {
            return;
        };
        (dpc.func)(dpc.arg);
    }
}
