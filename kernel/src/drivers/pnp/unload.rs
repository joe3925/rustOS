use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::mem::take;
use core::task::{Poll, Waker};
use kernel_executor::runtime::spawn_detached;
use kernel_types::async_ffi::{AbiFuture, FutureExt};
use kernel_types::device::{DriverState, ModuleHandle};
use kernel_types::error::{DriverErrorKind, KernelError};
use kernel_types::object_manager::OmError;
use kernel_types::pnp::{DriverUnloadBlocker, DriverUnloadPolicy, DriverUnloadResult};
use spin::Mutex;
use crate::error::error_with_message;
use crate::executable::program::PROGRAM_MANAGER;
use crate::object_manager::manager::OBJECT_MANAGER;
use crate::scheduling::runtime::KernelExecutorPlatform;
use super::{IN_DRIVER_ENTRY, PnpManager, PNP_MANAGER, namespace_error};

pub(crate) struct DriverUnloadPermit {
    module: ModuleHandle,
}

impl DriverUnloadPermit {
    pub(crate) fn into_module(self) -> ModuleHandle { self.module }
}

impl PnpManager {
    pub fn request_driver_unload(&self, name: String) -> AbiFuture<'static, Result<DriverUnloadResult, KernelError>> {
        if IN_DRIVER_ENTRY.get() {
            return async {
                Err(error_with_message(DriverErrorKind::DeviceNotReady, format_args!("unload during DriverEntry")))
            }.into_abi();
        }
        let completion = Arc::new(Mutex::new((None, Vec::<Waker>::new())));
        let worker_completion = completion.clone();
        spawn_detached::<KernelExecutorPlatform, _>(async move {
            let result = PNP_MANAGER.unload_driver(name).await;
            let waiters = {
                let mut completion = worker_completion.lock();
                completion.0 = Some(result);
                take(&mut completion.1)
            };
            for waiter in waiters { waiter.wake(); }
        });
        async move {
            poll_fn(|context| {
                let mut completion = completion.lock();
                if let Some(result) = completion.0.take() { return Poll::Ready(result); }
                if !completion.1.iter().any(|waker| waker.will_wake(context.waker())) {
                    completion.1.push(context.waker().clone());
                }
                Poll::Pending
            }).await
        }.into_abi()
    }

    async fn unload_driver(&self, name: String) -> Result<DriverUnloadResult, KernelError> {
        let _lifecycle = self.lifecycle.write().await;
        let name = name.to_ascii_lowercase();
        let load = self.loads.active.lock().get(&name).cloned();
        if let Some(load) = load {
            drop(load.wait().await);
        }
        let Some(driver) = self.drivers.lock().get(&name).cloned() else { return Ok(DriverUnloadResult::NotLoaded); };
        let failed = driver.runtime.get_state() == DriverState::Failed;
        if !failed && driver.runtime.pkg.unload != DriverUnloadPolicy::Explicit { return Ok(DriverUnloadResult::Pinned); }
        unsafe { driver.runtime.close_bindings(); }
        let program = PROGRAM_MANAGER.get(0).expect("kernel program missing");
        let module = driver.runtime.module.clone();
        {
            let _program = program.write();
            module.write().registrations_closed = true;
        }
        let mut blockers = Vec::new();
        let mut pending = vec![self.root()];
        while let Some(node) = pending.pop() {
            pending.extend(node.children.read().iter().cloned());
            if node.stack.read().as_ref().is_some_and(|stack| stack.snapshot().iter().any(|layer| {
                layer.device.owner().is_some_and(|owner| Arc::ptr_eq(owner, &driver))
            })) {
                blockers.push(DriverUnloadBlocker::Device(node.instance_path.clone()));
            }
        }
        let driver_refs = Arc::strong_count(&driver).saturating_sub(3);
        if driver_refs != 0 { blockers.push(DriverUnloadBlocker::DriverReferences(driver_refs)); }
        let runtime_refs = Arc::strong_count(&driver.runtime).saturating_sub(1);
        if runtime_refs != 0 { blockers.push(DriverUnloadBlocker::RuntimeReferences(runtime_refs)); }
        {
            let program = program.read();
            let title = module.read().title.clone();
            for candidate in program.modules.read().iter() {
                if Arc::ptr_eq(candidate, &module) { continue; }
                let candidate = candidate.read();
                if candidate.pe_info.as_ref().is_some_and(|info| info.imports.iter().any(|import| {
                    import.dll.rsplit_once('.').map_or(import.dll.as_str(), |(name, _)| name).eq_ignore_ascii_case(title.rsplit_once('.').map_or(title.as_str(), |(name, _)| name))
                })) {
                    blockers.push(DriverUnloadBlocker::ImportedBy(candidate.title.clone()));
                }
            }
        }
        if !blockers.is_empty() { return Ok(DriverUnloadResult::Busy(blockers)); }
        if !failed && !driver.runtime.shutdown_complete() {
            let shutdown = *driver.evt_driver_unload.read();
            if let Some(shutdown) = shutdown { shutdown(driver.clone()).await?; }
            unsafe { driver.runtime.finish_shutdown(); }
        }
        let module_refs = Arc::strong_count(&module).saturating_sub(4);
        if module_refs != 0 {
            return Ok(DriverUnloadResult::Busy(vec![DriverUnloadBlocker::ModuleReferences(module_refs)]));
        }
        if Arc::strong_count(&driver) > 3 || Arc::strong_count(&driver.runtime) > 1 {
            return Ok(DriverUnloadResult::Busy(vec![DriverUnloadBlocker::DriverReferences(Arc::strong_count(&driver).saturating_sub(3))]));
        }
        let mut program = program.write();
        if !failed {
            for path in [format!("\\Drivers\\{name}"), format!("\\Modules\\{name}")] {
                match OBJECT_MANAGER.unlink(path) {
                    Ok(()) | Err(OmError::NotFound) => {}
                    Err(error) => return Err(namespace_error(error)),
                }
            }
        }
        if Arc::strong_count(&driver) != 2 || Arc::strong_count(&driver.runtime) != 1 || Arc::strong_count(&module) != 3 {
            return Ok(DriverUnloadResult::Busy(vec![
                DriverUnloadBlocker::DriverReferences(Arc::strong_count(&driver).saturating_sub(2)),
                DriverUnloadBlocker::ModuleReferences(Arc::strong_count(&module).saturating_sub(3)),
            ]));
        }
        program.unload_driver(DriverUnloadPermit { module }).map_err(|error| {
            error_with_message(DriverErrorKind::DeviceError, format_args!("driver image remains mapped: {error:?}"))
        })?;
        self.drivers.lock().remove(&name);
        drop(driver);
        Ok(DriverUnloadResult::Unloaded)
    }
}
