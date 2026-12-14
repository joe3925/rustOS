use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::AtomicBool;
use core::task::Waker;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use kernel_executor::runtime::spawn_detached;
use kernel_types::device::DeviceObject;
use kernel_types::error::{DriverErrorKind, KernelError};
use kernel_types::pnp::{DeviceError, DeviceErrorHandling, DeviceErrorOutcome, DeviceErrorSource, FaultRequirement, RemovalCause};
use spin::Mutex;
use crate::error::error_with_message;
use crate::println;
use crate::scheduling::runtime::KernelExecutorPlatform;
use super::{PnpManager, PNP_MANAGER};

struct IncidentState {
    pending: VecDeque<DeviceError>,
    dropped: u64,
    latest: u64,
    mandatory: bool,
}

pub(super) struct ErrorIncident {
    device: Arc<DeviceObject>,
    state: Mutex<IncidentState>,
    pub(super) finished: AtomicBool,
    pub(super) waiters: Mutex<Vec<Waker>>,
}

impl PnpManager {
    pub(crate) fn submit_device_error(
        &self,
        device: &Arc<DeviceObject>,
        error: KernelError,
        source: DeviceErrorSource,
        handling: DeviceErrorHandling,
    ) -> Result<u64, DriverErrorKind> {
        if device.is_removed() { return Err(DriverErrorKind::NoSuchDevice); }
        let node = device.devnode().ok_or(DriverErrorKind::NoSuchDevice)?;
        let mandatory = handling != DeviceErrorHandling::Recover
            || self.topology.lock().fatal_paths.contains(&node.instance_path);
        let key = Arc::as_ptr(device) as usize;
        let number = self.next_incident.fetch_add(1, Ordering::AcqRel);
        let mut errors = self.errors.lock();
        let spawn = !errors.contains_key(&key);
        let incident = errors.entry(key).or_insert_with(|| Arc::new(ErrorIncident {
            device: device.clone(),
            state: Mutex::new(IncidentState { pending: VecDeque::new(), dropped: 0, latest: number, mandatory: false }),
            finished: AtomicBool::new(false),
            waiters: Mutex::new(Vec::new()),
        })).clone();
        let mandatory = {
            let mut state = incident.state.lock();
            state.latest = number;
            state.mandatory |= mandatory;
            if state.pending.len() == 32 {
                state.dropped = state.dropped.saturating_add(1);
                state.mandatory = true;
            } else {
                let requirement = if state.mandatory { FaultRequirement::Remove } else { FaultRequirement::RecoveryAllowed };
                state.pending.push_back(DeviceError {
                    error, source, incident: number, generation: device.generation(), dropped_records: 0,
                    requirement,
                });
            }
            state.mandatory
        };
        unsafe { device.close_dispatch(); }
        drop(errors);
        if spawn {
            spawn_detached::<KernelExecutorPlatform, _>(async move {
                PNP_MANAGER.process_device_errors(incident).await;
            });
        }
        if mandatory { drop(self.request_removal(&node, Some(RemovalCause::DeviceFault))); }
        Ok(number)
    }

    async fn process_device_errors(&self, incident: Arc<ErrorIncident>) {
        loop {
            let fault = {
                let mut errors = self.errors.lock();
                let mut state = incident.state.lock();
                let mut fault = state.pending.pop_front();
                if let Some(fault) = fault.as_mut() {
                    fault.dropped_records = state.dropped;
                    state.dropped = 0;
                    if state.mandatory { fault.requirement = FaultRequirement::Remove; }
                } else {
                    errors.remove(&(Arc::as_ptr(&incident.device) as usize));
                    let mut waiters = incident.waiters.lock();
                    incident.finished.store(true, Ordering::Release);
                    for waiter in waiters.drain(..) { waiter.wake(); }
                }
                fault
            };
            let Some(fault) = fault else { return; };
            let device = &incident.device;
            if device.is_removed() || device.generation() != fault.generation { continue; }
            let Some(node) = device.devnode() else { continue; };
            let callback = unsafe { device.handlers() }.1.and_then(|ops| ops.device_error);
            let Some(callback) = callback else {
                incident.state.lock().mandatory = true;
                drop(self.request_removal(&node, Some(RemovalCause::DeviceFault)));
                continue;
            };
            device.wait_protocol_idle().await;
            let outcome = match unsafe { device.acquire_lifecycle() }.await {
                Ok(execution) => {
                    let result = callback(device, &fault).await;
                    drop(execution);
                    result
                }
                Err(kind) => Err(error_with_message(kind, format_args!("another lifecycle callback remains active"))),
            };
            let mut state = incident.state.lock();
            match outcome {
                Ok(DeviceErrorOutcome::Recovered) if !state.mandatory => {
                    let topology = self.topology.lock();
                    if state.latest == fault.incident && device.generation() == fault.generation
                        && !topology.frozen.contains(&(Arc::as_ptr(&node) as usize)) {
                        let _ = unsafe { device.reopen_dispatch() };
                    }
                }
                result => {
                    if let Err(error) = result { println!("[PNP] Device error callback failed: {error}"); }
                    state.mandatory = true;
                    drop(state);
                    drop(self.request_removal(&node, Some(RemovalCause::DeviceFault)));
                }
            }
        }
    }
}
