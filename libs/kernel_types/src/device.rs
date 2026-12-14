use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::{Any, type_name};
use core::future::poll_fn;
use core::marker::PhantomData;
use core::mem::take;
use core::pin::pin;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use core::task::{Poll, Waker};
use crate::{EvtDriverDeviceAdd, EvtDriverProbeDevice, EvtDriverUnload};
use crate::error::{DriverErrorKind, ErrorKind, KernelError};
use crate::fs::Path;
use crate::io::DeviceOps;
use crate::memory::Module;
use crate::pnp::{BootType, DeviceIds, DriverRole, DriverUnloadPolicy, PnpOps};
use kernel_sync::queues::waiter_queue::WaiterQueue;
use spin::{Mutex, Once, RwLock};

const DISPATCH_WAITED: usize = 4;
const DISPATCH_COUNT: usize = 8;

pub type ModuleHandle = Arc<RwLock<Module>>;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevNodeState {
    Empty,
    Initialized,
    DriversBound,
    Started,
    Stopped,
    SurpriseRemoved,
    Deleted,
    Faulted,
}

#[repr(C)]
#[derive(Debug, Clone)]
pub struct DriverPackage {
    pub name: String,
    pub image_path: Path,
    pub toml_path: String,
    pub start: BootType,
    pub role: DriverRole,
    pub unload: DriverUnloadPolicy,
    pub hwids: Vec<String>,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DriverState {
    Loaded,
    Continue,
    Started,
    Stopped,
    Failed,
}

#[repr(C)]
#[derive(Debug)]
pub struct DriverRuntime {
    pub pkg: Arc<DriverPackage>,
    pub module: ModuleHandle,
    state: AtomicU8,
    pub refcnt: AtomicU32,
    bindings_closed: AtomicBool,
    shutdown_complete: AtomicBool,
}

impl DriverRuntime {
    pub fn bindings_open(&self) -> bool { !self.bindings_closed.load(Ordering::Acquire) }
    pub unsafe fn close_bindings(&self) { self.bindings_closed.store(true, Ordering::Release); }
    pub fn shutdown_complete(&self) -> bool { self.shutdown_complete.load(Ordering::Acquire) }
    pub unsafe fn finish_shutdown(&self) { self.shutdown_complete.store(true, Ordering::Release); }

    pub fn new(pkg: Arc<DriverPackage>, module: ModuleHandle, refcnt: u32) -> Self {
        Self {
            pkg,
            module,
            state: AtomicU8::new(DriverState::Loaded as u8),
            refcnt: AtomicU32::new(refcnt),
            bindings_closed: AtomicBool::new(false),
            shutdown_complete: AtomicBool::new(false),
        }
    }

    pub fn set_state(&self, next: DriverState) -> Result<(), DriverState> {
        let mut current = self.get_state();
        loop {
            if current == next {
                return Ok(());
            }
            if !matches!((current, next),
                (DriverState::Loaded, DriverState::Continue | DriverState::Started | DriverState::Failed)
                    | (DriverState::Continue, DriverState::Started | DriverState::Failed)
                    | (DriverState::Started, DriverState::Stopped | DriverState::Failed)
                    | (DriverState::Stopped, DriverState::Started | DriverState::Failed)
            ) {
                return Err(current);
            }
            match self.state.compare_exchange(current as u8, next as u8, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(()),
                Err(_) => current = self.get_state(),
            }
        }
    }

    pub fn get_state(&self) -> DriverState {
        match self.state.load(Ordering::Acquire) {
            0 => DriverState::Loaded,
            1 => DriverState::Continue,
            2 => DriverState::Started,
            3 => DriverState::Stopped,
            4 => DriverState::Failed,
            _ => DriverState::Failed,
        }
    }
}

#[repr(C)]
#[derive(Debug)]
pub struct DriverObject {
    pub runtime: Arc<DriverRuntime>,
    pub driver_name: String,
    pub flags: u32,
    pub evt_device_add: RwLock<Option<EvtDriverDeviceAdd>>,
    pub evt_probe_device: RwLock<Option<EvtDriverProbeDevice>>,
    pub evt_driver_unload: RwLock<Option<EvtDriverUnload>>,
}

impl DriverObject {
    pub fn set_device_add(&self, callback: EvtDriverDeviceAdd) {
        *self.evt_device_add.write() = Some(callback);
    }

    pub fn set_probe_device(&self, callback: EvtDriverProbeDevice) {
        *self.evt_probe_device.write() = Some(callback);
    }

    pub fn set_unload(&self, callback: EvtDriverUnload) {
        *self.evt_driver_unload.write() = Some(callback);
    }

    pub fn allocate(runtime: Arc<DriverRuntime>, driver_name: String) -> Arc<Self> {
        Arc::new(Self {
            runtime,
            driver_name,
            flags: 0,
            evt_device_add: RwLock::new(None),
            evt_probe_device: RwLock::new(None),
            evt_driver_unload: RwLock::new(None),
        })
    }


}

#[repr(C)]
#[derive(Debug, Clone)]
pub struct StackLayer {
    pub driver: Arc<DriverObject>,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StackRole {
    Pdo,
    LowerFilter,
    Function,
    UpperFilter,
}

#[derive(Debug, Clone)]
pub struct AttachedLayer {
    pub role: StackRole,
    pub device: Arc<DeviceObject>,
    pub driver: Option<Arc<DriverObject>>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicProtocol {
    pub id: ProtocolId,
}

#[repr(C)]
#[derive(Debug)]
pub struct DeviceStack {
    pub pdo_bus_service: Option<String>,
    pub lower: Vec<StackLayer>,
    pub function: Option<StackLayer>,
    pub upper: Vec<StackLayer>,
    pub public_protocols: Vec<PublicProtocol>,
    attached: Arc<[AttachedLayer]>,
}

impl Default for DeviceStack {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceStack {
    pub fn new() -> Self {
        Self {
            pdo_bus_service: None,
            lower: Vec::new(),
            function: None,
            upper: Vec::new(),
            public_protocols: Vec::new(),
            attached: Arc::from([]),
        }
    }

    #[inline]
    pub fn has_public_protocol<P: Protocol>(&self) -> bool {
        self.public_protocols.iter().any(|p| p.id == P::ID)
    }

    #[inline]
    pub fn publish_protocol<P: Protocol>(&mut self) -> bool {
        if self.has_public_protocol::<P>() {
            return false;
        }

        self.public_protocols.push(PublicProtocol { id: P::ID });

        true
    }

    pub fn get_top_device_object(&self) -> Option<Arc<DeviceObject>> {
        self.attached.last().map(|layer| layer.device.clone())
    }

    pub fn snapshot(&self) -> Arc<[AttachedLayer]> {
        self.attached.clone()
    }

    pub unsafe fn attach(&mut self, layer: AttachedLayer) -> Result<(), DriverErrorKind> {
        if self.attached.iter().any(|existing| {
            Arc::ptr_eq(&existing.device, &layer.device)
                || (existing.role == layer.role
                    && matches!(layer.role, StackRole::Pdo | StackRole::Function))
        }) || self.attached.last().is_some_and(|last| last.role > layer.role)
            || (self.attached.is_empty() && layer.role != StackRole::Pdo)
        {
            return Err(DriverErrorKind::InvalidParameter);
        }
        let mut attached = self.attached.to_vec();
        attached.push(layer);
        self.attached = attached.into();
        Ok(())
    }

    pub unsafe fn detach_top(&mut self, device: &Arc<DeviceObject>) -> Result<(), DriverErrorKind> {
        if !self.attached.last().is_some_and(|layer| Arc::ptr_eq(&layer.device, device)) {
            return Err(DriverErrorKind::InvalidParameter);
        }
        self.attached = Arc::from(&self.attached[..self.attached.len() - 1]);
        Ok(())
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct DevNode {
    pub name: String,
    pub parent: Once<Weak<DevNode>>,
    pub children: RwLock<Vec<Arc<DevNode>>>,
    pub instance_path: String,
    pub ids: DeviceIds,
    pub class: Option<String>,
    state: AtomicU8,
    pub stack: RwLock<Option<DeviceStack>>,
}

impl DevNode {
    pub fn new(
        name: String,
        instance_path: String,
        ids: DeviceIds,
        class: Option<String>,
        parent: Option<&Arc<Self>>,
    ) -> Arc<Self> {
        let parent_once = Once::new();
        if let Some(parent) = parent {
            parent_once.call_once(|| Arc::downgrade(parent));
        }
        Arc::new(Self {
            name,
            parent: parent_once,
            children: RwLock::new(Vec::new()),
            instance_path,
            ids,
            class,
            state: AtomicU8::new(DevNodeState::Initialized as u8),
            stack: RwLock::new(Some(DeviceStack::new())),
        })
    }

    pub fn set_state(&self, next: DevNodeState) -> Result<(), DevNodeState> {
        let mut current = self.state();
        loop {
            if current == next {
                return Ok(());
            }
            if !matches!((current, next),
                (DevNodeState::Empty, DevNodeState::Initialized)
                    | (DevNodeState::Initialized, DevNodeState::DriversBound | DevNodeState::Faulted | DevNodeState::Deleted)
                    | (DevNodeState::DriversBound, DevNodeState::Started | DevNodeState::Stopped | DevNodeState::Faulted)
                    | (DevNodeState::Started, DevNodeState::Stopped | DevNodeState::SurpriseRemoved | DevNodeState::Faulted)
                    | (DevNodeState::Stopped, DevNodeState::Initialized | DevNodeState::DriversBound | DevNodeState::Started | DevNodeState::Deleted | DevNodeState::Faulted)
                    | (DevNodeState::SurpriseRemoved, DevNodeState::Deleted)
                    | (DevNodeState::Faulted, DevNodeState::Initialized | DevNodeState::DriversBound | DevNodeState::Deleted)
            ) {
                return Err(current);
            }
            match self.state.compare_exchange(current as u8, next as u8, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(()),
                Err(_) => current = self.state(),
            }
        }
    }

    #[inline]
    pub fn state(&self) -> DevNodeState {
        match self.state.load(Ordering::Acquire) {
            0 => DevNodeState::Empty,
            1 => DevNodeState::Initialized,
            2 => DevNodeState::DriversBound,
            3 => DevNodeState::Started,
            4 => DevNodeState::Stopped,
            5 => DevNodeState::SurpriseRemoved,
            6 => DevNodeState::Deleted,
            7 => DevNodeState::Faulted,
            _ => DevNodeState::Faulted,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProtocolId(pub u128);

/// Safety: for a given `ID`, `VTable` must always be the same layout.
pub unsafe trait Protocol: 'static {
    const ID: ProtocolId;

    type VTable: Sync + 'static;
}

#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
struct ErasedProtocolVtable {
    ptr: NonNull<()>,
}

impl ErasedProtocolVtable {
    #[inline]
    fn from_static<T: Sync + 'static>(vtable: &'static T) -> Self {
        Self {
            ptr: NonNull::from(vtable).cast(),
        }
    }

    #[inline]
    unsafe fn as_static<T: Sync + 'static>(self) -> &'static T {
        unsafe { self.ptr.cast::<T>().as_ref() }
    }
}

unsafe impl Send for ErasedProtocolVtable {}
unsafe impl Sync for ErasedProtocolVtable {}

#[derive(Debug, Clone, Copy)]
struct ProtocolEntry {
    id: ProtocolId,
    vtable: ErasedProtocolVtable,
    generation: u64,
}

#[derive(Debug)]
pub struct ProtocolDependency {
    pub consumer: Weak<DeviceObject>,
    pub provider: Weak<DeviceObject>,
    pub consumer_generation: u64,
    pub provider_generation: u64,
}

pub struct ProtocolBinding {
    provider: Arc<DeviceObject>,
    consumer: Weak<DeviceObject>,
    consumer_generation: u64,
    provider_generation: u64,
    entry: ProtocolEntry,
    dependency: Option<Arc<ProtocolDependency>>,
}

pub struct ProtocolHandle<P: Protocol> {
    pub(crate) provider: Arc<DeviceObject>,
    pub(crate) vtable: &'static P::VTable,
    consumer: Weak<DeviceObject>,
    consumer_generation: u64,
    provider_generation: u64,
    entry_generation: u64,
    dependency: Option<Arc<ProtocolDependency>>,
    _protocol: PhantomData<P>,
}

pub(crate) struct ProtocolDispatch<'a> {
    device: &'a DeviceObject,
}

impl Drop for ProtocolDispatch<'_> {
    fn drop(&mut self) {
        if self.device.protocol_calls.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.device.protocol_idle.notify_all();
        }
    }
}

impl<P: Protocol> Clone for ProtocolHandle<P> {
    fn clone(&self) -> Self {
        Self {
            provider: self.provider.clone(), vtable: self.vtable,
            consumer: self.consumer.clone(), consumer_generation: self.consumer_generation,
            provider_generation: self.provider_generation, entry_generation: self.entry_generation,
            dependency: self.dependency.clone(), _protocol: PhantomData,
        }
    }
}

impl<P: Protocol> ProtocolHandle<P> {
    pub(crate) fn acquire(&self) -> Result<(DeviceDispatch<'_>, ProtocolDispatch<'_>), KernelError> {
        self.provider.protocol_calls.fetch_add(1, Ordering::AcqRel);
        let protocol = ProtocolDispatch { device: &self.provider };
        let dispatch = self.provider.acquire_dispatch()
            .map_err(|kind| KernelError::from_parts(ErrorKind::Driver(kind), None, None))?;
        self.validate().map_err(|kind| KernelError::from_parts(ErrorKind::Driver(kind), None, None))?;
        Ok((dispatch, protocol))
    }

    pub fn entry_generation(&self) -> u64 {
        self.entry_generation
    }

    pub fn validate(&self) -> Result<(), DriverErrorKind> {
        let consumer = self.consumer.upgrade().ok_or(DriverErrorKind::NoSuchDevice)?;
        if consumer.is_removed() || consumer.generation() != self.consumer_generation
            || self.provider.is_removed() || self.provider.generation() != self.provider_generation
            || !self.provider.protocols.read().iter().any(|entry| entry.id == P::ID && entry.generation == self.entry_generation)
        {
            return Err(DriverErrorKind::NoSuchDevice);
        }
        Ok(())
    }
}

unsafe extern "C" {
    fn pnp_open_protocol(
        consumer: &Arc<DeviceObject>,
        node: Option<&Arc<DevNode>>,
        id: ProtocolId,
        public: bool,
    ) -> Result<ProtocolBinding, DriverErrorKind>;
}

impl ProtocolBinding {
    fn typed<P: Protocol>(self) -> Result<ProtocolHandle<P>, DriverErrorKind> {
        if self.entry.id != P::ID {
            return Err(DriverErrorKind::InvalidParameter);
        }
        Ok(ProtocolHandle {
            provider: self.provider, consumer: self.consumer, consumer_generation: self.consumer_generation,
            vtable: unsafe { self.entry.vtable.as_static::<P::VTable>() },
            provider_generation: self.provider_generation, entry_generation: self.entry.generation,
            dependency: self.dependency, _protocol: PhantomData,
        })
    }
}

pub fn register_protocol<P: Protocol>(device: &Arc<DeviceObject>, vtable: &'static P::VTable) -> Result<(), DriverErrorKind> {
    let _dispatch = device.acquire_dispatch()?;
    if device.register_protocol::<P>(vtable) { Ok(()) } else { Err(DriverErrorKind::InvalidParameter) }
}

pub fn open_protocol_to_next_lower<P: Protocol>(consumer: &Arc<DeviceObject>) -> Result<ProtocolHandle<P>, DriverErrorKind> {
    unsafe { pnp_open_protocol(consumer, None, P::ID, false) }?.typed()
}

pub fn open_protocol_at_stack_top<P: Protocol>(consumer: &Arc<DeviceObject>, node: &Arc<DevNode>) -> Result<ProtocolHandle<P>, DriverErrorKind> {
    unsafe { pnp_open_protocol(consumer, Some(node), P::ID, false) }?.typed()
}

#[derive(Debug)]
#[repr(C)]
pub struct DeviceObject {
    dev_ext: DevExtBox,
    ops: DeviceOps,
    pnp_ops: Option<PnpOps>,
    dev_node: Once<Weak<DevNode>>,
    started: AtomicBool,
    admission: AtomicUsize,
    lifecycle_active: AtomicBool,
    protocols: RwLock<Vec<ProtocolEntry>>,
    protocol_generation: AtomicU64,
    protocol_calls: AtomicUsize,
    protocol_idle: WaiterQueue,
    generation: AtomicU64,
    idle_waiter: WaiterQueue,
    tasks: Mutex<(bool, Vec<Arc<DeviceTaskState>>)>,
    task_stop: AtomicBool,
    owner: Once<Arc<DriverObject>>,
}

impl DeviceObject {
    pub fn devnode(&self) -> Option<Arc<DevNode>> {
        self.dev_node.get().and_then(Weak::upgrade)
    }

    pub fn owner(&self) -> Option<&Arc<DriverObject>> {
        self.owner.get()
    }

    pub unsafe fn handlers(&self) -> (&DeviceOps, Option<&PnpOps>) {
        (&self.ops, self.pnp_ops.as_ref())
    }

    pub fn new(mut init: DeviceInit) -> Arc<Self> {
        let dev_ext = init.dev_ext_ready.take().unwrap_or_else(DevExtBox::none);

        Arc::new(Self {
            dev_ext,
            ops: init.ops,
            pnp_ops: init.pnp_ops,
            dev_node: Once::new(),
            started: AtomicBool::new(false),
            admission: AtomicUsize::new(0),
            lifecycle_active: AtomicBool::new(false),
            protocols: RwLock::new(Vec::new()),
            protocol_generation: AtomicU64::new(1),
            protocol_calls: AtomicUsize::new(0),
            protocol_idle: WaiterQueue::new(),
            generation: AtomicU64::new(1),
            idle_waiter: WaiterQueue::new(),
            tasks: Mutex::new((false, Vec::new())),
            task_stop: AtomicBool::new(false),
            owner: Once::new(),
        })
    }

    /// Note: because of `TypeId`, devext is only accessible from the driver binary that created it.
    pub fn try_devext<T: 'static>(&self) -> Result<&T, DevExtError> {
        self.dev_ext.inner.as_ref().ok_or(DevExtError::NotPresent)?
            .downcast_ref::<T>()
            .ok_or(DevExtError::TypeMismatch { expected: type_name::<T>() })
    }

    pub fn lower(&self) -> Option<Arc<DeviceObject>> {
        let node = self.dev_node.get()?.upgrade()?;
        let stack = node.stack.read();
        let snapshot = stack.as_ref()?.snapshot();
        let index = snapshot.iter().position(|layer| core::ptr::eq(layer.device.as_ref(), self))?;
        index.checked_sub(1).map(|index| snapshot[index].device.clone())
    }

    pub fn attach_devnode(&self, dn: &Arc<DevNode>) {
        self.dev_node.call_once(|| Arc::downgrade(dn));
    }

    pub unsafe fn attach_owner(&self, driver: &Arc<DriverObject>) {
        self.owner.call_once(|| driver.clone());
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    #[inline]
    pub fn acquire_dispatch(&self) -> Result<DeviceDispatch<'_>, DriverErrorKind> {
        let mut current = self.admission.load(Ordering::Acquire);
        loop {
            if current & 2 != 0 {
                return Err(DriverErrorKind::NoSuchDevice);
            }
            if current & 1 != 0 {
                return Err(DriverErrorKind::DeviceRemoving);
            }
            let next = current.checked_add(DISPATCH_COUNT).ok_or(DriverErrorKind::InsufficientResources)?;
            match self.admission.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(DeviceDispatch { device: self, lifecycle: false }),
                Err(actual) => current = actual,
            }
        }
    }

    pub async unsafe fn acquire_lifecycle(&self) -> Result<DeviceDispatch<'_>, DriverErrorKind> {
        let mut waiter = pin!(self.idle_waiter.registration());
        poll_fn(|context| waiter.as_mut().poll_until(context, || {
            if self.lifecycle_active.swap(true, Ordering::AcqRel) {
                self.admission.fetch_or(DISPATCH_WAITED, Ordering::AcqRel);
                return None;
            }
            let mut current = self.admission.load(Ordering::Acquire);
            loop {
                if current & 2 != 0 {
                    self.lifecycle_active.store(false, Ordering::Release);
                    self.idle_waiter.notify_all();
                    return Some(Err(DriverErrorKind::NoSuchDevice));
                }
                let Some(next) = current.checked_add(DISPATCH_COUNT) else {
                    self.lifecycle_active.store(false, Ordering::Release);
                    self.idle_waiter.notify_all();
                    return Some(Err(DriverErrorKind::InsufficientResources));
                };
                match self.admission.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return Some(Ok(DeviceDispatch { device: self, lifecycle: true })),
                    Err(actual) => current = actual,
                }
            }
        })).await
    }

    pub unsafe fn close_dispatch(&self) {
        self.admission.fetch_or(1, Ordering::AcqRel);
    }

    pub unsafe fn register_task(&self) -> Result<Arc<DeviceTaskState>, DriverErrorKind> {
        let _dispatch = self.acquire_dispatch()?;
        if self.owner().is_some_and(|owner| !owner.runtime.bindings_open()) { return Err(DriverErrorKind::DeviceRemoving); }
        let mut tasks = self.tasks.lock();
        if tasks.0 { return Err(DriverErrorKind::DeviceRemoving); }
        tasks.1.retain(|task| !task.done.load(Ordering::Acquire));
        let task = Arc::new(DeviceTaskState { done: AtomicBool::new(false), waiter: Mutex::new(Vec::new()) });
        tasks.1.push(task.clone());
        Ok(task)
    }

    pub unsafe fn stop_tasks(&self) {
        self.tasks.lock().0 = true;
        self.task_stop.store(true, Ordering::Release);
    }

    pub async fn join_tasks(&self) {
        let tasks = self.tasks.lock().1.clone();
        for task in tasks {
            poll_fn(|context| {
                let mut waiter = task.waiter.lock();
                if task.done.load(Ordering::Acquire) {
                    Poll::Ready(())
                } else {
                    if !waiter.iter().any(|waker| waker.will_wake(context.waker())) {
                        waiter.push(context.waker().clone());
                    }
                    Poll::Pending
                }
            }).await;
        }
        self.tasks.lock().1.retain(|task| !task.done.load(Ordering::Acquire));
    }

    pub unsafe fn reopen_dispatch(&self) -> Result<(), DriverErrorKind> {
        let mut current = self.admission.load(Ordering::Acquire);
        loop {
            if current & 2 != 0 {
                return Err(DriverErrorKind::NoSuchDevice);
            }
            match self.admission.compare_exchange_weak(current, current & !1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(()),
                Err(actual) => current = actual,
            }
        }
    }

    pub fn active_dispatches(&self) -> usize {
        self.admission.load(Ordering::Acquire) >> 3
    }

    pub fn dispatch_idle(&self) -> bool {
        self.active_dispatches() == 0
    }

    #[inline]
    fn release_dispatch(&self) {
        let previous = self.admission.fetch_sub(DISPATCH_COUNT, Ordering::AcqRel);
        if previous >> 3 == 1 && previous & DISPATCH_WAITED != 0 {
            self.idle_waiter.notify_all();
        }
    }

    pub async fn wait_dispatch_idle(&self) {
        self.admission.fetch_or(DISPATCH_WAITED, Ordering::AcqRel);
        let mut waiter = pin!(self.idle_waiter.registration());
        poll_fn(|context| waiter.as_mut().poll_until(context, || {
            self.dispatch_idle().then_some(())
        })).await
    }

    pub async fn wait_protocol_idle(&self) {
        let mut waiter = pin!(self.protocol_idle.registration());
        poll_fn(|context| waiter.as_mut().poll_until(context, || {
            (self.protocol_calls.load(Ordering::Acquire) == 0).then_some(())
        })).await
    }

    pub unsafe fn finish_removed(&self) -> Result<(), DriverErrorKind> {
        self.admission.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            (current & !DISPATCH_WAITED == 1).then_some(current | 2)
        }).map_err(|_| DriverErrorKind::DeviceNotReady)?;
        self.started.store(false, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.protocols.write().clear();
        self.bump_protocol_generation();
        Ok(())
    }

    #[inline]
    pub fn protocol_generation(&self) -> u64 {
        self.protocol_generation.load(Ordering::Acquire)
    }

    #[inline]
    fn bump_protocol_generation(&self) -> u64 {
        self.protocol_generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    #[inline]
    pub fn is_removed(&self) -> bool {
        self.admission.load(Ordering::Acquire) & 2 != 0
    }

    #[inline]
    pub fn is_started(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_started(&self, started: bool) {
        self.started.store(started, Ordering::Release);
    }

    fn register_protocol<P>(&self, vtable: &'static P::VTable) -> bool
    where
        P: Protocol,
    {
        let Ok(_dispatch) = self.acquire_dispatch() else { return false; };
        if self.owner().is_some_and(|owner| !owner.runtime.bindings_open()) { return false; }
        let mut protocols = self.protocols.write();

        if protocols.iter().any(|entry| entry.id == P::ID) {
            return false;
        }

        let generation = self.bump_protocol_generation();

        protocols.push(ProtocolEntry {
            id: P::ID,
            vtable: ErasedProtocolVtable::from_static(vtable),
            generation,
        });

        true
    }

    pub unsafe fn bind_protocol(
        self: &Arc<Self>, consumer: &Arc<DeviceObject>, id: ProtocolId,
        dependency: Option<Arc<ProtocolDependency>>,
    ) -> Result<ProtocolBinding, DriverErrorKind> {
        let _dispatch = self.acquire_dispatch()?;
        let entry = self.protocols.read().iter().copied().find(|entry| entry.id == id)
            .ok_or(DriverErrorKind::NotImplemented)?;
        Ok(ProtocolBinding {
            provider: self.clone(), consumer: Arc::downgrade(consumer), consumer_generation: consumer.generation(),
            provider_generation: self.generation(), entry, dependency,
        })
    }

    pub fn has_protocol(&self, id: ProtocolId) -> bool {
        self.protocols.read().iter().any(|entry| entry.id == id)
    }

}

#[repr(C)]
#[derive(Debug)]
pub struct DeviceInit {
    pub ops: DeviceOps,
    pub pnp_ops: Option<PnpOps>,
    pub(crate) dev_ext_ready: Option<DevExtBox>,
}

pub struct DeviceDispatch<'a> {
    device: &'a DeviceObject,
    lifecycle: bool,
}

impl Drop for DeviceDispatch<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.lifecycle {
            self.device.lifecycle_active.store(false, Ordering::Release);
            self.device.idle_waiter.notify_all();
        }
        self.device.release_dispatch();
    }
}

#[derive(Debug)]
pub struct DeviceTaskState {
    done: AtomicBool,
    waiter: Mutex<Vec<Waker>>,
}

impl DeviceTaskState {
    pub unsafe fn complete(&self) {
        self.done.store(true, Ordering::Release);
        let waiters = take(&mut *self.waiter.lock());
        for waiter in waiters { waiter.wake(); }
    }
}

impl DeviceInit {
    pub fn new() -> Self {
        Self {
            ops: DeviceOps::empty(),
            pnp_ops: None,
            dev_ext_ready: None,
        }
    }

    pub fn with_pnp(pnp_ops: Option<PnpOps>) -> Self {
        let mut init = Self::new();
        init.pnp_ops = pnp_ops;
        init
    }

    pub fn set_dev_ext_from<T: 'static + Send + Sync>(&mut self, value: T) {
        self.dev_ext_ready = Some(DevExtBox::from_value(value));
    }

    pub fn set_dev_ext_default<T: Default + 'static + Send + Sync>(&mut self) {
        self.set_dev_ext_from::<T>(T::default());
    }
}

impl Default for DeviceInit {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
#[repr(u32)]
pub enum DevExtError {
    NotPresent,
    TypeMismatch { expected: &'static str },
}

#[repr(C)]
#[derive(Debug)]
pub(crate) struct DevExtBox {
    inner: Option<Box<dyn Any + Send + Sync>>,
}

impl DevExtBox {
    pub fn none() -> Self {
        Self { inner: None }
    }

    pub fn from_value<T: 'static + Send + Sync>(value: T) -> Self {
        Self { inner: Some(Box::new(value)) }
    }
}

pub fn publish_stack_protocol<P: Protocol>(node: &Arc<DevNode>) -> Result<(), DriverErrorKind> {
    let mut stack = node.stack.write();

    let Some(stack) = stack.as_mut() else {
        return Err(DriverErrorKind::NoSuchDevice);
    };

    if stack.publish_protocol::<P>() {
        Ok(())
    } else {
        Err(DriverErrorKind::InvalidParameter)
    }
}

pub fn open_public_protocol<P: Protocol>(consumer: &Arc<DeviceObject>, node: &Arc<DevNode>) -> Result<ProtocolHandle<P>, DriverErrorKind> {
    unsafe { pnp_open_protocol(consumer, Some(node), P::ID, true) }?.typed()
}
