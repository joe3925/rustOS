use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::{Any, type_name};
use core::marker::PhantomData;
use core::ops::Deref;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use crate::{EvtDriverDeviceAdd, EvtDriverProbeDevice, EvtDriverUnload};
use crate::error::DriverErrorKind;
use crate::fs::Path;
use crate::io::DeviceOps;
use crate::memory::Module;
use crate::pnp::{BootType, DeviceIds, DriverRole, PnpOps};
use spin::{Once, RwLock};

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
}

impl DriverRuntime {
    pub fn new(pkg: Arc<DriverPackage>, module: ModuleHandle, refcnt: u32) -> Self {
        Self {
            pkg,
            module,
            state: AtomicU8::new(DriverState::Loaded as u8),
            refcnt: AtomicU32::new(refcnt),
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
    pub devobj: Option<Arc<DeviceObject>>,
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
        self.upper
            .last()
            .and_then(|l| l.devobj.clone())
            .or_else(|| self.function.as_ref().and_then(|l| l.devobj.clone()))
            .or_else(|| self.lower.last().and_then(|l| l.devobj.clone()))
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
    pub pdo: RwLock<Option<Arc<DeviceObject>>>,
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
            pdo: RwLock::new(None),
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

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProtocolRef<P: Protocol> {
    vtable: &'static P::VTable,
    generation: u64,
    _protocol: PhantomData<P>,
}

impl<P: Protocol> ProtocolRef<P> {
    #[inline]
    pub fn vtable(&self) -> &'static P::VTable {
        self.vtable
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl<P: Protocol> Deref for ProtocolRef<P> {
    type Target = P::VTable;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.vtable
    }
}

pub struct ProtocolHandle<P: Protocol> {
    provider: Arc<DeviceObject>,
    vtable: &'static P::VTable,
    provider_generation: u64,
    protocol_generation: u64,
    entry_generation: u64,
    _protocol: PhantomData<P>,
}

impl<P: Protocol> ProtocolHandle<P> {
    #[inline]
    pub fn provider(&self) -> &Arc<DeviceObject> {
        &self.provider
    }

    #[inline]
    pub fn vtable(&self) -> &'static P::VTable {
        self.vtable
    }

    #[inline]
    pub fn entry_generation(&self) -> u64 {
        self.entry_generation
    }

    #[inline]
    pub fn validate(&self) -> Result<(), DriverErrorKind> {
        if self.provider.is_removed() {
            return Err(DriverErrorKind::NoSuchDevice);
        }

        if self.provider.generation() != self.provider_generation {
            return Err(DriverErrorKind::NoSuchDevice);
        }

        if self.provider.protocol_generation() != self.protocol_generation {
            return Err(DriverErrorKind::NoSuchDevice);
        }

        Ok(())
    }
}

impl<P: Protocol> Deref for ProtocolHandle<P> {
    type Target = P::VTable;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.vtable
    }
}

pub fn register_protocol<P: Protocol>(
    device: &Arc<DeviceObject>,
    vtable: &'static P::VTable,
) -> Result<(), DriverErrorKind> {
    if device.is_removed() {
        return Err(DriverErrorKind::NoSuchDevice);
    }

    if device.register_protocol::<P>(vtable) {
        Ok(())
    } else {
        Err(DriverErrorKind::InvalidParameter)
    }
}

pub fn open_protocol_to_next_lower<P: Protocol>(
    device: &Arc<DeviceObject>,
) -> Result<ProtocolHandle<P>, DriverErrorKind> {
    let mut current = device.lower_device.read().clone();

    while let Some(dev) = current {
        if let Some(handle) = try_open_protocol_on_device::<P>(&dev) {
            return Ok(handle);
        }

        current = dev.lower_device.read().clone();
    }

    Err(DriverErrorKind::NotImplemented)
}

pub fn open_protocol_at_stack_top<P: Protocol>(
    node: &Arc<DevNode>,
) -> Result<ProtocolHandle<P>, DriverErrorKind> {
    let top = {
        let stack = node.stack.read();

        stack
            .as_ref()
            .and_then(|stack| stack.get_top_device_object())
    }
    .or_else(|| node.pdo.read().clone())
    .ok_or(DriverErrorKind::NoSuchDevice)?;

    let mut current = Some(top);

    while let Some(dev) = current {
        if let Some(handle) = try_open_protocol_on_device::<P>(&dev) {
            return Ok(handle);
        }

        current = dev.lower_device.read().clone();
    }

    Err(DriverErrorKind::NotImplemented)
}

fn try_open_protocol_on_device<P: Protocol>(
    device: &Arc<DeviceObject>,
) -> Option<ProtocolHandle<P>> {
    if device.is_removed() {
        return None;
    }

    let protocol = device.find_protocol::<P>()?;

    Some(ProtocolHandle {
        provider: device.clone(),
        vtable: protocol.vtable(),
        provider_generation: device.generation(),
        protocol_generation: device.protocol_generation(),
        entry_generation: protocol.generation(),
        _protocol: PhantomData,
    })
}

#[derive(Debug)]
#[repr(C)]
pub struct DeviceObject {
    pub lower_device: RwLock<Option<Arc<DeviceObject>>>,
    pub upper_device: RwLock<Option<Weak<DeviceObject>>>,
    dev_ext: DevExtBox,
    pub ops: DeviceOps,
    pub pnp_ops: Option<PnpOps>,
    pub dispatch_tickets: AtomicU32,
    pub dev_node: Once<Weak<DevNode>>,
    pub in_queue: AtomicBool,
    started: AtomicBool,
    protocols: RwLock<Vec<ProtocolEntry>>,
    protocol_generation: AtomicU64,
    generation: AtomicU64,
}

impl DeviceObject {
    pub fn new(mut init: DeviceInit) -> Arc<Self> {
        let dev_ext = init.dev_ext_ready.take().unwrap_or_else(DevExtBox::none);

        Arc::new(Self {
            lower_device: RwLock::new(None),
            upper_device: RwLock::new(None),
            dev_ext,
            ops: init.ops,
            pnp_ops: init.pnp_ops,
            dispatch_tickets: AtomicU32::new(0),
            dev_node: Once::new(),
            in_queue: AtomicBool::new(false),
            started: AtomicBool::new(false),
            protocols: RwLock::new(Vec::new()),
            protocol_generation: AtomicU64::new(1),
            generation: AtomicU64::new(1),
        })
    }

    /// Note: because of `TypeId`, devext is only accessible from the driver binary that created it.
    pub fn try_devext<T: 'static>(&self) -> Result<&T, DevExtError> {
        self.dev_ext.inner.as_ref().ok_or(DevExtError::NotPresent)?
            .downcast_ref::<T>()
            .ok_or(DevExtError::TypeMismatch { expected: type_name::<T>() })
    }

    pub fn set_lower_upper(this: &Arc<Self>, lower: Arc<DeviceObject>) {
        *this.lower_device.write() = Some(lower.clone());
        *lower.upper_device.write() = Some(Arc::downgrade(this));
    }

    pub fn detach(this: &Arc<Self>) {
        if let Some(lower) = this.lower_device.write().take() {
            let mut upper = lower.upper_device.write();
            if upper
                .as_ref()
                .and_then(Weak::upgrade)
                .is_some_and(|candidate| Arc::ptr_eq(&candidate, this))
            {
                *upper = None;
            }
        }
        *this.upper_device.write() = None;
    }

    pub fn attach_devnode(&self, dn: &Arc<DevNode>) {
        self.dev_node.call_once(|| Arc::downgrade(dn));
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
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
        self.dev_node
            .get()
            .and_then(Weak::upgrade)
            .is_some_and(|dn| {
                matches!(
                    dn.state(),
                    DevNodeState::SurpriseRemoved | DevNodeState::Deleted
                )
            })
    }

    #[inline]
    pub fn is_started(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_started(&self, started: bool) {
        self.started.store(started, Ordering::Release);
    }

    pub fn register_protocol<P>(&self, vtable: &'static P::VTable) -> bool
    where
        P: Protocol,
    {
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

    pub fn find_protocol<P>(&self) -> Option<ProtocolRef<P>>
    where
        P: Protocol,
    {
        self.protocols
            .read()
            .iter()
            .copied()
            .find(|entry| entry.id == P::ID)
            .map(|entry| {
                let vtable = unsafe { entry.vtable.as_static::<P::VTable>() };

                ProtocolRef {
                    vtable,
                    generation: entry.generation,
                    _protocol: PhantomData,
                }
            })
    }
}

#[repr(C)]
#[derive(Debug)]
pub struct DeviceInit {
    pub ops: DeviceOps,
    pub pnp_ops: Option<PnpOps>,
    pub(crate) dev_ext_ready: Option<DevExtBox>,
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

impl<P: Protocol> ProtocolHandle<P> {
    #[inline]
    pub fn open_next_lower(&self) -> Result<ProtocolHandle<P>, DriverErrorKind> {
        open_protocol_to_next_lower::<P>(&self.provider)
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

pub fn open_public_protocol<P: Protocol>(
    node: &Arc<DevNode>,
) -> Result<ProtocolHandle<P>, DriverErrorKind> {
    if !node.stack.read().as_ref().is_some_and(|stack| stack.has_public_protocol::<P>()) {
        return Err(DriverErrorKind::NotImplemented);
    }
    open_protocol_at_stack_top::<P>(node)
}
