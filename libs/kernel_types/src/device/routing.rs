use super::{AttachedLayer, DevNode, DeviceObject, StackLayer, StackRole};
use crate::error::{DriverErrorKind, ErrorKind, KernelError};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::marker::PhantomData;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;
use spin::RwLock;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProtocolId(pub u128);

pub unsafe trait Protocol: Sized + From<ProtocolHandle<Self>> + 'static {
    const ID: ProtocolId;
    type VTable: Sync + 'static;

    fn register_ext<T: Send + Sync + 'static>(device: &Arc<DeviceObject>) -> Result<(), DriverErrorKind>
    where
        Self: ProtocolProvider<T>,
    {
        Self::register_field::<T, T>(device, |ext| ext)
    }

    fn register_field<E: Send + Sync + 'static, T: Sync + 'static>(
        device: &Arc<DeviceObject>,
        field: for<'a> fn(&'a E) -> &'a T,
    ) -> Result<(), DriverErrorKind>
    where
        Self: ProtocolProvider<T>,
    {
        let _dispatch = device.acquire_dispatch()?;
        let ext = device.try_devext::<E>().map_err(|_| DriverErrorKind::InvalidParameter)?;
        register::<Self, T>(device, NonNull::from(field(ext)), None)
    }

    fn register_owned<T: Send + Sync + 'static>(
        device: &Arc<DeviceObject>,
        value: T,
    ) -> Result<(), DriverErrorKind>
    where
        Self: ProtocolProvider<T>,
    {
        let _dispatch = device.acquire_dispatch()?;
        let owned = Arc::new(value);
        register::<Self, T>(device, NonNull::from(owned.as_ref()), Some(owned))
    }

    fn activate(device: &Arc<DeviceObject>) -> Result<(), DriverErrorKind> {
        set_protocol_active::<Self>(device, true)
    }

    fn deactivate(device: &Arc<DeviceObject>) -> Result<(), DriverErrorKind> {
        set_protocol_active::<Self>(device, false)
    }

    fn unregister(device: &Arc<DeviceObject>) -> Result<(), DriverErrorKind> {
        let _dispatch = device.acquire_dispatch()?;
        let node = device.devnode();
        let entry = {
            let _routes = node.as_ref().map(|node| node.routes.lock());
            let mut protocols = device.protocols.write();
            let index = protocols.iter().position(|e| e.id == Self::ID)
                .ok_or(DriverErrorKind::NotImplemented)?;
            if protocols[index].active {
                return Err(DriverErrorKind::DeviceNotReady);
            }
            let entry = protocols.swap_remove(index);
            device.bump_protocol_generation();
            entry
        };
        drop(entry);
        Ok(())
    }

    fn open_lower(consumer: &Arc<DeviceObject>) -> Result<Self, DriverErrorKind> {
        let node = consumer.devnode().ok_or(DriverErrorKind::NoSuchDevice)?;
        open(consumer, &node, true, false)
    }

    fn open_top(consumer: &Arc<DeviceObject>, node: &Arc<DevNode>) -> Result<Self, DriverErrorKind> {
        open(consumer, node, false, false)
    }

    fn open_public(consumer: &Arc<DeviceObject>, node: &Arc<DevNode>) -> Result<Self, DriverErrorKind> {
        open(consumer, node, false, true)
    }
}

pub unsafe trait ProtocolProvider<T: Sync + 'static>: Protocol {
    const TABLE: &'static Self::VTable;
}

#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
pub struct ProtocolReceiver(NonNull<()>);

impl ProtocolReceiver {
    pub unsafe fn get<T>(&self) -> &T {
        unsafe { self.0.cast::<T>().as_ref() }
    }
}

#[derive(Debug, Clone)]
pub(super) struct ProtocolEntry {
    id: ProtocolId,
    vtable: NonNull<()>,
    receiver: ProtocolReceiver,
    _owned: Option<Arc<dyn Any + Send + Sync>>,
    generation: u64,
    active: bool,
}

unsafe impl Send for ProtocolEntry {}
unsafe impl Sync for ProtocolEntry {}

#[derive(Debug)]
pub struct ProtocolDependency {
    pub consumer: Weak<DeviceObject>,
    pub provider: Weak<DeviceObject>,
    pub consumer_generation: u64,
    pub provider_generation: u64,
}

unsafe extern "C" {
    fn pnp_bind_dependency(
        consumer: &Arc<DeviceObject>,
        provider: &Arc<DeviceObject>,
    ) -> Result<Option<Arc<ProtocolDependency>>, DriverErrorKind>;
}

#[derive(Debug)]
struct Binding {
    entry: ProtocolEntry,
    provider: Arc<DeviceObject>,
    generation: u64,
    _dependency: Option<Arc<ProtocolDependency>>,
}

#[derive(Debug)]
pub(super) struct ProtocolRoute {
    consumer: Weak<DeviceObject>,
    generation: u64,
    id: ProtocolId,
    lower: bool,
    target: RwLock<Option<Arc<Binding>>>,
}

impl ProtocolRoute {
    fn resolve(
        &self,
        consumer: &Arc<DeviceObject>,
        layers: &[AttachedLayer],
        change: Option<(&Arc<DeviceObject>, bool)>,
    ) -> Result<Option<Arc<Binding>>, DriverErrorKind> {
        let limit = if self.lower {
            layers.iter().position(|l| Arc::ptr_eq(&l.device, consumer)).unwrap_or(layers.len())
        } else {
            layers.len()
        };
        for layer in layers[..limit].iter().rev() {
            let provider = &layer.device;
            let entry = provider.protocols.read().iter().find(|e| e.id == self.id).cloned();
            let Some(entry) = entry else { continue };
            let active = change.filter(|(device, _)| Arc::ptr_eq(device, provider))
                .map_or(entry.active, |(_, active)| active);
            if !active {
                continue;
            }
            if let Some(binding) = self.target.read().as_ref()
                && Arc::ptr_eq(&binding.provider, provider)
                && binding.generation == provider.generation()
                && binding.entry.generation == entry.generation
            {
                return Ok(Some(binding.clone()));
            }
            let dependency = unsafe { pnp_bind_dependency(consumer, provider) }?;
            return Ok(Some(Arc::new(Binding {
                generation: provider.generation(),
                provider: provider.clone(),
                entry,
                _dependency: dependency,
            })));
        }
        Ok(None)
    }
}

pub struct ProtocolHandle<P: Protocol> {
    route: Arc<ProtocolRoute>,
    marker: PhantomData<fn() -> P>,
}

impl<P: Protocol> Clone for ProtocolHandle<P> {
    fn clone(&self) -> Self {
        Self { route: self.route.clone(), marker: PhantomData }
    }
}

pub struct ProtocolCall<P: Protocol> {
    binding: Arc<Binding>,
    marker: PhantomData<fn() -> P>,
}

impl<P: Protocol> Drop for ProtocolCall<P> {
    fn drop(&mut self) {
        let device = &self.binding.provider;
        if device.protocol_calls.fetch_sub(1, Ordering::AcqRel) == 1 {
            device.protocol_idle.notify_all();
        }
        device.release_dispatch();
    }
}

impl<P: Protocol> ProtocolCall<P> {
    pub fn parts(&self) -> (&ProtocolReceiver, &P::VTable) {
        let table = unsafe { self.binding.entry.vtable.cast::<P::VTable>().as_ref() };
        (&self.binding.entry.receiver, table)
    }
}

impl<P: Protocol> ProtocolHandle<P> {
    pub fn entry_generation(&self) -> u64 {
        self.route.target.read().as_ref().map_or(0, |binding| binding.entry.generation)
    }

    pub fn validate(&self) -> Result<(), DriverErrorKind> {
        let target = self.route.target.read();
        self.checked(target.as_ref()).map(|_| ())
    }

    #[inline]
    fn checked<'a>(&self, target: Option<&'a Arc<Binding>>) -> Result<&'a Arc<Binding>, DriverErrorKind> {
        let binding = target.ok_or(DriverErrorKind::NotImplemented)?;
        let consumer = self.route.consumer.upgrade().ok_or(DriverErrorKind::NoSuchDevice)?;
        if consumer.is_removed() || consumer.generation() != self.route.generation
            || binding.provider.is_removed() || binding.provider.generation() != binding.generation
        {
            return Err(DriverErrorKind::NoSuchDevice);
        }
        Ok(binding)
    }

    #[inline]
    pub fn acquire(&self) -> Result<ProtocolCall<P>, KernelError> {
        let error = |kind| KernelError::from_parts(ErrorKind::Driver(kind), None, None);
        let target = self.route.target.read();
        let binding = self.checked(target.as_ref()).map_err(error)?;
        binding.provider.reserve_dispatch().map_err(error)?;
        binding.provider.protocol_calls.fetch_add(1, Ordering::AcqRel);
        Ok(ProtocolCall { binding: binding.clone(), marker: PhantomData })
    }
}

fn register<P: ProtocolProvider<T>, T: Sync + 'static>(
    device: &Arc<DeviceObject>,
    receiver: NonNull<T>,
    owned: Option<Arc<dyn Any + Send + Sync>>,
) -> Result<(), DriverErrorKind> {
    if device.owner().is_some_and(|owner| !owner.runtime.bindings_open()) {
        return Err(DriverErrorKind::DeviceRemoving);
    }
    let mut protocols = device.protocols.write();
    if protocols.iter().any(|entry| entry.id == P::ID) {
        return Err(DriverErrorKind::InvalidParameter);
    }
    protocols.push(ProtocolEntry {
        id: P::ID,
        vtable: NonNull::from(P::TABLE).cast(),
        receiver: ProtocolReceiver(receiver.cast()),
        _owned: owned,
        generation: device.bump_protocol_generation(),
        active: false,
    });
    Ok(())
}

fn set_protocol_active<P: Protocol>(
    device: &Arc<DeviceObject>,
    active: bool,
) -> Result<(), DriverErrorKind> {
    let _dispatch = device.acquire_dispatch()?;
    if active && device.owner().is_some_and(|owner| !owner.runtime.bindings_open()) {
        return Err(DriverErrorKind::DeviceRemoving);
    }
    let node = device.devnode().ok_or(DriverErrorKind::NoSuchDevice)?;
    unsafe { node.update_routes(device, Some((P::ID, active)), || Ok(())) }
}

impl DevNode {
    pub unsafe fn update_routes<G>(
        &self,
        device: &Arc<DeviceObject>,
        change: Option<(ProtocolId, bool)>,
        publish: impl FnOnce() -> Result<G, DriverErrorKind>,
    ) -> Result<(), DriverErrorKind> {
        let mut routes = self.routes.lock();
        let (layers, staged) = {
            let stack = self.stack.read();
            let stack = stack.as_ref().ok_or(DriverErrorKind::NoSuchDevice)?;
            let layers = stack.snapshot_for(device);
            let staged = !Arc::ptr_eq(&layers, &stack.attached);
            (layers, staged)
        };
        if !layers.iter().any(|l| Arc::ptr_eq(&l.device, device)) {
            return Err(DriverErrorKind::NoSuchDevice);
        }
        let mut ids = Vec::new();
        let mut toggle = None;
        if let Some((id, active)) = change {
            let mut protocols = device.protocols.write();
            let index = protocols.iter().position(|e| e.id == id).ok_or(DriverErrorKind::NotImplemented)?;
            if protocols[index].active == active {
                return Ok(());
            }
            if staged {
                protocols[index].active = active;
                device.bump_protocol_generation();
                return Ok(());
            }
            toggle = Some((index, active));
            ids.push(id);
        } else {
            if !staged {
                return Err(DriverErrorKind::InvalidParameter);
            }
            ids.extend(device.protocols.read().iter().filter(|e| e.active).map(|e| e.id));
        }
        routes.retain(|route| route.strong_count() != 0);
        let mut changes = Vec::new();
        for route in routes.iter().filter_map(Weak::upgrade).filter(|r| ids.contains(&r.id)) {
            let Some(consumer) = route.consumer.upgrade().filter(|c| {
                !c.is_removed() && c.generation() == route.generation
            }) else {
                changes.push((route, None));
                continue;
            };
            let snapshot = if staged { layers.clone() } else {
                self.stack.read().as_ref().ok_or(DriverErrorKind::NoSuchDevice)?.snapshot_for(&consumer)
            };
            let target = route.resolve(&consumer, &snapshot, change.map(|(_, active)| (device, active)))?;
            changes.push((route, target));
        }
        let mut guards: Vec<_> = changes.iter().map(|(route, _)| route.target.write()).collect();
        let _publication = publish()?;
        if let Some((index, active)) = toggle {
            device.protocols.write()[index].active = active;
        } else {
            let mut stack = self.stack.write();
            let stack = stack.as_mut().ok_or(DriverErrorKind::NoSuchDevice)?;
            let (_, layers) = stack.pending.take().ok_or(DriverErrorKind::NoSuchDevice)?;
            for (role, list) in [(StackRole::LowerFilter, &mut stack.lower), (StackRole::UpperFilter, &mut stack.upper)] {
                list.clear();
                list.extend(layers.iter().filter(|l| l.role == role)
                    .filter_map(|l| l.driver.clone()).map(|driver| StackLayer { driver }));
            }
            stack.attached = layers;
        }
        for (guard, (_, target)) in guards.iter_mut().zip(&changes) {
            **guard = target.clone();
        }
        device.bump_protocol_generation();
        Ok(())
    }
}

fn open<P: Protocol>(
    consumer: &Arc<DeviceObject>,
    node: &Arc<DevNode>,
    lower: bool,
    public: bool,
) -> Result<P, DriverErrorKind> {
    let mut routes = node.routes.lock();
    let layers = {
        let stack = node.stack.read();
        let stack = stack.as_ref().ok_or(DriverErrorKind::NoSuchDevice)?;
        if public && !stack.has_public_protocol::<P>() {
            return Err(DriverErrorKind::NotImplemented);
        }
        stack.snapshot_for(consumer)
    };
    routes.retain(|r| r.strong_count() != 0);
    let generation = consumer.generation();
    let route = routes.iter().filter_map(Weak::upgrade).find(|r| {
        r.id == P::ID && r.lower == lower && r.generation == generation
            && r.consumer.as_ptr() == Arc::as_ptr(consumer)
    });
    let route = route.unwrap_or_else(|| Arc::new(ProtocolRoute {
        consumer: Arc::downgrade(consumer),
        generation,
        id: P::ID,
        lower,
        target: RwLock::new(None),
    }));
    let cached = route.target.read().clone();
    if let Some(binding) = cached {
        unsafe { pnp_bind_dependency(consumer, &binding.provider) }?;
    } else {
        let target = route.resolve(consumer, &layers, None)?.ok_or(DriverErrorKind::NotImplemented)?;
        *route.target.write() = Some(target);
        routes.push(Arc::downgrade(&route));
    }
    Ok(P::from(ProtocolHandle { route, marker: PhantomData }))
}
