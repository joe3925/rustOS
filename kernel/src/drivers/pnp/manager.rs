#[path = "errors.rs"]
mod errors;
#[path = "unload.rs"]
pub(crate) mod unload;
use errors::ErrorIncident;
#[path = "removal.rs"]
mod removal;
#[cfg(feature = "kernel-bench")]
use crate::benchmarking::{bench_span_guard, boot::Phase};
use super::driver_index::{
    FilterPosition, HwIndex, build_hw_index, class_key, escape_key, filter_key,
};
use crate::drivers::pnp::device::DevNodeExt;
use crate::error::error_with_message;
use crate::executable::boot_packages::BootstrappedDriver;
use crate::executable::pe_loadable::{ImageSource, PELoader};
use crate::executable::program::{PROGRAM_MANAGER, Program};
use crate::object_manager::manager::{OBJECT_MANAGER, ObjRef, Object, ObjectPayload};
use crate::object_manager::namespace::{
    DRIVER_ROOT, MODULE_ROOT, device_link_path, device_link_path_if_public,
    device_path, interface_path, layer_path,
};
use crate::println;
use crate::registry::Edit;
use crate::registry::reg::{self, commit_batch, get_value, get_values, list_keys};
use crate::scheduling::runtime::KernelExecutorPlatform;
use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use alloc::{format, vec};
use core::cell::Cell;
use core::future::poll_fn;
use core::mem::transmute;
use core::pin::pin;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_executor::runtime::{JoinAll, TaskOutcome, spawn_blocking_many, spawn_detached};
use kernel_routing::pnp::{send_down_stack, send_to_device};
use kernel_sync::queues::waiter_queue::WaiterQueue;
use kernel_types::ClassEventCallback;
use kernel_types::async_ffi::AbiFuture;
use kernel_types::device::{
    AttachedLayer, DevNode, DevNodeState, DeviceInit, DeviceObject, DriverObject, DriverPackage,
    DriverRuntime, DriverState, ModuleHandle, ProtocolDependency, StackLayer,
    StackRole,
};
use kernel_types::error::{DriverErrorKind, KernelError, ResultErrorContext};
use kernel_types::io::IoTarget;
use kernel_types::object_manager::OmError;
use user_types::object::ObjectRights;
use kernel_types::pnp::{
    BootType, DeviceEvent, DeviceIds, DeviceRelationType, DriverRole, DriverStep, InitComplete,
    DriverUnloadResult, ProbeContext, ProbeOutcome, QueryDeviceRelations, RemovalError, StartDevice,
};
use kernel_types::status::Data;
use lazy_static::lazy_static;
use removal::RemovalOperation;
use spin::{Mutex, RwLock};

#[thread_local]
static IN_DRIVER_ENTRY: Cell<bool> = Cell::new(false);

struct StackGuard<'a> {
    node: &'a Arc<DevNode>,
    finished: bool,
}

impl Drop for StackGuard<'_> {
    fn drop(&mut self) {
        if self.finished || self.node.state() == DevNodeState::Started {
            return;
        }
        let mut topology = PNP_MANAGER.topology.lock();
        topology.frozen.insert(Arc::as_ptr(self.node) as usize);
        if let Some(stack) = self.node.stack.read().as_ref() {
            for layer in stack.snapshot().iter() {
                unsafe { layer.device.close_dispatch() };
            }
        }
        let _ = self.node.set_state(DevNodeState::Faulted);
    }
}

struct Completion<T> {
    result: Mutex<Option<Result<T, KernelError>>>,
    waiters: WaiterQueue,
}

impl<T: Clone> Completion<T> {
    async fn wait(&self) -> Result<T, KernelError> {
        let mut waiter = pin!(self.waiters.registration());
        poll_fn(|cx| waiter.as_mut().poll_until(cx, || self.result.lock().clone())).await
    }
}

struct Operations<T> {
    active: Mutex<BTreeMap<String, Arc<Completion<T>>>>,
}

struct Reservation<'a, T> {
    operations: &'a Operations<T>,
    key: String,
    completion: Arc<Completion<T>>,
}

impl<T> Operations<T> {
    fn new() -> Self {
        Self { active: Mutex::new(BTreeMap::new()) }
    }

    fn claim(&self, key: String) -> Result<Reservation<'_, T>, Arc<Completion<T>>> {
        let mut active = self.active.lock();
        if let Some(completion) = active.get(&key) {
            return Err(completion.clone());
        }
        let completion = Arc::new(Completion {
            result: Mutex::new(None),
            waiters: WaiterQueue::new(),
        });
        active.insert(key.clone(), completion.clone());
        Ok(Reservation { operations: self, key, completion })
    }
}

impl<T> Drop for Reservation<'_, T> {
    fn drop(&mut self) {
        self.completion.result.lock().get_or_insert_with(|| Err(error_with_message(
            DriverErrorKind::Unsuccessful,
            format_args!("operation cancelled for {}", self.key),
        )));
        self.operations.active.lock().remove(&self.key);
        self.completion.waiters.notify_all();
    }
}

fn namespace_error(error: OmError) -> KernelError {
    let kind = match error {
        OmError::OutOfMemory => DriverErrorKind::InsufficientResources,
        OmError::NotFound => DriverErrorKind::NoSuchDevice,
        _ => DriverErrorKind::InvalidParameter,
    };
    error_with_message(kind, format_args!("PnP namespace operation failed: {error:?}"))
}

#[derive(Clone)]
struct FilterItem {
    order: u32,
    service: String,
}

fn collect_filter_base(base: &str, target: &mut Vec<FilterItem>) {
    if let Ok(children) = list_keys(base) {
        for svc_path in children {
            let order = match get_value(&svc_path, "Order") {
                Some(Data::U32(value)) => value,
                _ => 100,
            };
            let service = match get_value(&svc_path, "Service") {
                Some(Data::Str(service)) => service,
                _ => svc_path
                    .rsplit_once('/')
                    .map(|(_, service)| service.to_string())
                    .unwrap_or_else(|| svc_path.clone()),
            };
            target.push(FilterItem { order, service });
        }
    }
}

fn ordered_services(mut items: Vec<FilterItem>) -> Vec<String> {
    items.sort_by(|a, b| {
        a.order
            .cmp(&b.order)
            .then_with(|| a.service.cmp(&b.service))
    });
    let mut seen = BTreeSet::new();
    items
        .into_iter()
        .filter_map(|item| seen.insert(item.service.clone()).then_some(item.service))
        .collect()
}

#[repr(C)]
pub struct ClassListener {
    pub class: String,
    pub dev: Arc<DeviceObject>,
    pub cb: ClassEventCallback,
}

#[derive(Default)]
struct PnpTopology {
    providers: BTreeMap<usize, Vec<Weak<ProtocolDependency>>>,
    dependents: BTreeMap<usize, Vec<Weak<ProtocolDependency>>>,
    frozen: BTreeSet<usize>,
    fatal_paths: BTreeSet<String>,
    removals: Vec<Arc<RemovalOperation>>,
}

pub struct PnpManager {
    hw: RwLock<Arc<HwIndex>>,
    hw_generation: async_lock::Mutex<Option<u64>>,
    drivers: Mutex<BTreeMap<String, Arc<DriverObject>>>,
    loads: Operations<Arc<DriverObject>>,
    children: Operations<(Arc<DevNode>, Arc<DeviceObject>)>,
    starts: Operations<()>,
    dev_root: Arc<DevNode>,
    class_listeners: Mutex<BTreeMap<u64, ClassListener>>,
    next_listener_id: AtomicU64,
    topology: Mutex<PnpTopology>,
    lifecycle: async_lock::RwLock<()>,
    errors: Mutex<BTreeMap<usize, Arc<ErrorIncident>>>,
    next_incident: AtomicU64,
}

impl PnpManager {
    const BINDINGS_KEY: &'static str = "SYSTEM/CurrentControlSet/Pnp/Bindings";
    const PREFERRED_FUNCTION_DRIVER: &'static str = "PreferredFunctionDriver";

    pub fn new() -> Self {
        Self {
            hw: RwLock::new(Arc::new(HwIndex::new())),
            hw_generation: async_lock::Mutex::new(None),
            drivers: Mutex::new(BTreeMap::new()),
            loads: Operations::new(),
            children: Operations::new(),
            starts: Operations::new(),
            dev_root: DevNode::new_root(),
            class_listeners: Mutex::new(BTreeMap::new()),
            next_listener_id: AtomicU64::new(0),
            topology: Mutex::new(PnpTopology::default()),
            lifecycle: async_lock::RwLock::new(()),
            errors: Mutex::new(BTreeMap::new()),
            next_incident: AtomicU64::new(1),
        }
    }

    pub fn bind_dependency(
        &self,
        consumer: &Arc<DeviceObject>,
        provider: &Arc<DeviceObject>,
    ) -> Result<Option<Arc<ProtocolDependency>>, DriverErrorKind> {
        let mut topology = self.topology.lock();
        let _consumer_dispatch = consumer.acquire_dispatch()?;
        if consumer
            .owner()
            .is_some_and(|owner| !owner.runtime.bindings_open())
        {
            return Err(DriverErrorKind::DeviceRemoving);
        }
        let consumer_node = consumer.devnode();
        if consumer_node
            .as_ref()
            .is_some_and(|node| topology.frozen.contains(&(Arc::as_ptr(node) as usize)))
        {
            return Err(DriverErrorKind::DeviceRemoving);
        }
        let node = provider.devnode().ok_or(DriverErrorKind::NoSuchDevice)?;
        if topology.frozen.contains(&(Arc::as_ptr(&node) as usize)) {
            return Err(DriverErrorKind::DeviceRemoving);
        }
        let _provider_dispatch = provider.acquire_dispatch()?;
        if provider
            .owner()
            .is_some_and(|owner| !owner.runtime.bindings_open())
        {
            return Err(DriverErrorKind::DeviceRemoving);
        }
        let same_node = consumer_node
            .as_ref()
            .is_some_and(|own| Arc::ptr_eq(own, &node));
        if same_node {
            let stack = node.stack.read();
            let stack = stack.as_ref().ok_or(DriverErrorKind::NoSuchDevice)?;
            let layers = stack.snapshot_for(provider);
            let layers = if layers.iter().any(|l| Arc::ptr_eq(&l.device, consumer)) {
                layers
            } else {
                stack.snapshot_for(consumer)
            };
            let provider_index = layers.iter().position(|l| Arc::ptr_eq(&l.device, provider))
                .ok_or(DriverErrorKind::NoSuchDevice)?;
            if layers[..provider_index].iter().any(|l| Arc::ptr_eq(&l.device, consumer)) {
                return Err(DriverErrorKind::InvalidParameter);
            }
        }
        let mut structural = same_node;
        let mut ancestor = consumer_node
            .as_ref()
            .and_then(|node| node.parent.get().and_then(Weak::upgrade));
        while let Some(parent) = ancestor {
            if Arc::ptr_eq(&parent, &node) {
                structural = true;
                break;
            }
            ancestor = parent.parent.get().and_then(Weak::upgrade);
        }
        if !structural {
            let mut ancestor = node.parent.get().and_then(Weak::upgrade);
            while let Some(parent) = ancestor {
                if consumer_node
                    .as_ref()
                    .is_some_and(|own| Arc::ptr_eq(&parent, own))
                {
                    return Err(DriverErrorKind::InvalidParameter);
                }
                ancestor = parent.parent.get().and_then(Weak::upgrade);
            }
        }
        if structural {
            return Ok(None);
        }
        let consumer_key = Arc::as_ptr(consumer) as usize;
        let provider_key = Arc::as_ptr(provider) as usize;
        let existing = topology.providers.get_mut(&consumer_key).and_then(|edges| {
            edges.retain(|edge| edge.strong_count() != 0);
            edges.iter().filter_map(Weak::upgrade).find(|edge| {
                edge.provider
                    .upgrade()
                    .is_some_and(|endpoint| Arc::ptr_eq(&endpoint, provider))
                    && edge.provider_generation == provider.generation()
                    && edge.consumer_generation == consumer.generation()
            })
        });
        let dependency = if let Some(existing) = existing {
            existing
        } else {
            let mut pending = vec![provider.clone()];
            let mut visited = BTreeSet::new();
            while let Some(current) = pending.pop() {
                let key = Arc::as_ptr(&current) as usize;
                if key == consumer_key {
                    return Err(DriverErrorKind::InvalidParameter);
                }
                if !visited.insert(key) {
                    continue;
                }
                if let Some(edges) = topology.providers.get(&key) {
                    for edge in edges.iter().filter_map(Weak::upgrade) {
                        if let Some(endpoint) = edge.provider.upgrade() {
                            pending.push(endpoint);
                        }
                    }
                }
                if let Some(lower) = current.lower() {
                    pending.push(lower);
                } else if let Some(current_node) = current.devnode() {
                    if let Some(parent) = current_node.parent.get().and_then(Weak::upgrade) {
                        if let Some(top) = parent
                            .stack
                            .read()
                            .as_ref()
                            .and_then(|stack| stack.get_top_device_object())
                        {
                            pending.push(top);
                        }
                    }
                }
            }
            let edge = Arc::new(ProtocolDependency {
                consumer: Arc::downgrade(consumer),
                provider: Arc::downgrade(provider),
                consumer_generation: consumer.generation(),
                provider_generation: provider.generation(),
            });
            topology
                .providers
                .entry(consumer_key)
                .or_default()
                .push(Arc::downgrade(&edge));
            topology
                .dependents
                .entry(provider_key)
                .or_default()
                .push(Arc::downgrade(&edge));
            edge
        };
        Ok(Some(dependency))
    }

    pub fn root(&self) -> Arc<DevNode> {
        self.dev_root.clone()
    }

    pub async fn init_from_bootstrapped(&self, drivers: Vec<BootstrappedDriver>) -> Result<(), KernelError> {
        #[cfg(feature = "kernel-bench")]
        let parse = bench_span_guard("boot.driver-parse");
        let jobs = drivers.into_iter().map(|driver| move || {
            let pkg = driver.package;
            let loader = PELoader::from_source(&pkg.image_path, ImageSource::Boot(driver.image), Some(&driver.integrity))
                .map_err(|error| error_with_message(DriverErrorKind::DeviceError,
                    format_args!("loading boot driver {}: {error:?}", pkg.name)))?;
            Ok::<_, KernelError>((pkg, loader))
        }).collect();
        let mut hw = HwIndex::new();
        let mut loaders = Vec::new();
        let mut names = BTreeSet::new();
        for result in JoinAll::new(spawn_blocking_many::<KernelExecutorPlatform, _, _>(jobs)).await {
            let TaskOutcome::Completed(result) = result else {
                return Err(error_with_message(DriverErrorKind::DeviceError, format_args!("boot PE load cancelled")));
            };
            let (pkg, loader) = result?;
            if !names.insert(loader.file_name().to_ascii_lowercase()) {
                return Err(error_with_message(DriverErrorKind::DeviceError, format_args!("duplicate image {}", loader.file_name())));
            }
            hw.insert(pkg);
            loaders.push(loader);
        }
        #[cfg(feature = "kernel-bench")]
        {
            drop(parse);
            Phase::MapDrivers.mark();
        }
        let mut pending = {
            let kernel = PROGRAM_MANAGER.get(0).expect("kernel program missing");
            let mut program = kernel.write();
            let root_name = loaders.first().ok_or_else(|| error_with_message(
                DriverErrorKind::DeviceError, format_args!("empty boot driver list")))?.file_name().to_string();
            program.commit_module_load(&root_name, loaders)
                .map_err(|err| error_with_message(DriverErrorKind::DeviceError, format_args!("mapping boot drivers: {err:?}")))?;
            let modules = program.modules.read();
            let mut pending = BTreeMap::new();
            for pkg in hw.by_driver.values().cloned() {
                let module = modules.iter().find(|m| m.read().image_path == pkg.image_path).cloned()
                    .ok_or_else(|| error_with_message(DriverErrorKind::DeviceError, format_args!("missing module {}", pkg.name)))?;
                let title = module.read().title.to_ascii_lowercase();
                let dependencies = module.read().pe_info.as_ref().expect("mapped boot module without PE metadata")
                    .imports.iter().map(|import| import.dll.to_ascii_lowercase())
                    .filter(|name| name != &title && names.contains(name)).collect::<BTreeSet<_>>();
                pending.insert(title, (pkg, module, dependencies));
            }
            pending
        };
        #[cfg(feature = "kernel-bench")]
        Phase::DriverEntry.mark();
        #[cfg(feature = "kernel-bench")]
        let entries = bench_span_guard("boot.driver-entry");
        while !pending.is_empty() {
            let ready: Vec<_> = pending.iter()
                .filter(|(_, (_, _, deps))| deps.iter().all(|name| !pending.contains_key(name)))
                .map(|(name, _)| name.clone()).collect();
            if ready.is_empty() {
                return Err(error_with_message(DriverErrorKind::DeviceError,
                    format_args!("cyclic boot driver imports: {:?}", pending.keys())));
            }
            let jobs = ready.into_iter().map(|name| {
                let (pkg, module, _) = pending.remove(&name).unwrap();
                move || Self::initialize_driver(pkg, module)
            }).collect();
            for result in JoinAll::new(spawn_blocking_many::<KernelExecutorPlatform, _, _>(jobs)).await {
                let TaskOutcome::Completed(result) = result else {
                    return Err(error_with_message(DriverErrorKind::DeviceError, format_args!("DriverEntry cancelled")));
                };
                result?;
            }
        }
        *self.hw.write() = Arc::new(hw);

        #[cfg(feature = "kernel-bench")]
        {
            drop(entries);
            Phase::Root.mark();
        }
        let root = self.root();
        if root.get_pdo().is_none() {
            let pdo = DeviceObject::new(DeviceInit::new());
            pdo.attach_devnode(&root);
            let object = Object::device((&pdo).into());
            OBJECT_MANAGER.link(device_path(&root.instance_path, "PDO"), &object)
                .map_err(namespace_error)?;
            root.set_pdo(pdo);
        }
        self.bind_and_start(&root).await
    }

    pub async fn rebuild_index(&self) -> Result<(), KernelError> {
        let mut generation = self.hw_generation.lock().await;
        if *generation == Some(reg::generation()) {
            return Ok(());
        }
        let (sequence, registry) = reg::snapshot().ok_or_else(|| {
            error_with_message(DriverErrorKind::DeviceNotReady, format_args!("registry unavailable"))
        })?;
        let hw = build_hw_index(&registry)?;
        *self.hw.write() = Arc::new(hw);
        *generation = Some(sequence);
        Ok(())
    }

    pub async fn restart_devices(&self, instance_paths: Vec<String>) -> Result<(), KernelError> {
        if IN_DRIVER_ENTRY.get() {
            return Err(error_with_message(
                DriverErrorKind::DeviceNotReady,
                format_args!("restart during DriverEntry"),
            ));
        }
        let lifecycle = self.lifecycle.write().await;
        {
            let mut topology = self.topology.lock();
            for path in &instance_paths {
                if !topology.fatal_paths.contains(path) {
                    return Err(error_with_message(
                        DriverErrorKind::NoSuchDevice,
                        format_args!("device `{path}` has no completed fatal removal"),
                    ));
                }
            }
            let mut nodes = vec![self.root()];
            while let Some(node) = nodes.pop() {
                if instance_paths.contains(&node.instance_path) {
                    return Err(error_with_message(
                        DriverErrorKind::DeviceNotReady,
                        format_args!(
                            "device `{}` still retains its old instance",
                            node.instance_path
                        ),
                    ));
                }
                nodes.extend(node.children.read().iter().cloned());
            }
            for path in instance_paths {
                topology.fatal_paths.remove(&path);
            }
        }
        drop(lifecycle);
        self.rescan_buses_started(&self.root());
        Ok(())
    }

    pub async fn recheck_all_devices(&self) {
        if let Err(error) = self.rebuild_index().await {
            println!("[MANAGER] Failed to rebuild driver index: {error}");
            return;
        }
        let root = self.root();
        self.rebind_tree(&root).await;
    }

    pub async fn rebind_faulted_and_unbound(&self) {
        if self.hw.read().by_driver.is_empty() {
            if let Err(error) = self.rebuild_index().await {
                println!("[MANAGER] Failed to rebuild driver index: {error}");
                return;
            }
        }
        let root = self.root();
        self.rebind_tree(&root).await;
    }

    async fn rebind_tree(&self, dn: &Arc<DevNode>) {
        let mut stack: Vec<Arc<DevNode>> = Vec::new();
        stack.push(dn.clone());

        while let Some(node) = stack.pop() {
            let state = node.get_state();
            if state == DevNodeState::Started
                || (Self::node_needs_function_driver(&node) && Self::can_rebind_state(state))
            {
                if let Err(error) = self.bind_and_start(&node).await {
                    println!(
                        "[MANAGER] Failed to bind/start `{}`: {}",
                        node.instance_path, error
                    );
                }
            }

            for ch in Self::collect_children(&node) {
                stack.push(ch);
            }
        }
    }

    fn rescan_buses_started(&self, dn: &Arc<DevNode>) {
        if dn.get_state() == DevNodeState::Started {
            let dn2 = dn.clone();
            spawn_detached::<KernelExecutorPlatform, _>(async move {
                let _ = PNP_MANAGER
                    .invalidate_device_relations_for_node(&dn2, DeviceRelationType::BusRelations)
                    .await;
            });
        }

        for ch in Self::collect_children(dn) {
            self.rescan_buses_started(&ch);
        }
    }

    fn node_needs_function_driver(node: &Arc<DevNode>) -> bool {
        let stack = node.stack.read();
        match stack.as_ref() {
            None => true,
            Some(stk) => !stk
                .snapshot()
                .iter()
                .any(|layer| layer.role == StackRole::Function),
        }
    }

    fn can_rebind_state(state: DevNodeState) -> bool {
        matches!(
            state,
            DevNodeState::Initialized | DevNodeState::Faulted | DevNodeState::Stopped
        )
    }

    fn collect_children(node: &Arc<DevNode>) -> Vec<Arc<DevNode>> {
        let children = node.children.read();
        children.iter().cloned().collect()
    }

    pub async fn create_child_devnode_and_pdo(
        &self,
        parent: &Arc<DeviceObject>,
        name: String,
        instance_path: String,
        ids: DeviceIds,
        class: Option<String>,
        init: AbiFuture<'_, Result<DeviceInit, KernelError>>,
    ) -> Result<(Arc<DevNode>, Arc<DeviceObject>), KernelError> {
        let enumerator = parent;
        if enumerator
            .owner()
            .is_some_and(|owner| !owner.runtime.bindings_open())
        {
            return Err(error_with_message(
                DriverErrorKind::DeviceRemoving,
                format_args!("driver unload has closed child publication"),
            ));
        }
        let _dispatch = enumerator.acquire_dispatch().map_err(|kind| {
            error_with_message(
                kind,
                format_args!("child publication requires an operational parent"),
            )
        })?;
        let parent = enumerator.devnode().ok_or_else(|| {
            error_with_message(
                DriverErrorKind::NoSuchDevice,
                format_args!("enumerator has no device node"),
            )
        })?;
        let owner = enumerator.owner().ok_or_else(|| {
            error_with_message(
                DriverErrorKind::DeviceNotReady,
                format_args!("enumerator has no driver owner"),
            )
        })?;
        let key = format!("{:p}:{}", Arc::as_ptr(&parent), instance_path.to_ascii_lowercase());
        let reservation = match self.children.claim(key) {
            Ok(owner) => owner,
            Err(completion) => return completion.wait().await,
        };
        let mut created = false;
        let result = async {
            let check_parent = |topology: &PnpTopology| {
                if topology.frozen.contains(&(Arc::as_ptr(&parent) as usize))
                    || topology.fatal_paths.contains(&instance_path)
                    || !owner.runtime.bindings_open()
                {
                    return Err(error_with_message(
                        DriverErrorKind::DeviceRemoving,
                        format_args!("parent topology is closed"),
                    ));
                }
                Ok(())
            };
            {
                let topology = self.topology.lock();
                check_parent(&topology)?;
                let children = parent.children.read();
                if let Some(existing) = children.iter().find(|child| {
                    child.instance_path.eq_ignore_ascii_case(&instance_path)
                }) {
                    if topology.frozen.contains(&(Arc::as_ptr(existing) as usize)) {
                        return Err(error_with_message(
                            DriverErrorKind::DeviceRemoving,
                            format_args!("existing child is being removed"),
                        ));
                    }
                    let pdo = existing.get_pdo().ok_or_else(|| {
                        error_with_message(DriverErrorKind::DeviceRemoving, format_args!("PDO detached"))
                    })?;
                    return Ok((existing.clone(), pdo));
                }
            }
            let pdo = DeviceObject::new(init.await?);
            let dev_node = DevNode::new_child(name, instance_path.clone(), ids, class, &parent);
            dev_node.enumerator.call_once(|| Arc::downgrade(enumerator));
            pdo.attach_devnode(&dev_node);
            unsafe { pdo.attach_owner(owner) };
            dev_node.set_pdo(pdo.clone());
            let object = Object::device((&pdo).into());
            let topology = self.topology.lock();
            check_parent(&topology)?;
            let mut children = parent.children.write();
            children.try_reserve(1).map_err(|_| namespace_error(OmError::OutOfMemory))?;
            let mut entries = vec![(device_path(&instance_path, "PDO"), object.clone())];
            if let Some(interface) = &pdo.user_interface {
                let link = interface_path(interface.id, Some(&escape_key(&instance_path)));
                entries.push((link, Object::symlink_to(object, interface.rights)));
            }
            OBJECT_MANAGER.link_many(entries).map_err(namespace_error)?;
            children.push(dev_node.clone());
            created = true;
            Ok((dev_node, pdo))
        }.await;
        *reservation.completion.result.lock() = Some(result.clone());
        drop(reservation);
        if let Ok((node, _)) = &result && created {
            self.notify_class_listeners(node, DeviceEvent::Created);
        }
        result
    }

    pub async fn bind_and_start(&self, dn: &Arc<DevNode>) -> Result<(), KernelError> {
        if IN_DRIVER_ENTRY.get() {
            return Err(error_with_message(
                DriverErrorKind::DeviceNotReady,
                format_args!("DriverEntry cannot wait for stack initialization"),
            ));
        }
        let reservation = match PNP_MANAGER.starts.claim(format!("{:p}", Arc::as_ptr(dn))) {
            Ok(owner) => owner,
            Err(completion) => return completion.wait().await,
        };
        let completion = reservation.completion.clone();
        let node = dn.clone();
        spawn_detached::<KernelExecutorPlatform, _>(async move {
            let _lifecycle = PNP_MANAGER.lifecycle.read().await;
            let mut guard = StackGuard { node: &node, finished: false };
            let result = PNP_MANAGER.build_stack(&node).await;
            guard.finished = true;
            *reservation.completion.result.lock() = Some(result);
        });
        completion.wait().await
    }

    async fn build_stack(&self, dn: &Arc<DevNode>) -> Result<(), KernelError> {
        if self
            .topology
            .lock()
            .frozen
            .contains(&(Arc::as_ptr(dn) as usize))
        {
            return Err(error_with_message(
                DriverErrorKind::DeviceRemoving,
                format_args!("device topology is closed"),
            ));
        }
        let state = dn.state();
        if state == DevNodeState::Started {
            let Some(function) = dn.stack.read().as_ref()
                .and_then(|stack| stack.function.as_ref().map(|layer| layer.driver.clone()))
            else {
                return Ok(());
            };
            let (lower, upper) = self.resolve_filters(
                &Self::hardware_ids(dn), dn.class.as_deref(), &function.driver_name,
            );
            let mut filters_added = false;
            for (role, packages) in [(StackRole::LowerFilter, lower), (StackRole::UpperFilter, upper)] {
                for (rank, package) in packages.iter().enumerate() {
                    let (layers, published) = {
                        let stack = dn.stack.read();
                        let stack = stack.as_ref().ok_or_else(|| {
                            error_with_message(DriverErrorKind::NoSuchDevice, format_args!("missing stack"))
                        })?;
                        (stack.snapshot(), stack.public_protocols.len())
                    };
                    if package.role != DriverRole::Filter || layers.iter().any(|layer| {
                        layer.role == role && layer.driver.as_ref().is_some_and(|driver| {
                            driver.driver_name.eq_ignore_ascii_case(&package.name)
                        })
                    }) {
                        continue;
                    }
                    let index = layers.iter().position(|layer| {
                        layer.role > role || (layer.role == role && layer.driver.as_ref().is_some_and(|driver| {
                            packages[rank + 1..].iter().any(|next| next.name.eq_ignore_ascii_case(&driver.driver_name))
                        }))
                    }).unwrap_or(layers.len());
                    let driver = self.ensure_loaded(package).await?;
                    match self.probe_driver(&driver, dn, &layers[index - 1].device).await {
                        ProbeOutcome::NoMatch => continue,
                        ProbeOutcome::Error(error) => return Err(error),
                        ProbeOutcome::Match => {}
                    }
                    let Some(device) = self.attach_layer(dn, role, &driver, Some(index))? else {
                        continue;
                    };
                    let result = async {
                        Self::start_device_object(&device).await?;
                        let mut publication = Vec::new();
                        Self::publish_layer(&mut publication, dn, &driver, &device);
                        unsafe {
                            dn.update_routes(&device, None, || {
                                let topology = self.topology.lock();
                                if topology.frozen.contains(&(Arc::as_ptr(dn) as usize)) {
                                    return Err(DriverErrorKind::DeviceRemoving);
                                }
                                OBJECT_MANAGER.link_many(publication).map_err(|error| match error {
                                    OmError::OutOfMemory => DriverErrorKind::InsufficientResources,
                                    _ => DriverErrorKind::InvalidParameter,
                                })?;
                                Ok(topology)
                            })
                        }.map_err(|kind| error_with_message(kind, format_args!("publishing filter {}", driver.driver_name)))
                    }.await;
                    if let Err(error) = result {
                        Self::rollback_attached(dn, &[(driver, device)]).await?;
                        if let Some(stack) = dn.stack.write().as_mut() {
                            stack.public_protocols.truncate(published);
                        }
                        return Err(error);
                    }
                    filters_added = true;
                }
            }
            if filters_added {
                self.invalidate_device_relations_for_node(dn, DeviceRelationType::BusRelations).await?;
            }
            return Ok(());
        }
        if !Self::can_rebind_state(state) {
            return Err(error_with_message(
                DriverErrorKind::DeviceError,
                format_args!(
                    "device node `{}` cannot bind from {state:?}",
                    dn.instance_path
                ),
            ));
        }
        if dn
            .stack
            .read()
            .as_ref()
            .is_some_and(|stack| stack.snapshot().len() > 1)
        {
            return Err(error_with_message(
                DriverErrorKind::DeviceError,
                format_args!(
                    "device node `{}` retains attached driver state",
                    dn.instance_path
                ),
            ));
        }
        let pdo = dn.get_pdo().ok_or_else(|| {
            error_with_message(
                DriverErrorKind::NoSuchDevice,
                format_args!("device node `{}` has no PDO", dn.instance_path),
            )
        })?;
        if let Err(error) = Self::start_device_object(&pdo).await {
            dn.set_state(DevNodeState::Faulted)
                .expect("invalid device state transition");
            return Err(error.with_context(format!("starting PDO for `{}`", dn.instance_path)));
        }
        let Some(function) = self.select_function_driver(dn).await? else {
            dn.set_state(DevNodeState::Initialized).expect("invalid device state transition");
            return Ok(());
        };
        #[cfg(feature = "kernel-bench")]
        if function.driver_name.eq_ignore_ascii_case("virtio") {
            Phase::Virtio.mark();
        }
        let (lower, upper) = self.resolve_filters(
            &Self::hardware_ids(dn),
            dn.class.as_deref(),
            &function.driver_name,
        );
        let lower = self.load_stack_layers(lower).await?;
        let upper = self.load_stack_layers(upper).await?;
        let (bindings, protocols) = {
            let mut guard = dn.stack.write();
            let stack = guard.as_mut().ok_or_else(|| {
                error_with_message(DriverErrorKind::NoSuchDevice, format_args!("missing stack"))
            })?;
            stack.function = Some(StackLayer { driver: function });
            stack.lower = lower;
            stack.upper = upper;
            let bindings = stack
                .lower
                .iter()
                .map(|layer| (StackRole::LowerFilter, layer.driver.clone()))
                .chain(
                    stack
                        .function
                        .iter()
                        .map(|layer| (StackRole::Function, layer.driver.clone())),
                )
                .chain(
                    stack
                        .upper
                        .iter()
                        .map(|layer| (StackRole::UpperFilter, layer.driver.clone())),
                )
                .collect::<Vec<_>>();
            (bindings, stack.public_protocols.len())
        };
        dn.set_state(DevNodeState::DriversBound).expect("invalid device state transition");
        let mut attached = Vec::with_capacity(bindings.len());
        let result = async {
            let mut top = pdo;
            let mut publication = Vec::with_capacity(bindings.len() + 1);
            for (role, driver) in bindings {
                if role != StackRole::Function {
                    match self.probe_driver(&driver, dn, &top).await {
                        ProbeOutcome::NoMatch => continue,
                        ProbeOutcome::Error(error) => return Err(error),
                        ProbeOutcome::Match => {}
                    }
                }
                let Some(device) = self.attach_layer(dn, role, &driver, None)? else {
                    if role == StackRole::Function {
                        return Err(error_with_message(
                            DriverErrorKind::DeviceNotReady,
                            format_args!("missing function device for {}", driver.driver_name),
                        ));
                    }
                    continue;
                };
                attached.push((driver.clone(), device.clone()));
                Self::start_device_object(&device).await?;
                Self::publish_layer(&mut publication, dn, &driver, &device);
                top = device;
            }
            let topology = self.topology.lock();
            if topology.frozen.contains(&(Arc::as_ptr(dn) as usize)) {
                return Err(error_with_message(
                    DriverErrorKind::DeviceRemoving,
                    format_args!("stack closed before publication"),
                ));
            }
            publication.push((device_path(&dn.instance_path, "Top"), Object::device(IoTarget::Top(dn.clone()))));
            OBJECT_MANAGER.link_many(publication).map_err(namespace_error)
        }.await;
        if let Err(error) = result {
            let error = match Self::rollback_attached(dn, &attached).await {
                Ok(()) => {
                    if let Some(stack) = dn.stack.write().as_mut() {
                        stack.function = None;
                        stack.upper.clear();
                        stack.lower.clear();
                        stack.public_protocols.truncate(protocols);
                    }
                    error
                }
                Err(cleanup) => error.with_related_error("retained failed stack cleanup", cleanup),
            };
            Self::finish_start(dn.clone(), Err(error.clone())).await;
            return Err(error);
        }
        Self::finish_start(dn.clone(), Ok(())).await;
        Ok(())
    }

    fn publish_layer(
        publication: &mut Vec<(String, Arc<Object>)>,
        node: &DevNode,
        driver: &DriverObject,
        device: &Arc<DeviceObject>,
    ) {
        let path = layer_path(&node.instance_path, &driver.driver_name, Arc::as_ptr(device) as usize);
        let object = Object::device(device.into());
        if let Some(interface) = &device.user_interface {
            let link = interface_path(interface.id, Some(&escape_key(&node.instance_path)));
            publication.push((link, Object::symlink_to(object.clone(), interface.rights)));
        }
        publication.push((path, object));
    }

    async fn start_device_object(device: &Arc<DeviceObject>) -> Result<(), KernelError> {
        if device.is_started() {
            return Ok(());
        }
        let mut start = StartDevice {
            resources: Vec::new(),
        };
        send_to_device(device.clone(), &mut start)
            .await
            .with_context(|| "sending StartDevice")?;
        let mut init = InitComplete;
        send_to_device(device.clone(), &mut init)
            .await
            .with_context(|| "sending InitComplete")?;
        device.set_started(true);
        Ok(())
    }

    async fn select_function_driver(
        &self,
        dn: &Arc<DevNode>,
    ) -> Result<Option<Arc<DriverObject>>, KernelError> {
        let ids = Self::all_driver_ids(dn);
        let mut candidates = self.hw.read().matching(&ids, DriverRole::Function);
        let target = dn.get_pdo().ok_or_else(|| {
            error_with_message(
                DriverErrorKind::NoSuchDevice,
                format_args!("device node `{}` has no PDO", dn.instance_path),
            )
        })?;

        if let Some(hint) = Self::preferred_function_driver(dn) {
            if let Some(index) = candidates
                .iter()
                .position(|candidate| candidate.name == hint)
            {
                candidates[..=index].rotate_right(1);
            }
        }

        for candidate in candidates {
            let driver = self.ensure_loaded(&candidate).await?;
            let outcome = self.probe_driver(&driver, dn, &target).await;
            match outcome {
                ProbeOutcome::Match => return Ok(Some(driver)),
                ProbeOutcome::NoMatch => continue,
                ProbeOutcome::Error(error) => return Err(error),
            }
        }

        let Some(package) = self.resolve_class_driver(dn.class.as_deref()) else {
            return Ok(None);
        };
        let driver = self.ensure_loaded(&package).await?;
        match self.probe_driver(&driver, dn, &target).await {
            ProbeOutcome::Match => Ok(Some(driver)),
            ProbeOutcome::NoMatch => Ok(None),
            ProbeOutcome::Error(error) => Err(error),
        }
    }
    fn binding_key(instance_path: &str) -> String {
        format!("{}/{}", Self::BINDINGS_KEY, escape_key(instance_path))
    }

    fn preferred_function_driver(dn: &Arc<DevNode>) -> Option<String> {
        let key = Self::binding_key(&dn.instance_path);
        match get_value(&key, Self::PREFERRED_FUNCTION_DRIVER) {
            Some(Data::Str(driver_name)) if !driver_name.is_empty() => Some(driver_name),
            _ => None,
        }
    }

    pub async fn set_preferred_function_driver(
        &self,
        instance_path: &str,
        driver_name: &str,
    ) -> Result<(), KernelError> {
        let key = Self::binding_key(instance_path);
        commit_batch(vec![
            Edit::Create(key.clone()),
            Edit::set(&key, Self::PREFERRED_FUNCTION_DRIVER, Data::Str(driver_name.to_string())),
        ]).await?;
        Ok(())
    }

    fn hardware_ids(dn: &Arc<DevNode>) -> Vec<&str> {
        dn.ids.hardware.iter().map(|s| s.as_str()).collect()
    }

    fn all_driver_ids(dn: &Arc<DevNode>) -> Vec<&str> {
        dn.ids
            .hardware
            .iter()
            .map(|s| s.as_str())
            .chain(dn.ids.compatible.iter().map(|s| s.as_str()))
            .collect()
    }

    async fn load_stack_layers(
        &self,
        packages: Vec<Arc<DriverPackage>>,
    ) -> Result<Vec<StackLayer>, KernelError> {
        let mut layers = Vec::with_capacity(packages.len());

        for pkg in packages {
            let driver = self.ensure_loaded(&pkg).await?;
            layers.push(StackLayer { driver });
        }

        Ok(layers)
    }

    fn resolve_class_driver(&self, class: Option<&str>) -> Option<Arc<DriverPackage>> {
        let Data::Str(service) = get_value(&class_key(class?), "Class")? else {
            return None;
        };
        if service.is_empty() {
            return None;
        }
        self.pkg_by_service(&service)
            .filter(|package| package.role == DriverRole::Function)
    }

    fn resolve_filters(
        &self,
        ids: &[&str],
        class_opt: Option<&str>,
        function_service: &str,
    ) -> (Vec<Arc<DriverPackage>>, Vec<Arc<DriverPackage>>) {
        let mut lowers = Vec::new();
        let mut uppers = Vec::new();
        let mut bases = Vec::new();

        for id in ids {
            for position in [FilterPosition::Lower, FilterPosition::Upper] {
                bases.push((filter_key("hwid", id, position), position));
            }
        }

        if let Some(class) = class_opt {
            for position in [FilterPosition::Lower, FilterPosition::Upper] {
                bases.push((filter_key("class", class, position), position));
            }

            let class_key = class_key(class);
            for (position, target_vec) in [
                (FilterPosition::Lower, &mut lowers),
                (FilterPosition::Upper, &mut uppers),
            ] {
                let list_key = format!("{class_key}/{}", position.class_list());
                if let Some(values) = get_values(&list_key) {
                    let base_order = match position {
                        FilterPosition::Lower => 10_000,
                        FilterPosition::Upper => 20_000,
                    };
                    for (name, value) in values {
                        if let (Ok(index), Data::Str(service)) = (name.parse::<u32>(), value) {
                            target_vec.push(FilterItem {
                                order: index.saturating_add(base_order),
                                service,
                            });
                        }
                    }
                }
            }
        }

        for position in [FilterPosition::Lower, FilterPosition::Upper] {
            bases.push((filter_key("driver", function_service, position), position));
        }
        for (base, position) in bases {
            let target = match position {
                FilterPosition::Lower => &mut lowers,
                FilterPosition::Upper => &mut uppers,
            };
            collect_filter_base(&base, target);
        }

        let lower_svcs = ordered_services(lowers);
        let upper_svcs = ordered_services(uppers);

        let mut lower_rts = Vec::new();
        for svc in lower_svcs {
            if let Some(rt) = self.pkg_by_service(&svc).filter(|pkg| pkg.role == DriverRole::Filter) {
                lower_rts.push(rt);
            }
        }

        let mut upper_rts = Vec::new();
        for svc in upper_svcs {
            if let Some(rt) = self.pkg_by_service(&svc).filter(|pkg| pkg.role == DriverRole::Filter) {
                upper_rts.push(rt);
            }
        }

        (lower_rts, upper_rts)
    }

    pub(crate) fn pkg_by_service(&self, svc: &str) -> Option<Arc<DriverPackage>> {
        self.hw.read().by_driver.get(&svc.to_ascii_lowercase()).filter(|pkg| pkg.start != BootType::Disabled).cloned()
    }
    #[inline]
    fn attach_layer(
        &self,
        dn: &Arc<DevNode>,
        role: StackRole,
        drv: &Arc<DriverObject>,
        index: Option<usize>,
    ) -> Result<Option<Arc<DeviceObject>>, KernelError> {
        let Some(cb) = *drv.evt_device_add.read() else {
            return Ok(None);
        };

        let topology = self.topology.lock();
        if topology.frozen.contains(&(Arc::as_ptr(dn) as usize)) {
            return Err(error_with_message(
                DriverErrorKind::DeviceRemoving,
                format_args!("device topology is closed"),
            ));
        }
        drop(topology);
        let mut dev_init = DeviceInit::new();
        let _step = cb(drv, &mut dev_init).map_err(|error| {
            error.with_context(format!("adding device for driver `{}`", drv.driver_name))
        })?;

        let devobj = DeviceObject::new(dev_init);
        unsafe {
            devobj.attach_owner(drv);
        }
        devobj.attach_devnode(dn);

        let topology = self.topology.lock();
        if topology.frozen.contains(&(Arc::as_ptr(dn) as usize)) {
            return Err(error_with_message(
                DriverErrorKind::DeviceRemoving,
                format_args!("device topology closed during attachment"),
            ));
        }
        {
            let mut stack = dn.stack.write();
            let stack = stack.as_mut().ok_or_else(|| {
                error_with_message(
                    DriverErrorKind::NoSuchDevice,
                    format_args!("device stack unavailable"),
                )
            })?;
            let layer = AttachedLayer {
                role,
                device: devobj.clone(),
                driver: Some(drv.clone()),
            };
            unsafe {
                match index {
                    Some(index) => stack.stage_filter(index, layer),
                    None => stack.attach(layer),
                }
            }.map_err(|kind| error_with_message(kind, format_args!("invalid stack attachment")))?;
        }

        drop(topology);

        Ok(Some(devobj))
    }

    async fn probe_driver(
        &self,
        driver: &Arc<DriverObject>,
        dn: &Arc<DevNode>,
        lower_target: &Arc<DeviceObject>,
    ) -> ProbeOutcome {
        let callback = *driver.evt_probe_device.read();
        let Some(callback) = callback else {
            return ProbeOutcome::Match;
        };
        let probe = DeviceObject::new(DeviceInit::new());
        unsafe {
            probe.attach_owner(driver);
        }
        probe.attach_devnode(dn);
        let context = ProbeContext {
            owner: Arc::clone(&probe),
            devnode: dn.clone(),
            lower_target: IoTarget::exact(lower_target),
            generation: lower_target.generation(),
        };
        callback(driver, &context).await
    }

    async fn rollback_attached(
        dn: &Arc<DevNode>,
        attached: &[(Arc<DriverObject>, Arc<DeviceObject>)],
    ) -> Result<(), KernelError> {
        for (driver, device) in attached.iter().rev() {
            unsafe {
                device.close_dispatch();
            }
            device.wait_dispatch_idle().await;
            let execution = unsafe { device.acquire_lifecycle() }
                .await
                .map_err(|kind| {
                    error_with_message(kind, format_args!("rollback callback is still active"))
                })?;
            let result = match unsafe { device.handlers() }.1.and_then(|ops| ops.remove) {
                Some(remove) => remove(device).await.map_err(|failure| match failure {
                    RemovalError::Refused(error) | RemovalError::Incomplete(error) => error,
                }),
                None => Err(error_with_message(
                    DriverErrorKind::NotImplemented,
                    format_args!("driver has no rollback cleanup callback"),
                )),
            };
            drop(execution);
            if let Err(error) = result {
                println!(
                    "[MANAGER] Rollback remove failed for driver `{}`: {}",
                    driver.driver_name, error
                );
                for (_, retained) in attached {
                    unsafe {
                        retained.close_dispatch();
                    }
                }
                return Err(error);
            }
            unsafe {
                device.stop_tasks();
            }
            device.wait_dispatch_idle().await;
            device.join_tasks().await;
            unsafe { device.finish_removed() }.map_err(|kind| {
                error_with_message(kind, format_args!("rollback still has active execution"))
            })?;
            {
                let mut stack = dn.stack.write();
                if let Some(stack) = stack.as_mut() {
                    unsafe { stack.detach_top(device) }.map_err(|kind| {
                        error_with_message(kind, format_args!("rollback stack order changed"))
                    })?;
                }
            }
        }
        Ok(())
    }

    async fn finish_start(dev_node: Arc<DevNode>, result: Result<(), KernelError>) {
        if result.is_ok() {
            dev_node
                .set_state(DevNodeState::Started)
                .expect("invalid device state transition");
            #[cfg(feature = "kernel-bench")]
            let enumeration = dev_node.stack.read().as_ref()
                .and_then(|stack| stack.function.as_ref())
                .and_then(|layer| {
                    let name = &layer.driver.driver_name;
                    if name.eq_ignore_ascii_case("pci") {
                        Phase::Pci.mark();
                        Some((Phase::PciDone, bench_span_guard("boot.pci-enumeration")))
                    } else if name.eq_ignore_ascii_case("volmgr") {
                        Phase::Volume.mark();
                        Some((Phase::VolumeDone, bench_span_guard("boot.volume-enumeration")))
                    } else {
                        if name.eq_ignore_ascii_case("virtio") {
                            Phase::VirtioStarted.mark();
                        }
                        None
                    }
                });
            PNP_MANAGER.notify_class_listeners(&dev_node, DeviceEvent::Started);

            let mut bus_enum_request = QueryDeviceRelations {
                relation: DeviceRelationType::BusRelations,
                devices: Vec::new(),
            };
            let result = send_down_stack(IoTarget::top(&dev_node), &mut bus_enum_request).await;
            #[cfg(feature = "kernel-bench")]
            if let Some((end, span)) = enumeration {
                drop(span);
                end.mark();
            }
            Self::process_enumerated_children(&dev_node, result);
        } else {
            if let Err(error) = result {
                println!(
                    "[MANAGER] Failed to start `{}`: {}",
                    dev_node.instance_path, error
                );
            }
            dev_node
                .set_state(DevNodeState::Stopped)
                .expect("invalid device state transition");
            PNP_MANAGER.notify_class_listeners(&dev_node, DeviceEvent::Failed);
        }
    }

    fn process_enumerated_children(
        parent_dev_node: &Arc<DevNode>,
        result: Result<DriverStep, KernelError>,
    ) {
        if let Err(error) = result {
            println!(
                "[MANAGER] Failed to enumerate children of `{}`: {}",
                parent_dev_node.instance_path, error
            );
            return;
        }

        let children_to_start: Vec<Arc<DevNode>> = parent_dev_node
            .children
            .read()
            .iter()
            .filter(|c| c.get_state() == DevNodeState::Initialized)
            .cloned()
            .collect();
        for child_dn in children_to_start {
            let dn = child_dn.clone();
            spawn_detached::<KernelExecutorPlatform, _>(async move {
                let status = PNP_MANAGER.bind_and_start(&dn).await;
                if let Some(err) = status.err() {
                    println!(
                        "[MANAGER] Failed to bind and start node: {:#?} with error: {:#?}",
                        dn.instance_path, err
                    );
                }
            });
        }
    }

    fn initialize_driver(
        pkg: Arc<DriverPackage>,
        module: ModuleHandle,
    ) -> Result<Arc<DriverObject>, KernelError> {
        let key = pkg.name.to_ascii_lowercase();
        let runtime = Arc::new(DriverRuntime::new(pkg.clone(), module.clone(), 0));
        let driver = DriverObject::allocate(runtime, pkg.name.clone());
        let any: ObjRef = driver.clone();
        let driver_object = Object::new(ObjectPayload::Generic(any));
        let module_object = Object::new(ObjectPayload::Module(module.clone()));
        let initialized = (|| {
            let vaddr = module.read().exports.iter()
                .find(|export| export.name == "DriverEntry")
                .map(|export| export.vaddr)
                .ok_or_else(|| error_with_message(
                    DriverErrorKind::DeviceError,
                    format_args!("driver {} does not export DriverEntry", pkg.name),
                ))?;
            OBJECT_MANAGER.link_many([
                (format!(r"{MODULE_ROOT}\{}", pkg.name), module_object.clone()),
                (format!(r"{DRIVER_ROOT}\{}", pkg.name), driver_object.clone()),
            ]).map_err(namespace_error)?;
            let entry: unsafe extern "C" fn(&Arc<DriverObject>) -> Result<(), KernelError> =
                unsafe { transmute(vaddr as *const ()) };
            IN_DRIVER_ENTRY.set(true);
            let result = unsafe { entry(&driver) };
            IN_DRIVER_ENTRY.set(false);
            result.with_context(|| format!("initializing driver {}", pkg.name))
        })();
        if let Err(mut error) = initialized {
            unsafe { driver.runtime.close_bindings() };
            driver.runtime.set_state(DriverState::Failed).expect("driver initialization state");
            for object in [&driver_object, &module_object] {
                if object.canonical_path().is_some() {
                    if let Err(failure) = OBJECT_MANAGER.unlink_object(object) {
                        error = error.with_related_error("driver publication rollback", namespace_error(failure));
                    }
                }
            }
            PNP_MANAGER.class_listeners.lock().retain(|_, listener| {
                !listener.dev.owner().is_some_and(|owner| Arc::ptr_eq(owner, &driver))
            });
            let mut removals = Vec::new();
            for node in Self::collect_children(&PNP_MANAGER.dev_root) {
                if let Some(pdo) = node.get_pdo()
                    && pdo.owner().is_some_and(|owner| Arc::ptr_eq(owner, &driver))
                {
                    unsafe { pdo.close_dispatch() };
                    removals.push(PNP_MANAGER.request_removal(&node, None));
                }
            }
            PNP_MANAGER.drivers.lock().insert(key.clone(), driver);
            drop(driver_object);
            drop(module_object);
            drop(module);
            spawn_detached::<KernelExecutorPlatform, _>(async move {
                for removal in removals {
                    match removal.await {
                        Ok(report) if report.retained.is_empty() => {}
                        result => {
                            println!("[MANAGER] Retained control device for {key}: {result:?}");
                        }
                    }
                }
                match PNP_MANAGER.request_driver_unload(key.clone()).await {
                    Ok(DriverUnloadResult::Unloaded | DriverUnloadResult::NotLoaded) => {}
                    result => println!("[MANAGER] Retained failed initialization for {key}: {result:?}"),
                }
            });
            return Err(error);
        }
        driver.runtime.set_state(DriverState::Started).expect("driver initialization state");
        PNP_MANAGER.drivers.lock().insert(key, driver.clone());
        Ok(driver)
    }

    async fn ensure_loaded(
        &self,
        pkg: &Arc<DriverPackage>,
    ) -> Result<Arc<DriverObject>, KernelError> {
        if IN_DRIVER_ENTRY.get() {
            return Err(error_with_message(
                DriverErrorKind::DeviceNotReady,
                format_args!("recursive driver initialization"),
            ));
        }
        let key = pkg.name.to_ascii_lowercase();
        let reservation = match PNP_MANAGER.loads.claim(key.clone()) {
            Ok(owner) => owner,
            Err(completion) => return completion.wait().await,
        };
        let completion = reservation.completion.clone();
        let loaded = self.drivers.lock().get(&key).cloned();
        if let Some(driver) = loaded {
            let result = if !driver.runtime.bindings_open() {
                Err(error_with_message(
                    DriverErrorKind::DeviceRemoving,
                    format_args!("driver {key} has closed new bindings"),
                ))
            } else {
                Ok(driver)
            };
            *completion.result.lock() = Some(result.clone());
            return result;
        }
        let pkg = pkg.clone();
        spawn_detached::<KernelExecutorPlatform, _>(async move {
            let result = async {
                let pm = PROGRAM_MANAGER.get(0).expect("kernel program missing");
                let module = Program::load_module_for(&pm, pkg.image_path.clone(), Vec::new())
                    .await
                    .map_err(|error| {
                        error_with_message(
                            DriverErrorKind::DeviceError,
                            format_args!("loading driver {} from {:?}: {error:?}", pkg.name, pkg.image_path),
                        )
                    })?;
                Self::initialize_driver(pkg, module)
            }.await;
            *reservation.completion.result.lock() = Some(result);
        });
        completion.wait().await
    }

    pub async fn invalidate_device_relations_for_node(
        &self,
        dev_node: &Arc<DevNode>,
        relation: DeviceRelationType,
    ) -> Result<(), KernelError> {
        let mut req = QueryDeviceRelations {
            relation,
            devices: Vec::new(),
        };
        let result = send_down_stack(IoTarget::top(dev_node), &mut req).await;
        match result {
            Ok(step) => {
                Self::process_enumerated_children(dev_node, Ok(step));
                Ok(())
            }
            Err(error) => {
                Self::process_enumerated_children(dev_node, Err(error.clone()));
                Err(error)
            }
        }
    }

    pub fn create_symlink(&self, link_path: String, target_path: String) -> Result<(), OmError> {
        let link_path = device_link_path(&link_path);
        let target_path = device_link_path_if_public(&target_path);
        OBJECT_MANAGER.symlink(link_path, target_path.as_ref(), false)
    }

    pub fn replace_symlink(&self, link_path: String, target_path: String) -> Result<(), OmError> {
        let link_path = device_link_path(&link_path);
        let target_path = device_link_path_if_public(&target_path);
        OBJECT_MANAGER.symlink(link_path, target_path.as_ref(), true)
    }

    pub fn create_device_symlink_top(
        &self,
        instance_path: String,
        link_path: String,
    ) -> Result<(), OmError> {
        let target = device_path(&instance_path, "Top");
        let link_path = device_link_path(&link_path);
        OBJECT_MANAGER.symlink(link_path, &target, false)
    }

    pub fn remove_symlink(&self, link_path: String) -> Result<(), OmError> {
        OBJECT_MANAGER.unlink(device_link_path(&link_path))
    }

    pub fn resolve_targetio_from_symlink(&self, p: String) -> Option<IoTarget> {
        self.resolve_targetio_from_symlink_ref(&p)
    }

    pub fn resolve_targetio_from_symlink_ref(&self, p: &str) -> Option<IoTarget> {
        let mut p = device_link_path_if_public(p);
        for _ in 0..32 {
            let o = OBJECT_MANAGER.open_kernel(p.as_ref()).ok()?;
            match &o.payload {
                ObjectPayload::Device(binding) => return Some(binding.target.downgrade()),
                ObjectPayload::Directory(_) => {
                    p = Cow::Owned(format!("{}\\Top", p.as_ref()));
                }
                ObjectPayload::Symlink(_) => return None,
                _ => return None,
            }
        }
        None
    }

    pub fn add_class_listener(
        &self,
        class: String,
        listener_dev: Arc<DeviceObject>,
        cb: ClassEventCallback,
    ) -> u64 {
        if listener_dev
            .owner()
            .is_some_and(|owner| !owner.runtime.bindings_open())
        {
            return 0;
        }
        let id = self.next_listener_id.fetch_add(1, Ordering::AcqRel) + 1;
        self.class_listeners.lock().insert(
            id,
            ClassListener {
                class: class.clone(),
                dev: listener_dev.clone(),
                cb,
            },
        );
        let mut pending = Vec::new();
        let mut nodes = vec![self.root()];
        while let Some(node) = nodes.pop() {
            nodes.extend(node.children.read().iter().cloned());
            if node
                .class
                .as_ref()
                .is_some_and(|candidate| candidate.eq_ignore_ascii_case(&class))
            {
                pending.push(node);
            }
        }
        for node in pending {
            let event = if node.state() == DevNodeState::Started {
                DeviceEvent::Started
            } else {
                DeviceEvent::Created
            };
            if let Ok(_dispatch) = listener_dev.acquire_dispatch() {
                cb(node, event, &listener_dev);
            }
        }
        id
    }

    pub fn remove_class_listener(&self, id: u64) -> bool {
        self.class_listeners.lock().remove(&id).is_some()
    }

    fn notify_class_listeners(&self, dn: &Arc<DevNode>, event: DeviceEvent) {
        let Some(cls) = dn.class.as_ref() else { return };
        let hits: Vec<(Arc<DeviceObject>, ClassEventCallback)> = {
            let map = self.class_listeners.lock();
            map.values()
                .filter(|l| l.class.eq_ignore_ascii_case(cls))
                .map(|l| (l.dev.clone(), l.cb))
                .collect()
        };
        for (dev, cb) in hits {
            if let Ok(_dispatch) = dev.acquire_dispatch() {
                cb(dn.clone(), event, &dev);
            }
        }
    }

    pub fn print_device_tree(&self) {
        fn state_rank(s: DevNodeState) -> u8 {
            match s {
                DevNodeState::Started => 7,
                DevNodeState::DriversBound => 6,
                DevNodeState::Initialized => 5,
                DevNodeState::Stopped => 4,
                DevNodeState::Faulted => 3,
                DevNodeState::SurpriseRemoved => 2,
                DevNodeState::Deleted => 1,
                DevNodeState::Empty => 0,
            }
        }
        fn print_node_line(dn: &Arc<DevNode>, depth: usize) {
            let indent = "  ".repeat(depth);
            let state = dn.get_state();
            let class = dn.class.as_deref().unwrap_or("-");
            let hwid = dn.ids.hardware.first().map(|s| s.as_str()).unwrap_or("-");
            println!(
                "{}{}  [{:?}]  class={}  inst={}  hwid={}",
                indent, dn.name, state, class, dn.instance_path, hwid
            );
            if let Some(stk) = dn.stack.read().as_ref() {
                let mut parts: Vec<&str> = Vec::new();
                if !stk.lower.is_empty() {
                    parts.push("lower");
                }
                if stk.function.is_some() {
                    parts.push("func");
                }
                if !stk.upper.is_empty() {
                    parts.push("upper");
                }
                if !parts.is_empty() {
                    let sub = "  ".repeat(depth + 1);
                    println!("{}stack: {}", sub, parts.join("/"));
                }
            }
        }
        fn print_subtree(dn: &Arc<DevNode>, depth: usize) {
            print_node_line(dn, depth);
            let mut kids = {
                let g = dn.children.read();
                g.iter().cloned().collect::<Vec<_>>()
            };
            kids.sort_by(|a, b| {
                state_rank(a.get_state())
                    .cmp(&state_rank(b.get_state()))
                    .then_with(|| a.name.cmp(&b.name))
            });
            for ch in kids {
                print_subtree(&ch, depth + 1);
            }
        }
        let root = self.root();
        print_subtree(&root, 0);
    }

    pub fn get_device_target(&self, instance_path: &str) -> Option<IoTarget> {
        let om_path = device_path(instance_path, "Top");
        if let Ok(object) = OBJECT_MANAGER.open_kernel(om_path)
            && let ObjectPayload::Device(binding) = &object.payload
        {
            return Some(binding.target.downgrade());
        }
        self.dev_root
            .find_child_by_path(instance_path)
            .filter(|dn| dn.state() == DevNodeState::Started)
            .map(|dn| IoTarget::top(&dn))
    }

    pub fn create_control_device(
        &self,
        driver: &Arc<DriverObject>,
        name: String,
        init: DeviceInit,
        link: Option<String>,
    ) -> Result<Arc<DeviceObject>, KernelError> {
        let dev = DeviceObject::new(init);
        unsafe {
            dev.attach_owner(driver);
        }
        let node = DevNode::new_child(
            name.clone(),
            format!("Control\\{name}"),
            DeviceIds {
                hardware: Vec::new(),
                compatible: Vec::new(),
            },
            None,
            &self.dev_root,
        );
        dev.attach_devnode(&node);
        node.set_pdo(dev.clone());
        node.set_state(DevNodeState::DriversBound)
            .expect("control device binding transition failed");
        node.set_state(DevNodeState::Started)
            .expect("control device start transition failed");
        let topology = self.topology.lock();
        if topology.frozen.contains(&(Arc::as_ptr(&self.dev_root) as usize))
            || !driver.runtime.bindings_open()
        {
            return Err(error_with_message(
                DriverErrorKind::DeviceRemoving,
                format_args!("control device creation closed"),
            ));
        }
        dev.set_started(true);
        let object = Object::device((&dev).into());
        let mut entries = vec![(device_path(&node.instance_path, "Device"), object.clone())];
        if let Some(link) = link {
            entries.push((device_link_path(&link), Object::symlink_to(object, ObjectRights::all())));
        } else if let Some(interface) = &dev.user_interface {
            entries.push((interface_path(interface.id, None), Object::symlink_to(object, interface.rights)));
        }
        let mut children = self.dev_root.children.write();
        children.try_reserve(1).map_err(|_| namespace_error(OmError::OutOfMemory))?;
        OBJECT_MANAGER.link_many(entries).map_err(namespace_error)?;
        children.push(node);
        Ok(dev)
    }
}

lazy_static! {
    pub static ref PNP_MANAGER: PnpManager = PnpManager::new();
}
