#[path = "errors.rs"]
mod errors;
#[path = "unload.rs"]
pub(crate) mod unload;
use errors::ErrorIncident;
#[path = "removal.rs"]
mod removal;
use super::driver_index::{
    FilterPosition, HwIndex, build_hw_index, class_key, escape_key, filter_key, read_driver_package,
};
use crate::drivers::pnp::device::DevNodeExt;
use crate::error::error_with_message;
use crate::executable::program::{PROGRAM_MANAGER, Program};
use crate::object_manager::manager::{OBJECT_MANAGER, ObjRef, Object, ObjectPayload};
use crate::println;
use crate::registry::reg::{create_key, get_key, get_value, list_keys, set_value};
use crate::scheduling::runtime::KernelExecutorPlatform;
use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use alloc::{format, vec};
use core::mem::transmute;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_executor::runtime::spawn_detached;
use kernel_routing::pnp::{send_down_stack, send_to_device};
use kernel_types::ClassEventCallback;
use kernel_types::device::{
    AttachedLayer, DevNode, DevNodeState, DeviceInit, DeviceObject, DriverObject, DriverPackage,
    DriverRuntime, DriverState, ProtocolBinding, ProtocolDependency, ProtocolId, StackLayer,
    StackRole,
};
use kernel_types::error::{DriverErrorKind, KernelError, ResultErrorContext};
use kernel_types::io::IoTarget;
use kernel_types::object_manager::OmError;
use kernel_types::pnp::{
    BootType, DeviceEvent, DeviceIds, DeviceRelationType, DriverRole, DriverStep, InitComplete,
    PnpOp, ProbeContext, ProbeOutcome, QueryDeviceRelations, RemovalError, StartDevice,
};
use kernel_types::status::Data;
use lazy_static::lazy_static;
use removal::RemovalOperation;
use spin::{Mutex, RwLock};

#[derive(Clone)]
struct FilterItem {
    order: u32,
    service: String,
}

async fn collect_filter_base(base: &str, target: &mut Vec<FilterItem>) {
    if let Ok(children) = list_keys(base).await {
        for svc_path in children {
            let order = match get_value(&svc_path, "Order").await {
                Some(Data::U32(value)) => value,
                _ => 100,
            };
            let service = match get_value(&svc_path, "Service").await {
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

fn device_link_path(path: &str) -> String {
    let trimmed = path.trim_start_matches(['\\', '/']);
    let relative = trimmed
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("GLOBAL\\"))
        .map(|_| &trimmed[7..])
        .or_else(|| {
            trimmed
                .get(..14)
                .filter(|prefix| prefix.eq_ignore_ascii_case("Links\\Devices\\"))
                .map(|_| &trimmed[14..])
        })
        .unwrap_or(trimmed);
    format!("\\Links\\Devices\\{}", relative)
}

fn device_link_path_if_public(path: &str) -> Cow<'_, str> {
    let trimmed = path.trim_start_matches(['\\', '/']);
    if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("GLOBAL\\"))
        || trimmed
            .get(..14)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("Links\\Devices\\"))
    {
        Cow::Owned(device_link_path(path))
    } else {
        Cow::Borrowed(path)
    }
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
    drivers: async_lock::Mutex<BTreeMap<String, Arc<DriverObject>>>,
    dev_root: Arc<DevNode>,
    class_listeners: Mutex<BTreeMap<u64, ClassListener>>,
    next_listener_id: AtomicU64,
    topology: Mutex<PnpTopology>,
    lifecycle: async_lock::Mutex<()>,
    errors: Mutex<BTreeMap<usize, Arc<ErrorIncident>>>,
    next_incident: AtomicU64,
}

impl PnpManager {
    const BINDINGS_KEY: &'static str = "SYSTEM/CurrentControlSet/Pnp/Bindings";
    const PREFERRED_FUNCTION_DRIVER: &'static str = "PreferredFunctionDriver";

    pub fn new() -> Self {
        Self {
            hw: RwLock::new(Arc::new(HwIndex::new())),
            drivers: async_lock::Mutex::new(BTreeMap::new()),
            dev_root: DevNode::new_root(),
            class_listeners: Mutex::new(BTreeMap::new()),
            next_listener_id: AtomicU64::new(0),
            topology: Mutex::new(PnpTopology::default()),
            lifecycle: async_lock::Mutex::new(()),
            errors: Mutex::new(BTreeMap::new()),
            next_incident: AtomicU64::new(1),
        }
    }

    pub fn open_protocol(
        &self,
        consumer: &Arc<DeviceObject>,
        node: Option<&Arc<DevNode>>,
        id: ProtocolId,
        public: bool,
    ) -> Result<ProtocolBinding, DriverErrorKind> {
        let next_lower = node.is_none();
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
        let node = node
            .cloned()
            .or_else(|| consumer_node.clone())
            .ok_or(DriverErrorKind::NoSuchDevice)?;
        if topology.frozen.contains(&(Arc::as_ptr(&node) as usize)) {
            return Err(DriverErrorKind::DeviceRemoving);
        }
        let snapshot = {
            let stack = node.stack.read();
            let stack = stack.as_ref().ok_or(DriverErrorKind::NoSuchDevice)?;
            if public
                && !stack
                    .public_protocols
                    .iter()
                    .any(|protocol| protocol.id == id)
            {
                return Err(DriverErrorKind::NotImplemented);
            }
            stack.snapshot()
        };
        let consumer_index = snapshot
            .iter()
            .position(|layer| Arc::ptr_eq(&layer.device, consumer));
        let limit = if !next_lower {
            snapshot.len()
        } else {
            consumer_index.unwrap_or(snapshot.len())
        };
        let (provider_index, provider) = snapshot[..limit]
            .iter()
            .enumerate()
            .rev()
            .find(|(_, layer)| layer.device.has_protocol(id))
            .map(|(index, layer)| (index, layer.device.clone()))
            .ok_or(DriverErrorKind::NotImplemented)?;
        if provider
            .owner()
            .is_some_and(|owner| !owner.runtime.bindings_open())
        {
            return Err(DriverErrorKind::DeviceRemoving);
        }
        let same_node = consumer_node
            .as_ref()
            .is_some_and(|own| Arc::ptr_eq(own, &node));
        if same_node && consumer_index.is_some_and(|index| provider_index > index) {
            return Err(DriverErrorKind::InvalidParameter);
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
            return unsafe { provider.bind_protocol(consumer, id, None) };
        }
        let consumer_key = Arc::as_ptr(consumer) as usize;
        let provider_key = Arc::as_ptr(&provider) as usize;
        let existing = topology.providers.get_mut(&consumer_key).and_then(|edges| {
            edges.retain(|edge| edge.strong_count() != 0);
            edges.iter().filter_map(Weak::upgrade).find(|edge| {
                edge.provider
                    .upgrade()
                    .is_some_and(|endpoint| Arc::ptr_eq(&endpoint, &provider))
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
                provider: Arc::downgrade(&provider),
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
        unsafe { provider.bind_protocol(consumer, id, Some(dependency)) }
    }

    pub fn root(&self) -> Arc<DevNode> {
        self.dev_root.clone()
    }

    pub async fn init_from_registry(&self) -> Result<(), KernelError> {
        self.rebuild_index().await?;
        let boot_packages = self.collect_boot_packages();

        for pkg in boot_packages {
            match self.ensure_loaded(&pkg).await {
                Ok(driver) if self.ensure_driver_entry(&driver).is_ok() => {}
                Ok(_) => println!("-> initialize boot service {} failed", pkg.name),
                Err(error) => println!("-> load boot service {} failed: {:?}", pkg.name, error),
            }
        }

        let root = self.root();
        if root.get_pdo().is_none() {
            let pdo = DeviceObject::new(DeviceInit::new());
            pdo.attach_devnode(&root);
            root.set_pdo(pdo.clone());
            let base = format!("\\Device\\{}", root.instance_path);
            let _ = OBJECT_MANAGER.mkdir_p(base.clone());
            let object = Object::with_name("PDO".to_string(), ObjectPayload::Device(pdo));
            let _ = OBJECT_MANAGER.link(format!("{base}\\PDO"), &object);
        }
        if let Err(error) = self.bind_and_start(&root).await {
            println!("-> bind/start root failed: {:?}", error);
        }

        Ok(())
    }

    fn collect_boot_packages(&self) -> Vec<Arc<DriverPackage>> {
        let hw = self.hw.read();
        hw.by_driver
            .values()
            .filter(|p| p.start == BootType::Boot && p.role == DriverRole::Service)
            .cloned()
            .collect()
    }

    pub async fn rebuild_index(&self) -> Result<(), KernelError> {
        let hw = build_hw_index().await?;
        *self.hw.write() = Arc::new(hw);
        Ok(())
    }

    pub async fn restart_devices(&self, instance_paths: Vec<String>) -> Result<(), KernelError> {
        let lifecycle = self.lifecycle.lock().await;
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
        self.rescan_buses_started(&root);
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
            if Self::node_needs_function_driver(&node) && Self::can_rebind_state(state) {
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

    pub fn create_child_devnode_and_pdo(
        &self,
        parent: &Arc<DeviceObject>,
        name: String,
        instance_path: String,
        ids: DeviceIds,
        class: Option<String>,
    ) -> Result<(Arc<DevNode>, Arc<DeviceObject>), KernelError> {
        self.create_child_devnode_and_pdo_inner(
            parent,
            name,
            instance_path,
            ids,
            class,
            DeviceInit::new(),
        )
    }

    pub fn create_child_devnode_and_pdo_with_init(
        &self,
        parent: &Arc<DeviceObject>,
        name: String,
        instance_path: String,
        ids: DeviceIds,
        class: Option<String>,
        init: DeviceInit,
    ) -> Result<(Arc<DevNode>, Arc<DeviceObject>), KernelError> {
        self.create_child_devnode_and_pdo_inner(parent, name, instance_path, ids, class, init)
    }

    fn create_child_devnode_and_pdo_inner(
        &self,
        parent: &Arc<DeviceObject>,
        name: String,
        instance_path: String,
        ids: DeviceIds,
        class: Option<String>,
        init: DeviceInit,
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
        let topology = self.topology.lock();
        if topology.frozen.contains(&(Arc::as_ptr(&parent) as usize))
            || topology.fatal_paths.contains(&instance_path)
        {
            return Err(error_with_message(
                DriverErrorKind::DeviceRemoving,
                format_args!("parent topology is closed"),
            ));
        }
        let mut children = parent.children.write();
        if let Some(existing) = children
            .iter()
            .find(|child| child.instance_path == instance_path)
        {
            if let Some(pdo) = existing.get_pdo() {
                return Ok((existing.clone(), pdo));
            }
        }
        let dev_node = DevNode::new_child(name, instance_path, ids, class, &parent);
        let pdo = DeviceObject::new(init);
        pdo.attach_devnode(&dev_node);
        let owner = enumerator.owner().ok_or_else(|| {
            error_with_message(
                DriverErrorKind::DeviceNotReady,
                format_args!("enumerator has no driver owner"),
            )
        })?;
        unsafe {
            pdo.attach_owner(owner);
        }

        dev_node.set_pdo(pdo.clone());
        children.push(dev_node.clone());
        drop(children);
        drop(topology);

        let base = format!("\\Device\\{}", dev_node.instance_path);
        let _ = OBJECT_MANAGER.mkdir_p("\\Device");
        let _ = OBJECT_MANAGER.mkdir_p(base.clone());
        let pdo_obj = Object::with_name("PDO".into(), ObjectPayload::Device(pdo.clone()));
        let _ = OBJECT_MANAGER.link(format!("{}\\PDO", base), &pdo_obj);
        self.notify_class_listeners(&dev_node, DeviceEvent::Created);
        Ok((dev_node, pdo))
    }

    pub async fn bind_and_start(&self, dn: &Arc<DevNode>) -> Result<(), KernelError> {
        let _lifecycle = self.lifecycle.lock().await;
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
        self.bind_device(dn).await?;
        let has_function = dn
            .stack
            .read()
            .as_ref()
            .and_then(|stack| stack.function.as_ref())
            .is_some();
        if !has_function {
            return Ok(());
        }
        self.start_stack(dn).await;
        Ok(())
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

    async fn bind_device(&self, dn: &Arc<DevNode>) -> Result<(), KernelError> {
        let Some(function_pkg) = self.select_function_package(dn).await? else {
            dn.set_state(DevNodeState::Initialized)
                .expect("invalid device state transition");
            return Ok(());
        };

        let function_driver = self.ensure_loaded(&function_pkg).await?;
        let (lower_pkgs, upper_pkgs) = self
            .resolve_filters(
                &Self::hardware_ids(dn),
                dn.class.as_deref(),
                &function_pkg.name,
            )
            .await?;

        let function_layer = StackLayer {
            driver: function_driver,
        };
        let lower_layers = self.load_stack_layers(lower_pkgs).await?;
        let upper_layers = self.load_stack_layers(upper_pkgs).await?;

        Self::install_bound_stack(dn, function_layer, lower_layers, upper_layers);
        dn.set_state(DevNodeState::DriversBound)
            .expect("invalid device state transition");
        Ok(())
    }

    async fn select_function_package(
        &self,
        dn: &Arc<DevNode>,
    ) -> Result<Option<Arc<DriverPackage>>, KernelError> {
        let ids = Self::all_driver_ids(dn);
        let mut candidates = self.hw.read().matching(&ids, DriverRole::Function);
        let target = dn.get_pdo().ok_or_else(|| {
            error_with_message(
                DriverErrorKind::NoSuchDevice,
                format_args!("device node `{}` has no PDO", dn.instance_path),
            )
        })?;

        if let Some(hint) = Self::preferred_function_driver(dn).await {
            if let Some(index) = candidates
                .iter()
                .position(|candidate| candidate.pkg.name == hint)
            {
                candidates[..=index].rotate_right(1);
            }
        }

        for candidate in candidates {
            let driver = self.ensure_loaded(&candidate.pkg).await?;
            let outcome = self.probe_driver(&driver, dn, &target).await;
            match outcome {
                ProbeOutcome::Match => return Ok(Some(candidate.pkg)),
                ProbeOutcome::NoMatch => continue,
                ProbeOutcome::Error(error) => return Err(error),
            }
        }

        let Some(package) = self.resolve_class_driver(dn.class.as_deref()).await? else {
            return Ok(None);
        };
        let driver = self.ensure_loaded(&package).await?;
        match self.probe_driver(&driver, dn, &target).await {
            ProbeOutcome::Match => Ok(Some(package)),
            ProbeOutcome::NoMatch => Ok(None),
            ProbeOutcome::Error(error) => Err(error),
        }
    }
    fn binding_key(instance_path: &str) -> String {
        format!("{}/{}", Self::BINDINGS_KEY, escape_key(instance_path))
    }

    async fn preferred_function_driver(dn: &Arc<DevNode>) -> Option<String> {
        let key = Self::binding_key(&dn.instance_path);
        match get_value(&key, Self::PREFERRED_FUNCTION_DRIVER).await {
            Some(Data::Str(driver_name)) if !driver_name.is_empty() => Some(driver_name),
            _ => None,
        }
    }

    pub async fn set_preferred_function_driver(
        &self,
        instance_path: &str,
        driver_name: &str,
    ) -> Result<(), KernelError> {
        for key in [
            "SYSTEM/CurrentControlSet/Pnp",
            Self::BINDINGS_KEY,
            &Self::binding_key(instance_path),
        ] {
            if get_key(key).await.is_none() {
                create_key(key.to_string()).await?;
            }
        }
        set_value(
            &Self::binding_key(instance_path),
            Self::PREFERRED_FUNCTION_DRIVER,
            Data::Str(driver_name.to_string()),
        )
        .await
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

    fn install_bound_stack(
        dn: &Arc<DevNode>,
        function_layer: StackLayer,
        lower_layers: Vec<StackLayer>,
        upper_layers: Vec<StackLayer>,
    ) {
        let mut stack = dn.stack.write();
        let stack = stack.as_mut().unwrap();
        stack.function = Some(function_layer);
        stack.lower = lower_layers;
        stack.upper = upper_layers;
    }

    async fn resolve_class_driver(
        &self,
        class_opt: Option<&str>,
    ) -> Result<Option<Arc<DriverPackage>>, KernelError> {
        let Some(class) = class_opt else {
            return Ok(None);
        };

        let class_key = class_key(class);
        let svc = match get_value(&class_key, "Class").await {
            Some(Data::Str(s)) if !s.is_empty() => s,
            _ => return Ok(None),
        };

        if let Some(pkg) = self.hw.read().by_driver.get(&svc) {
            return Ok(Some(pkg.clone()));
        }

        Ok(self
            .pkg_by_service(&svc)
            .await
            .filter(|package| package.role == DriverRole::Function))
    }

    async fn resolve_filters(
        &self,
        ids: &[&str],
        class_opt: Option<&str>,
        function_service: &str,
    ) -> Result<(Vec<Arc<DriverPackage>>, Vec<Arc<DriverPackage>>), KernelError> {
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
                if let Some(k) = get_key(&list_key).await {
                    let base_order = match position {
                        FilterPosition::Lower => 10_000,
                        FilterPosition::Upper => 20_000,
                    };
                    for i in 0..k.values.len() {
                        let idxs = format!("{}", i);
                        if let Some(Data::Str(svc)) = get_value(&list_key, &idxs).await {
                            target_vec.push(FilterItem {
                                order: base_order + (i as u32),
                                service: svc,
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
            collect_filter_base(&base, target).await;
        }

        let lower_svcs = ordered_services(lowers);
        let upper_svcs = ordered_services(uppers);

        let mut lower_rts = Vec::new();
        for svc in lower_svcs {
            if let Some(rt) = self.pkg_by_service(&svc).await {
                lower_rts.push(rt);
            }
        }

        let mut upper_rts = Vec::new();
        for svc in upper_svcs {
            if let Some(rt) = self.pkg_by_service(&svc).await {
                upper_rts.push(rt);
            }
        }

        Ok((lower_rts, upper_rts))
    }

    async fn pkg_by_service(&self, svc: &str) -> Option<Arc<DriverPackage>> {
        if let Some(p) = self.hw.read().by_driver.get(svc) {
            return Some(p.clone());
        }

        read_driver_package(svc).await
    }
    #[inline]
    fn ensure_driver_entry(&self, drv: &Arc<DriverObject>) -> Result<(), KernelError> {
        let rt = &drv.runtime;
        if !rt.bindings_open() {
            return Err(error_with_message(
                DriverErrorKind::DeviceRemoving,
                format_args!("driver unload has closed new bindings"),
            ));
        }

        match rt.get_state() {
            DriverState::Started | DriverState::Continue => return Ok(()),
            DriverState::Failed => {
                return Err(error_with_message(
                    DriverErrorKind::DeviceError,
                    format_args!(
                        "driver `{}` previously failed initialization",
                        drv.driver_name
                    ),
                ));
            }
            _ => {}
        }

        let m = rt.module.read();
        if let Some(vaddr) = m
            .exports
            .iter()
            .find(|e| e.name == "DriverEntry")
            .map(|e| e.vaddr)
        {
            let entry: unsafe extern "C" fn(&Arc<DriverObject>) -> Result<(), KernelError> =
                unsafe { transmute(vaddr as *const ()) };

            drop(m);

            match unsafe { entry(drv) } {
                Ok(()) => {
                    rt.set_state(DriverState::Started)
                        .expect("invalid driver state transition");
                    Ok(())
                }
                Err(error) => {
                    rt.set_state(DriverState::Failed)
                        .expect("invalid driver state transition");
                    Err(error.with_context(format!("initializing driver `{}`", drv.driver_name)))
                }
            }
        } else {
            rt.set_state(DriverState::Failed)
                .expect("invalid driver state transition");
            Err(error_with_message(
                DriverErrorKind::DeviceError,
                format_args!("driver `{}` does not export DriverEntry", drv.driver_name),
            ))
        }
    }
    #[inline]
    fn attach_one_above(
        &self,
        dn: &Arc<DevNode>,
        role: StackRole,
        drv: &Arc<DriverObject>,
    ) -> Result<Option<Arc<DeviceObject>>, KernelError> {
        self.ensure_driver_entry(drv)?;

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
            unsafe {
                stack
                    .attach(AttachedLayer {
                        role,
                        device: devobj.clone(),
                        driver: Some(drv.clone()),
                    })
                    .map_err(|kind| {
                        error_with_message(kind, format_args!("invalid stack attachment"))
                    })?;
            }
        }

        drop(topology);

        let stack_dir = format!("\\Device\\{}\\Stack", dn.instance_path);
        let _ = OBJECT_MANAGER.mkdir_p(stack_dir.clone());
        let uniq = (Arc::as_ptr(&devobj) as usize) as u64;
        let leaf = format!("{}-{:x}", drv.driver_name, uniq);
        let obj = Object::with_name(leaf.clone(), ObjectPayload::Device(devobj.clone()));
        let _ = OBJECT_MANAGER.link(format!("{}\\{}", stack_dir, leaf), &obj);

        Ok(Some(devobj))
    }

    async fn probe_driver(
        &self,
        driver: &Arc<DriverObject>,
        dn: &Arc<DevNode>,
        lower_target: &Arc<DeviceObject>,
    ) -> ProbeOutcome {
        if let Err(error) = self.ensure_driver_entry(driver) {
            return ProbeOutcome::Error(error);
        }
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
            lower_target: lower_target.into(),
            generation: lower_target.generation(),
        };
        callback(driver, &context).await
    }

    async fn rollback_attached(
        dn: &Arc<DevNode>,
        attached: &[(Arc<DriverObject>, Arc<DeviceObject>)],
    ) -> Result<(), KernelError> {
        let stack_dir = format!("\\Device\\{}\\Stack", dn.instance_path);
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
            let leaf = format!("{}-{:x}", driver.driver_name, Arc::as_ptr(device) as usize);
            let _ = OBJECT_MANAGER.unlink(format!("{stack_dir}\\{leaf}"));
        }
        Ok(())
    }

    async fn start_stack(&self, dn: &Arc<DevNode>) {
        let Some(pdo) = dn.get_pdo() else {
            dn.set_state(DevNodeState::Faulted)
                .expect("invalid device state transition");
            return;
        };
        let bindings = {
            let guard = dn.stack.read();
            let Some(stack) = guard.as_ref() else {
                dn.set_state(DevNodeState::Faulted)
                    .expect("invalid device state transition");
                return;
            };
            stack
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
                .collect::<Vec<_>>()
        };
        let mut attached = Vec::new();
        let mut top = pdo;
        let mut has_function = false;
        for (role, driver) in bindings {
            if role != StackRole::Function {
                match self.probe_driver(&driver, dn, &top).await {
                    ProbeOutcome::NoMatch => continue,
                    ProbeOutcome::Error(error) => {
                        let error = match Self::rollback_attached(dn, &attached).await {
                            Ok(()) => error,
                            Err(cleanup) => {
                                error.with_related_error("retained failed stack cleanup", cleanup)
                            }
                        };
                        Self::finish_start(dn.clone(), Err(error)).await;
                        return;
                    }
                    ProbeOutcome::Match => {}
                }
            }
            match self.attach_one_above(dn, role, &driver) {
                Ok(Some(device)) => {
                    attached.push((driver, device.clone()));
                    if let Err(error) = Self::start_device_object(&device).await {
                        let error = match Self::rollback_attached(dn, &attached).await {
                            Ok(()) => error,
                            Err(cleanup) => {
                                error.with_related_error("retained failed stack cleanup", cleanup)
                            }
                        };
                        Self::finish_start(dn.clone(), Err(error)).await;
                        return;
                    }
                    has_function |= role == StackRole::Function;
                    top = device;
                }
                Ok(None) => {}
                Err(error) => {
                    let error = match Self::rollback_attached(dn, &attached).await {
                        Ok(()) => error,
                        Err(cleanup) => {
                            error.with_related_error("retained failed stack cleanup", cleanup)
                        }
                    };
                    Self::finish_start(dn.clone(), Err(error)).await;
                    return;
                }
            }
        }
        if !has_function {
            if let Err(error) = Self::rollback_attached(dn, &attached).await {
                println!("[MANAGER] Retained failed stack cleanup: {error}");
            }
            dn.set_state(DevNodeState::Faulted)
                .expect("invalid device state transition");
            return;
        }
        let base = format!("\\Device\\{}", dn.instance_path);
        let _ = OBJECT_MANAGER.mkdir_p(base.clone());
        let _ = OBJECT_MANAGER.unlink(format!("{}\\Top", base));
        let top_obj = Object::with_name("Top".into(), ObjectPayload::Device(top));
        let _ = OBJECT_MANAGER.link(format!("{}\\Top", base), &top_obj);
        Self::finish_start(dn.clone(), Ok(())).await;
    }

    async fn finish_start(dev_node: Arc<DevNode>, result: Result<(), KernelError>) {
        if result.is_ok() {
            dev_node
                .set_state(DevNodeState::Started)
                .expect("invalid device state transition");
            PNP_MANAGER.notify_class_listeners(&dev_node, DeviceEvent::Started);

            if let Some(top_device) = dev_node
                .stack
                .read()
                .as_ref()
                .and_then(|s| s.get_top_device_object())
            {
                let mut bus_enum_request = QueryDeviceRelations {
                    relation: DeviceRelationType::BusRelations,
                    devices: Vec::new(),
                };
                let result = send_down_stack(top_device, &mut bus_enum_request).await;
                Self::process_enumerated_children(&dev_node, result);
            }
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

    async fn ensure_loaded(
        &self,
        pkg: &Arc<DriverPackage>,
    ) -> Result<Arc<DriverObject>, KernelError> {
        let mut map = self.drivers.lock().await;

        if let Some(d) = map.get(&pkg.name).cloned() {
            if !d.runtime.bindings_open() {
                return Err(error_with_message(
                    DriverErrorKind::DeviceRemoving,
                    format_args!("driver unload has closed new bindings"),
                ));
            }
            return Ok(d);
        }

        let module = {
            let pm = PROGRAM_MANAGER.get(0).expect("Kernel terminated").clone();
            Program::load_module_for(&pm, pkg.image_path.clone(), Vec::new())
                .await
                .map_err(|load_error| {
                    error_with_message(
                        DriverErrorKind::DeviceError,
                        format_args!(
                            "failed to load driver module `{}` from `{:?}`: {load_error:?}",
                            pkg.name, pkg.image_path
                        ),
                    )
                })?
        };

        let _ = OBJECT_MANAGER.mkdir_p("\\Modules");
        let mod_obj = Object::with_name(pkg.name.clone(), ObjectPayload::Module(module.clone()));
        let _ = OBJECT_MANAGER.link(format!("\\Modules\\{}", pkg.name), &mod_obj);

        let rt = Arc::new(DriverRuntime::new(pkg.clone(), module, 0));
        let drv_obj = DriverObject::allocate(rt, pkg.name.clone());

        let _ = OBJECT_MANAGER.mkdir_p("\\Drivers");
        let any: ObjRef = drv_obj.clone();
        let drv_om = Object::with_name(pkg.name.clone(), ObjectPayload::Generic(any));
        let _ = OBJECT_MANAGER.link(format!("\\Drivers\\{}", pkg.name), &drv_om);

        map.insert(pkg.name.clone(), drv_obj.clone());
        Ok(drv_obj)
    }

    pub async fn invalidate_device_relations_for_node(
        &self,
        dev_node: &Arc<DevNode>,
        relation: DeviceRelationType,
    ) -> Result<(), KernelError> {
        let Some(top) = dev_node
            .stack
            .read()
            .as_ref()
            .and_then(|s| s.get_top_device_object())
            .or_else(|| dev_node.get_pdo())
        else {
            return Err(error_with_message(
                DriverErrorKind::NoSuchDevice,
                format_args!(
                    "device node `{}` has no routable device",
                    dev_node.instance_path
                ),
            ));
        };

        let mut req = QueryDeviceRelations {
            relation,
            devices: Vec::new(),
        };
        let result = send_down_stack(top, &mut req).await;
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
        OBJECT_MANAGER
            .symlink(&link_path, target_path.to_string(), true)
            .map(|_| ())
    }

    pub fn replace_symlink(&self, link_path: String, target_path: String) -> Result<(), OmError> {
        let link_path = device_link_path(&link_path);
        let target_path = device_link_path_if_public(&target_path);
        let _ = OBJECT_MANAGER.unlink(&link_path);
        OBJECT_MANAGER
            .symlink(&link_path, target_path.to_string(), true)
            .map(|_| ())
    }

    pub fn create_device_symlink_top(
        &self,
        instance_path: String,
        link_path: String,
    ) -> Result<(), OmError> {
        let target = format!("\\Device\\{}\\Top", instance_path);
        let link_path = device_link_path(&link_path);
        OBJECT_MANAGER.symlink(&link_path, target, true).map(|_| ())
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
            let o = OBJECT_MANAGER.open(p.as_ref()).ok()?;
            match &o.payload {
                ObjectPayload::Device(d) => return Some(d.into()),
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
        let om_path = format!("\\Device\\{}\\Top", instance_path);
        if let Ok(o) = OBJECT_MANAGER.open(om_path) {
            if let ObjectPayload::Device(d) = &o.payload {
                return Some(d.into());
            }
        }
        self.dev_root
            .find_child_by_path(instance_path)
            .and_then(|dn| {
                dn.stack
                    .read()
                    .as_ref()
                    .and_then(|s| s.get_top_device_object())
                    .map(IoTarget::from)
            })
    }

    pub fn create_control_device_with_init(
        &self,
        driver: &Arc<DriverObject>,
        name: String,
        init: DeviceInit,
    ) -> (Arc<DeviceObject>, String) {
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
        self.dev_root.children.write().push(node);

        let base = format!("\\Device\\Control\\{}", name);
        let _ = OBJECT_MANAGER.mkdir_p("\\Device\\Control");
        let _ = OBJECT_MANAGER.mkdir_p(base.clone());

        let obj = Object::with_name("Device".to_string(), ObjectPayload::Device(dev.clone()));
        let dev_path = format!("{}\\Device", base);
        let _ = OBJECT_MANAGER.link(dev_path.clone(), &obj);

        (dev, dev_path)
    }

    pub fn create_control_device_and_link(
        &self,
        driver: &Arc<DriverObject>,
        name: String,
        init: DeviceInit,
        link_path: String,
    ) -> Arc<DeviceObject> {
        let (dev, dev_path) = self.create_control_device_with_init(driver, name, init);
        let _ = OBJECT_MANAGER.symlink(link_path, dev_path, true);
        dev
    }
}

lazy_static! {
    pub static ref PNP_MANAGER: PnpManager = PnpManager::new();
}
