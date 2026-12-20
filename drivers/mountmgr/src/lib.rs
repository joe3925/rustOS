#![no_std]
#![no_main]

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::marker::PhantomData;
use core::ops::Index;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_api::device::{DevNode, DeviceInit, DeviceObject, DriverObject, Protocol};
use kernel_api::error::{
    DriverErrorKind, ErrorKind, FileErrorKind, KernelError, RegistryErrorKind, ResultErrorContext,
    error_with_message,
};
use kernel_api::fs::{
    FsCloseParams, FsOpenParams, notify_label_published, notify_label_unpublished,
};
use kernel_api::kernel_types::device::DevNodeState;
use kernel_api::kernel_types::fs::{OpenFlags, OpenFlagsMask, Path};
use kernel_api::kernel_types::device::DeviceAccess;
use kernel_api::kernel_types::io::{DeviceControlHandler, DeviceControlOp};
use kernel_api::kernel_types::pnp::{DeviceEvent, PnpOps, RemovalCause, RemovalError};
use kernel_api::protocol::volmgr::{VolumeClient, VolumeProtocol};
use kernel_api::kernel_types::request::IoctlData;
use kernel_api::lifecycle_handler;
use kernel_api::pnp::io::{resolve_target, send_down_stack};
use kernel_api::pnp::{
    DriverStep, add_class_listener, create_control_device_and_link, create_device_symlink_top,
    create_symlink, remove_symlink, set_preferred_function_driver,
};
use kernel_api::reg::{create_key, delete_value, get_value, set_value, switch_to_vfs_async};
use kernel_api::request::{DeviceControl, Fs, FsClose, FsOpen, FsPayload};
use kernel_api::runtime::spawn_owned;
use kernel_api::status::Data;
use kernel_api::util::panic_common;
use kernel_api::{
    GLOBAL_CTRL_LINK, IOCTL_MOUNTMGR_LIST_FS, IOCTL_MOUNTMGR_QUERY, IOCTL_MOUNTMGR_RESYNC, error,
    println, request_handler,
};
use kernel_sync::locks::AsyncMutex;
use spin::Mutex;

extern crate alloc;

const MOD_NAME: &str = env!("CARGO_PKG_NAME");
const DRIVE_LETTERS_KEY: &str = "SYSTEM/CurrentControlSet/MountMgr/DriveLetters";

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    panic_common(MOD_NAME, info)
}

struct VolumeEvent {
    node: Arc<DevNode>,
    generation: u64,
}

impl Drop for VolumeEvent {
    fn drop(&mut self) {
        let mut events = EVENTS.lock();
        if events.get(&self.node.instance_path) == Some(&self.generation) {
            events.remove(&self.node.instance_path);
        }
    }
}

struct MountedVolume {
    node: Arc<DevNode>,
    generation: u64,
    stable_id: String,
    stable_link: String,
    filesystem_driver_name: String,
    label: Option<LabelReservation>,
    removing: bool,
}

struct LabelReservation {
    generation: u64,
    name: String,
    previous: Option<Data>,
    restore_preference: bool,
    plain: bool,
    colon: bool,
    published: bool,
    committed: bool,
}

#[derive(PartialEq, Eq)]
enum VfsState {
    Inactive,
    Starting(u64),
    Active(String),
}

struct MountManager {
    volumes: BTreeMap<String, MountedVolume>,
    vfs: VfsState,
}

struct LabelChange<'a> {
    volume: &'a mut MountedVolume,
    vfs: &'a mut VfsState,
}

impl Drop for LabelChange<'_> {
    fn drop(&mut self) {
        if *self.vfs == VfsState::Starting(self.volume.generation) {
            *self.vfs = VfsState::Inactive;
        }
        if let Some(label) = &mut self.volume.label {
            if !label.committed {
                if let Err(error) = label.unlink() {
                    println!("mountmgr could not roll back label {}: {error}", label.name);
                }
                if !label.restore_preference && !label.plain && !label.colon {
                    self.volume.label = None;
                }
            }
        }
    }
}

static MANAGER: AsyncMutex<MountManager> = AsyncMutex::new(MountManager {
    volumes: BTreeMap::new(),
    vfs: VfsState::Inactive,
});
static NEXT_EVENT: AtomicU64 = AtomicU64::new(1);
static EVENTS: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());

struct MountMgrControl;

impl DeviceControlHandler for MountMgrControl {
    #[request_handler]
    async fn handler(
        _device: &Arc<DeviceObject>,
        request: &mut DeviceControl<'_>,
    ) -> Result<DriverStep, KernelError> {
        match request.code {
            IOCTL_MOUNTMGR_QUERY => {
                request.set_data(IoctlData::from_t::<Vec<u8>>(status_blob(
                    &MANAGER.lock().await.volumes,
                )));
                Ok(DriverStep::Complete)
            }
            IOCTL_MOUNTMGR_LIST_FS => {
                request.set_data(IoctlData::from_t::<Vec<u8>>(filesystem_blob(
                    &MANAGER.lock().await.volumes,
                )));
                Ok(DriverStep::Complete)
            }
            IOCTL_MOUNTMGR_RESYNC => {
                MANAGER.lock().await.assign_all_labels().await?;
                request.set_data_t(Vec::<u8>::new());
                Ok(DriverStep::Complete)
            }
            _ => Err(error::error(DriverErrorKind::NotImplemented)),
        }
    }
}

extern "C" fn volume_event(node: Arc<DevNode>, event: DeviceEvent, _listener: &Arc<DeviceObject>) {
    if event == DeviceEvent::Created {
        return;
    }
    let ticket = {
        let mut events = EVENTS.lock();
        let generation = NEXT_EVENT.fetch_add(1, Ordering::Relaxed);
        events.insert(node.instance_path.clone(), generation);
        VolumeEvent { node, generation }
    };
    let result = spawn_owned(_listener, move |context| async move {
        let result = async {
            let node = &ticket.node;
            let mut manager = MANAGER.lock().await;
            if EVENTS.lock().get(&node.instance_path) != Some(&ticket.generation) {
                return Ok::<(), KernelError>(());
            }
            if event != DeviceEvent::Started {
                if manager
                    .volumes
                    .get(&node.instance_path)
                    .is_some_and(|v| Arc::ptr_eq(&v.node, node))
                {
                    manager.remove(&node.instance_path).await?;
                }
                return Ok(());
            }
            if node.state() != DevNodeState::Started {
                return Ok(());
            }
            if let Some(volume) = manager.volumes.get_mut(&node.instance_path) {
                if Arc::ptr_eq(&volume.node, node) && !volume.removing {
                    volume.generation = ticket.generation;
                    if let Some(label) = &mut volume.label {
                        label.generation = ticket.generation;
                    }
                } else {
                    manager.remove(&node.instance_path).await?;
                }
            }
            if !manager.volumes.contains_key(&node.instance_path) {
                let Some(volume) = prepare_volume(&context, &ticket).await? else {
                    return Ok(());
                };
                manager.volumes.insert(node.instance_path.clone(), volume);
            }
            if matches!(manager.vfs, VfsState::Active(_)) {
                return manager
                    .assign_label(&node.instance_path, ticket.generation, false)
                    .await;
            }
            let link = manager.volumes.index(&node.instance_path).stable_link.clone();
            drop(manager);
            if fs_check_open(&link, "system/mod").await?
                && fs_check_open(&link, "system/toml").await?
                && fs_check_open(&link, "system/registry").await?
            {
                let mut manager = MANAGER.lock().await;
                if manager.vfs == VfsState::Inactive {
                    manager
                        .assign_label(&node.instance_path, ticket.generation, true)
                        .await?;
                    manager.assign_all_labels().await?;
                }
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            println!("mountmgr volume event failed: {error}");
        }
    });
    if let Err(kind) = result {
        println!("mountmgr event task rejected: {kind:?}");
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn DriverEntry(_driver: &Arc<DriverObject>) -> Result<(), KernelError> {
    let mut init = DeviceInit::with_pnp(Some(PnpOps {
        remove: Some(mountmgr_remove),
        force_remove: Some(mountmgr_force_remove),
        ..PnpOps::new()
    }));
    init.ops.register::<DeviceControlOp, MountMgrControl>();
    init.user_ioctls = &[
        (IOCTL_MOUNTMGR_QUERY, DeviceAccess::Observe),
        (IOCTL_MOUNTMGR_LIST_FS, DeviceAccess::Observe),
        (IOCTL_MOUNTMGR_RESYNC, DeviceAccess::Configure),
    ];
    let control = create_control_device_and_link(
        _driver,
        "mountmgr".to_string(),
        init,
        GLOBAL_CTRL_LINK.to_string(),
    )?;
    add_class_listener("Volume".to_string(), volume_event, &control);
    Ok(())
}

async fn prepare_volume(
    context: &Arc<DeviceObject>,
    event: &VolumeEvent,
) -> Result<Option<MountedVolume>, KernelError> {
    let node = &event.node;
    let protocol = VolumeClient::open_public(context, node).map_err(|kind| {
        error_with_message(
            kind,
            format_args!("opening volume protocol for `{}`", node.instance_path),
        )
    })?;
    let info = protocol.partition_info().with_context(|| {
        format!(
            "querying partition information for `{}`",
            node.instance_path
        )
    })?;
    drop(protocol);
    let Some(entry) = info.gpt_entry else {
        return Ok(None);
    };
    if entry.unique_partition_guid.iter().all(|byte| *byte == 0) {
        return Ok(None);
    }

    let stable_id = guid_id(&entry.unique_partition_guid);
    let stable_link = format!("\\GLOBAL\\Volumes\\{stable_id}");
    let driver_name = node
        .stack
        .read()
        .as_ref()
        .and_then(|stack| stack.function.as_ref())
        .map(|layer| layer.driver.driver_name.clone())
        .unwrap_or_default();
    if driver_name.is_empty() {
        return Err(error_with_message(
            DriverErrorKind::DeviceError,
            format_args!("volume `{}` has no function driver", node.instance_path),
        ));
    }

    set_preferred_function_driver(&node.instance_path, &driver_name)
        .await
        .with_context(|| {
            format!(
                "recording preferred function driver for `{}`",
                node.instance_path
            )
        })?;
    if node.state() != DevNodeState::Started
        || EVENTS.lock().get(&node.instance_path) != Some(&event.generation)
    {
        return Ok(None);
    }
    create_device_symlink_top(node.instance_path.clone(), stable_link.clone()).map_err(
        |error| {
            error_with_message(
                DriverErrorKind::DeviceError,
                format_args!("publishing stable volume link `{stable_link}` failed: {error:?}"),
            )
        },
    )?;
    Ok(Some(MountedVolume {
        node: Arc::clone(node),
        generation: event.generation,
        stable_id,
        stable_link,
        filesystem_driver_name: driver_name,
        label: None,
        removing: false,
    }))
}

fn guid_id(guid: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut id = String::from("GPT.");
    for byte in guid {
        id.push(HEX[(byte >> 4) as usize] as char);
        id.push(HEX[(byte & 0x0f) as usize] as char);
    }
    id
}

async fn fs_check_open(volume_link: &str, path: &str) -> Result<bool, KernelError> {
    let mut request = Fs::<FsOpen> {
        payload: FsPayload {
            params: FsOpenParams {
                flags: OpenFlagsMask::from(OpenFlags::Open).validate()?,
                path: Path::from_string(path)?,
            },
            result: None,
            _marker: PhantomData,
        },
    };
    let Some(target) = resolve_target(volume_link) else {
        return Err(error_with_message(
            DriverErrorKind::NoSuchDevice,
            format_args!("volume target `{volume_link}` could not be resolved"),
        ));
    };
    send_down_stack(target.clone(), &mut request)
        .await
        .with_context(|| format!("probing `{path}` on `{volume_link}`"))?;
    let result = request.payload.result.ok_or_else(|| {
        error_with_message(
            DriverErrorKind::DeviceError,
            format_args!("filesystem probe for `{path}` completed without a result"),
        )
    })?;
    match result {
        Ok(result) => {
            let mut close = Fs::<FsClose> {
                payload: FsPayload {
                    params: FsCloseParams {
                        fs_file_id: result.fs_file_id,
                    },
                    result: None,
                    _marker: PhantomData,
                },
            };
            send_down_stack(target, &mut close).await?;
            let result = close.payload.result.ok_or_else(|| {
                error_with_message(
                    DriverErrorKind::DeviceError,
                    format_args!("filesystem probe close returned no result"),
                )
            })?;
            result?;
            Ok(true)
        }
        Err(error) if matches!(error.kind(), ErrorKind::File(FileErrorKind::PathNotFound)) => {
            Ok(false)
        }
        Err(error) => Err(error.with_context(format!("probing `{path}` on `{volume_link}`"))),
    }
}

impl LabelReservation {
    fn unlink(&mut self) -> Result<(), KernelError> {
        if self.published {
            notify_label_unpublished(&self.name);
            self.published = false;
        }
        let plain = format!("\\GLOBAL\\StorageDevices\\{}", &self.name[..1]);
        if self.colon {
            remove_symlink_if_present(format!("{plain}:"))?;
            self.colon = false;
        }
        if self.plain {
            remove_symlink_if_present(plain)?;
            self.plain = false;
        }
        Ok(())
    }

    async fn cleanup(&mut self, stable_id: &str) -> Result<(), KernelError> {
        self.unlink()?;
        if self.restore_preference {
            match &self.previous {
                Some(previous) => set_value(DRIVE_LETTERS_KEY, stable_id, previous.clone()).await?,
                None => {
                    delete_value(DRIVE_LETTERS_KEY, stable_id).await?;
                }
            }
            self.restore_preference = false;
        }
        Ok(())
    }
}

impl MountManager {
    async fn remove(&mut self, instance: &str) -> Result<(), KernelError> {
        let Some(volume) = self.volumes.get_mut(instance) else {
            return Ok(());
        };
        volume.removing = true;
        if let Some(label) = &mut volume.label {
            label.cleanup(&volume.stable_id).await?;
            volume.label = None;
        }
        remove_symlink_if_present(volume.stable_link.clone())?;
        self.volumes.remove(instance);
        Ok(())
    }

    async fn recover_labels(&mut self) -> Result<(), KernelError> {
        for volume in self.volumes.values_mut() {
            if let Some(label) = &mut volume.label
                && !label.committed
            {
                label.cleanup(&volume.stable_id).await?;
                volume.label = None;
            }
        }
        Ok(())
    }

    async fn assign_all_labels(&mut self) -> Result<(), KernelError> {
        self.recover_labels().await?;
        let instances: Vec<_> = self.volumes.keys().cloned().collect();
        let mut failure = None;
        for instance in instances {
            let volume = self.volumes.index(&instance);
            let result = if volume.removing {
                self.remove(&instance).await
            } else if matches!(self.vfs, VfsState::Active(_)) {
                self.assign_label(&instance, volume.generation, false).await
            } else {
                continue;
            };
            if let Err(error) = result {
                println!("mountmgr could not synchronize {instance}: {error}");
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn assign_label(
        &mut self,
        instance: &str,
        generation: u64,
        boot: bool,
    ) -> Result<(), KernelError> {
        self.recover_labels().await?;
        let Some(volume) = self.volumes.get(instance) else {
            return Ok(());
        };
        if volume.generation != generation
            || volume.removing
            || volume.node.state() != DevNodeState::Started
            || EVENTS
                .lock()
                .get(instance)
                .is_some_and(|&latest| latest != generation)
        {
            return Ok(());
        }
        if volume.label.is_some() {
            return Ok(());
        }
        let previous = get_value(DRIVE_LETTERS_KEY, &volume.stable_id);
        let available = |name: &str| {
            !self
                .volumes
                .values()
                .any(|v| v.label.as_ref().is_some_and(|l| l.name == name))
        };
        let name = if boot || matches!(&self.vfs, VfsState::Active(id) if *id == volume.stable_id) {
            if !available("C:") {
                return Err(error::error(DriverErrorKind::DeviceError));
            }
            "C:".to_string()
        } else if let Some(Data::Str(name)) = &previous
            && matches!(name.as_bytes(), [b'D'..=b'Z', b':'])
            && available(name)
        {
            name.clone()
        } else {
            (b'D'..=b'Z')
                .map(|letter| format!("{}:", letter as char))
                .find(|label| available(label))
                .ok_or_else(|| error::error(DriverErrorKind::InsufficientResources))?
        };
        let volume = self.volumes.get_mut(instance).unwrap();
        let persist = !matches!(&previous, Some(Data::Str(old)) if *old == name);
        volume.label = Some(LabelReservation {
            generation,
            name: name.clone(),
            previous,
            restore_preference: false,
            plain: false,
            colon: false,
            published: false,
            committed: false,
        });
        if boot {
            self.vfs = VfsState::Starting(generation);
        }
        let change = LabelChange {
            volume,
            vfs: &mut self.vfs,
        };
        let label = change.volume.label.as_mut().unwrap();
        let current = |label: &LabelReservation, events: &BTreeMap<String, u64>| {
            change.volume.generation == generation
                && label.generation == generation
                && label.name == name
                && change.volume.node.state() == DevNodeState::Started
                && events
                    .get(instance)
                    .is_none_or(|&latest| latest == generation)
        };
        let result = async {
            if persist {
                create_registry_key_if_missing(DRIVE_LETTERS_KEY).await?;
                label.restore_preference = true;
                set_value(
                    DRIVE_LETTERS_KEY,
                    &change.volume.stable_id,
                    Data::Str(name.clone()),
                )
                .await?;
            }
            if !current(label, &EVENTS.lock()) {
                return Err(error::error(DriverErrorKind::NoSuchDevice));
            }
            let plain = format!("\\GLOBAL\\StorageDevices\\{}", &name[..1]);
            for (link, created) in [
                (plain.clone(), &mut label.plain),
                (format!("{plain}:"), &mut label.colon),
            ] {
                create_symlink(link.clone(), change.volume.stable_link.clone()).map_err(
                    |cause| {
                        error_with_message(
                            DriverErrorKind::DeviceError,
                            format_args!("publishing symlink {link} failed: {cause:?}"),
                        )
                    },
                )?;
                *created = true;
            }
            notify_label_published(&name, &change.volume.stable_link);
            label.published = true;
            if boot {
                unsafe { switch_to_vfs_async().await? };
                *change.vfs = VfsState::Active(change.volume.stable_id.clone());
            }
            let events = EVENTS.lock();
            if !current(label, &events) {
                return Err(error::error(DriverErrorKind::NoSuchDevice));
            }
            label.restore_preference = false;
            label.previous = None;
            label.committed = true;
            Ok(())
        }
        .await;
        if result.is_err() {
            label.cleanup(&change.volume.stable_id).await?;
        }
        result
    }
}

async fn create_registry_key_if_missing(path: &str) -> Result<(), KernelError> {
    match create_key(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::Registry(RegistryErrorKind::KeyAlreadyExists) => {
            Ok(())
        }
        Err(error) => Err(error.with_context(format!("creating registry key `{path}`"))),
    }
}

fn remove_symlink_if_present(path: String) -> Result<(), KernelError> {
    match remove_symlink(path.clone()) {
        Ok(()) | Err(DriverErrorKind::NoSuchDevice) => Ok(()),
        Err(kind) => Err(error_with_message(
            kind,
            format_args!("removing symlink `{path}`"),
        )),
    }
}

fn status_blob(mounted: &BTreeMap<String, MountedVolume>) -> Vec<u8> {
    let mut output = String::new();
    for volume in mounted.values().filter(|v| !v.removing) {
        if !output.is_empty() {
            output.push('\n');
        }
        write!(
            output,
            "{};{};{};{}",
            volume.node.instance_path,
            volume.stable_id,
            volume.filesystem_driver_name,
            volume
                .label
                .as_ref()
                .filter(|l| l.committed)
                .map_or("", |l| l.name.as_str())
        )
        .expect("formatting mount status failed");
    }
    output.into_bytes()
}

fn filesystem_blob(mounted: &BTreeMap<String, MountedVolume>) -> Vec<u8> {
    let services: BTreeSet<_> = mounted
        .values()
        .filter(|v| !v.removing)
        .map(|volume| volume.filesystem_driver_name.clone())
        .collect();
    services
        .into_iter()
        .collect::<Vec<_>>()
        .join("\n")
        .into_bytes()
}

#[lifecycle_handler]
async fn mountmgr_remove(device: &Arc<DeviceObject>) -> Result<(), RemovalError> {
    device.join_tasks().await;
    let mut manager = MANAGER.lock().await;
    let instances: Vec<_> = manager.volumes.keys().cloned().collect();
    for instance in instances {
        manager
            .remove(&instance)
            .await
            .map_err(RemovalError::Incomplete)?;
    }
    remove_symlink_if_present(GLOBAL_CTRL_LINK.to_string()).map_err(RemovalError::Incomplete)?;
    Ok(())
}

#[lifecycle_handler]
async fn mountmgr_force_remove(
    device: &Arc<DeviceObject>,
    _cause: &RemovalCause,
) -> Result<(), KernelError> {
    device.join_tasks().await;
    let mut manager = MANAGER.lock().await;
    let instances: Vec<_> = manager.volumes.keys().cloned().collect();
    for instance in instances {
        manager.remove(&instance).await?;
    }
    remove_symlink_if_present(GLOBAL_CTRL_LINK.to_string())?;
    Ok(())
}
