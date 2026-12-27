use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;
use core::fmt::Display;
use user_types::object::DeviceInterfaceId;

pub(super) const USER_ROOT: &str = r"\Objects";
pub(crate) const PROCESS_ROOT: &str = r"\Process";
pub(super) const DEVICE_LINK_ROOT: &str = r"\Links\Devices";
pub(crate) const MODULE_ROOT: &str = r"\Modules";
pub(crate) const DRIVER_ROOT: &str = r"\Drivers";
const GLOBAL_ALIAS: &str = "GLOBAL";

pub(crate) fn resource_path(pid: u64, directory: &str, name: impl Display) -> String {
    format!(r"{PROCESS_ROOT}\{pid}\Resources\{directory}\{name}")
}

pub(crate) fn device_path(instance: &str, entry: impl Display) -> String {
    format!(r"\Device\{instance}\{entry}")
}

pub(crate) fn layer_path(instance: &str, driver: &str, key: usize) -> String {
    device_path(instance, format_args!(r"Stack\{driver}-{key:x}"))
}

pub(crate) fn device_link_path(path: &str) -> String {
    let trimmed = path.trim_start_matches(['\\', '/']);
    let relative = [GLOBAL_ALIAS, &DEVICE_LINK_ROOT[1..]].into_iter().find_map(|root| {
        let (prefix, rest) = trimmed.split_at_checked(root.len())?;
        prefix.eq_ignore_ascii_case(root).then_some(rest)?.strip_prefix(['\\', '/'])
    }).unwrap_or(trimmed);
    format!(r"{DEVICE_LINK_ROOT}\{relative}")
}

pub(crate) fn device_link_path_if_public(path: &str) -> Cow<'_, str> {
    if !path.starts_with(['\\', '/']) || path.trim_start_matches(['\\', '/'])
        .split_once(['\\', '/']).is_some_and(|(root, _)| root.eq_ignore_ascii_case(GLOBAL_ALIAS))
    {
        Cow::Owned(device_link_path(path))
    } else {
        Cow::Borrowed(path)
    }
}

pub(crate) fn interface_path(id: DeviceInterfaceId, instance: Option<&str>) -> String {
    let name = match id {
        DeviceInterfaceId::MonitorManager => "MonitorManager",
        DeviceInterfaceId::MountManager => "MountMgr",
        DeviceInterfaceId::Disk => "Disk",
        DeviceInterfaceId::InputManager => "InputManager",
        DeviceInterfaceId::NetworkAdapter => "NetworkAdapter",
    };
    match instance {
        Some(instance) => format!(r"{DEVICE_LINK_ROOT}\{name}\{instance}"),
        None => format!(r"{DEVICE_LINK_ROOT}\{name}"),
    }
}
