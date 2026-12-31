use crate::process::path_descriptor;
use crate::{Error, Handle};
use user_sys::sys_security_context_create;
use user_types::object::DEVICE_RIGHTS;
pub use user_types::object::{DeviceInterfaceId, ObjectRights};
use user_types::security::{DeviceGrant, MAX_DEVICE_GRANTS, MAX_GROUPS, SecurityContextCreate};
pub use user_types::security::{Privileges, SecurityContextInfo};

pub fn create_context(
    image: &str,
    privileges: Privileges,
    devices: &[(DeviceInterfaceId, ObjectRights)],
    groups: &[&Handle],
) -> Result<Handle, Error> {
    if devices.len() > MAX_DEVICE_GRANTS || groups.len() > MAX_GROUPS {
        return Err(Error::InvalidArgument);
    }
    let mut grants = [DeviceGrant::default(); MAX_DEVICE_GRANTS];
    for (grant, &(id, rights)) in grants.iter_mut().zip(devices) {
        if id.as_str().is_empty() || rights.is_empty() || !DEVICE_RIGHTS.contains(rights) {
            return Err(Error::InvalidArgument);
        }
        grant.interface_id = id;
        grant.rights = rights.bits();
    }
    let mut handles = [0; MAX_GROUPS];
    for (slot, group) in handles.iter_mut().zip(groups) {
        *slot = group.as_raw();
    }
    let request = SecurityContextCreate {
        image: path_descriptor(image)?,
        privileges: privileges.bits(),
        device_count: devices.len() as u32,
        devices: grants.as_ptr() as u64,
        group_count: groups.len() as u32,
        groups: handles.as_ptr() as u64,
        reserved: 0,
    };
    unsafe { Handle::from_result(sys_security_context_create(&raw const request)) }
}
