use crate::process::path_descriptor;
use crate::{Error, Handle, check};
use core::iter::once;
use core::ptr::null_mut;
use user_sys::{sys_file_security, sys_image_context_create, sys_security_context_create};
use user_types::object::DEVICE_RIGHTS;
pub use user_types::object::{DeviceInterfaceId, ObjectRights};
use user_types::security::{
    ContextImage, DeviceGrant, MAX_DEVICE_GRANTS, MAX_IMAGE_BYTES, MAX_IMAGE_LIBRARIES,
    SecurityContextCreate,
};
pub use user_types::security::{Privileges, SecurityContextInfo};

pub fn file_security(path: &str, operation: u32, data: &mut [u8]) -> Result<u64, Error> {
    if path.is_empty() || path.len() > 4096 || path.contains('\0') {
        return Err(Error::InvalidArgument);
    }
    let ptr = if data.is_empty() {
        null_mut()
    } else {
        data.as_mut_ptr()
    };
    let size = u32::try_from(data.len()).map_err(|_| Error::Overflow)?;
    let control = (u64::from(operation) << 32) | u64::from(size);
    check(unsafe { sys_file_security(path.as_ptr(), path.len(), ptr, control) })
}

pub fn create_context(
    image: &str,
    privileges: Privileges,
    devices: &[(DeviceInterfaceId, ObjectRights)],
) -> Result<Handle, Error> {
    if devices.len() > MAX_DEVICE_GRANTS {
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
    let request = SecurityContextCreate {
        image: path_descriptor(image)?,
        privileges: privileges.bits(),
        device_count: devices.len() as u32,
        devices: grants.as_ptr() as u64,
    };
    unsafe { Handle::from_result(sys_security_context_create(&raw const request)) }
}

pub fn create_image_context(
    image: &str,
    privileges: Privileges,
    executable: &[u8],
    libraries: &[(&str, &[u8])],
) -> Result<Handle, Error> {
    if libraries.len() > MAX_IMAGE_LIBRARIES || !privileges.is_empty() {
        return Err(Error::InvalidArgument);
    }
    let mut images = [ContextImage::default(); MAX_IMAGE_LIBRARIES + 1];
    let mut remaining = MAX_IMAGE_BYTES;
    for (slot, (name, bytes)) in images.iter_mut().zip(once((image, executable)).chain(libraries.iter().copied())) {
        if bytes.is_empty() || bytes.len() > remaining {
            return Err(Error::InvalidArgument);
        }
        remaining -= bytes.len();
        *slot = ContextImage {
            name: path_descriptor(name)?,
            address: bytes.as_ptr() as u64,
            size: bytes.len() as u64,
        };
    }
    unsafe {
        Handle::from_result(sys_image_context_create(images.as_ptr(), libraries.len() + 1, privileges.bits()))
    }
}
