use super::{
    ACCESS_DENIED, INVALID_POINTER, NO_MEMORY, UserWire, check_file_change, checked_handle,
    copy_wire_to_user, current_process, read_bytes, read_wire,
};
use crate::executable::pe_loadable::executable_address;
use crate::executable::program::system_library;
use crate::object_manager::manager::{Object, ObjectPayload};
use crate::security::{ImageSnapshot, SecurityContext};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_types::fs::Path;
use kernel_types::memory::PeInfo;
use user_types::exception::ImageInfo;
use user_types::object::ObjectRights;
use user_types::security::{ContextImage, MAX_IMAGE_BYTES, MAX_IMAGE_LIBRARIES, Privileges};
use user_types::status::{CommonErr, FileErr, ProgErr, SyscallError};

unsafe impl UserWire for ImageInfo {}
unsafe impl UserWire for ContextImage {}

pub(crate) fn sys_image_context_create(
    images: *const ContextImage,
    count: usize,
    privileges: u32,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let (memory, parent) = {
        let program = caller.read();
        (program.user_memory.clone(), program.security.clone())
    };
    let privileges = Privileges::from_bits(privileges).ok_or(ACCESS_DENIED)?;
    if !parent.privileges.contains(Privileges::LAUNCH | Privileges::DELEGATE | privileges)
        || !Privileges::ELEVATED_REGISTRY.contains(privileges)
    {
        return Err(ACCESS_DENIED);
    }
    if !(1..=MAX_IMAGE_LIBRARIES + 1).contains(&count) {
        return Err(INVALID_POINTER);
    }
    let invalid_path = SyscallError::File(FileErr::PathInvalid, 0);
    let valid_component = |part: &str| {
        !part.is_empty() && part.len() <= 255 && !part.ends_with([' ', '.'])
            && !part.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
            && !part.chars().any(char::is_control)
    };
    let mut remaining = MAX_IMAGE_BYTES;
    let mut capture = |index: usize| {
        let descriptor = read_wire(&memory, images.wrapping_add(index))?;
        if !(1..=4096).contains(&descriptor.name.length)
            || !(1..=remaining as u64).contains(&descriptor.size)
        {
            return Err(INVALID_POINTER);
        }
        remaining -= descriptor.size as usize;
        let bytes = read_bytes(&memory, descriptor.name.address, descriptor.name.length as usize)?;
        let name = String::from_utf8(bytes).map_err(|_| invalid_path)?;
        let data = read_bytes(&memory, descriptor.address, descriptor.size as usize)?;
        Ok((name, Arc::try_new(data).map_err(|_| NO_MEMORY)?))
    };
    let (path, executable) = capture(0)?;
    if !matches!(path.as_bytes(), [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic())
        || !path[3..].split(['/', '\\']).all(valid_component)
    {
        return Err(invalid_path);
    }
    let image = Path::parse(&path, None).map_err(|_| invalid_path)?;
    check_file_change(&image, &parent)?;
    let filename = image.file_name().ok_or(invalid_path)?;
    if !filename.rsplit_once('.').is_some_and(|(stem, ext)| !stem.is_empty() && ext.eq_ignore_ascii_case("exe")) {
        return Err(invalid_path);
    }
    let directory = image.parent().ok_or(invalid_path)?;
    let mut libraries = BTreeMap::new();
    for index in 1..count {
        let (name, bytes) = capture(index)?;
        let (stem, ext) = name.rsplit_once('.').ok_or(invalid_path)?;
        if !valid_component(&name) || stem.is_empty() || !ext.eq_ignore_ascii_case("dll")
            || system_library(&name).is_some() || stem.eq_ignore_ascii_case(filename)
        {
            return Err(invalid_path);
        }
        let path = directory.clone().join(&name).map_err(|_| invalid_path)?;
        if path.as_str().len() > 4096 || libraries.insert(name.to_ascii_lowercase(), (path, bytes)).is_some() {
            return Err(invalid_path);
        }
    }
    let snapshot = ImageSnapshot { executable, libraries };
    let security = parent.child(&image, privileges, Vec::new(), BTreeMap::new(), Some(snapshot))?;
    let context = SecurityContext { image, security };
    checked_handle(caller.read().create_private_handle(ObjectPayload::SecurityContext(context)))
}

pub(crate) fn sys_image_acquire(pc: u64, out: *mut ImageInfo) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    if program.terminating {
        return Err(SyscallError::Common(CommonErr::Closed, 0));
    }

    let image = |pe: &PeInfo| {
        executable_address(pe, pc).then_some(ImageInfo {
            base: pe.loaded_image_base.as_u64(),
            size: u64::from(pe.size_of_image),
            exception_rva: pe.exception_rva,
            exception_size: pe.exception_size,
        })
    };
    let info = program.pe_info.as_ref().and_then(image)
        .or_else(|| {
            program.modules.read().iter().find_map(|module| {
                module.read().pe_info.as_ref().and_then(image)
            })
        })
        .ok_or(SyscallError::Program(ProgErr::NotFound, 0))?;

    let lease = program.user_memory.lock().pin(pc, 1, false)?;
    let lease = Arc::try_new(lease).map_err(|_| NO_MEMORY)?;
    copy_wire_to_user(&program.user_memory, out, &info)?;
    checked_handle(program.create_user_handle(
        Object::new(ObjectPayload::Generic(lease)),
        ObjectRights::OBSERVE,
    ))
}
