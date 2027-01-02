use crate::message::MessageQueue;
use crate::{Error, check};
use core::time::Duration;
use user_sys::{
    sys_clock_monotonic, sys_clock_realtime, sys_pnp_rebuild_index, sys_driver_validate, sys_registry_update,
    sys_print, sys_random, sys_registry_create_key, sys_registry_read_key, sys_registry_set_value,
    sys_registry_watch, sys_system_info,
};
use user_types::security::MAX_IMAGE_BYTES;
pub use user_types::startup::{SystemInfo, WallTime};
use user_types::syscall::{MAX_DRIVER_MANIFEST_BYTES, MAX_REGISTRY_KEY_BYTES};

pub fn print(message: &str) -> Result<(), Error> {
    if message.is_empty() {
        return Ok(());
    }
    check(unsafe { sys_print(message.as_ptr(), message.len()) })?;
    Ok(())
}

pub fn info() -> Result<SystemInfo, Error> {
    let mut info = SystemInfo::default();
    check(unsafe { sys_system_info(&raw mut info) })?;
    if !info.page_size.is_power_of_two() || info.processor_count == 0 {
        return Err(Error::InvalidData);
    }
    Ok(info)
}

pub fn monotonic() -> Result<Duration, Error> {
    check(unsafe { sys_clock_monotonic() }).map(Duration::from_nanos)
}

pub fn driver_validate(manifest: &[u8], image: &[u8]) -> Result<(), Error> {
    if !(1..=MAX_DRIVER_MANIFEST_BYTES).contains(&manifest.len())
        || !(1..=MAX_IMAGE_BYTES).contains(&image.len())
    {
        return Err(Error::InvalidArgument);
    }
    check(unsafe {
        sys_driver_validate(manifest.as_ptr(), manifest.len(), image.as_ptr(), image.len())
    })?;
    Ok(())
}

pub fn pnp_rebuild_index() -> Result<(), Error> {
    check(unsafe { sys_pnp_rebuild_index() })?;
    Ok(())
}

pub fn registry_update(expected: &[u8], updated: &[u8]) -> Result<(), Error> {
    if expected.len() > MAX_IMAGE_BYTES || updated.len() > MAX_IMAGE_BYTES {
        return Err(Error::InvalidArgument);
    }
    check(unsafe {
        sys_registry_update(expected.as_ptr(), expected.len(), updated.as_ptr(), updated.len())
    })?;
    Ok(())
}

pub fn registry_read_key(path: &str, output: &mut [u8]) -> Result<usize, Error> {
    if path.is_empty() || path.len() > 4096 || path.contains('\0') {
        return Err(Error::InvalidArgument);
    }
    let length = check(unsafe {
        sys_registry_read_key(path.as_ptr(), path.len(), output.as_mut_ptr(), output.len())
    })?;
    usize::try_from(length).map_err(|_| Error::Overflow)
}

pub fn registry_create_key(path: &str, encoded: &[u8]) -> Result<(), Error> {
    if path.is_empty()
        || path.len() > 4096
        || path.contains('\0')
        || encoded.len() > MAX_REGISTRY_KEY_BYTES
    {
        return Err(Error::InvalidArgument);
    }
    check(unsafe {
        sys_registry_create_key(path.as_ptr(), path.len(), encoded.as_ptr(), encoded.len())
    })?;
    Ok(())
}

pub fn registry_set_value(encoded: &[u8]) -> Result<(), Error> {
    if encoded.is_empty() || encoded.len() > MAX_REGISTRY_KEY_BYTES {
        return Err(Error::InvalidArgument);
    }
    check(unsafe { sys_registry_set_value(encoded.as_ptr(), encoded.len()) })?;
    Ok(())
}

pub fn registry_watch(path: &str, queue: &MessageQueue) -> Result<(), Error> {
    if path.is_empty() || path.len() > 4096 || path.contains('\0') {
        return Err(Error::InvalidArgument);
    }
    check(unsafe { sys_registry_watch(path.as_ptr(), path.len(), queue.handle().as_raw()) })?;
    Ok(())
}

pub fn realtime() -> Result<WallTime, Error> {
    let mut time = WallTime::default();
    check(unsafe { sys_clock_realtime(&raw mut time) })?;
    if time.nanoseconds >= 1_000_000_000 {
        return Err(Error::InvalidData);
    }
    Ok(time)
}

pub fn random(output: &mut [u8]) -> Result<(), Error> {
    let written = check(unsafe { sys_random(output.as_mut_ptr(), output.len()) })?;
    if written != output.len() as u64 {
        return Err(Error::InvalidData);
    }
    Ok(())
}
