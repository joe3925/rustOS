use crate::{Error, check};
use core::time::Duration;
use user_sys::{
    sys_clock_monotonic, sys_clock_realtime, sys_print, sys_random, sys_registry_create_key,
    sys_registry_read_key, sys_system_info,
};
pub use user_types::startup::{SystemInfo, WallTime};
use user_types::syscall::MAX_REGISTRY_KEY_BYTES;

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
