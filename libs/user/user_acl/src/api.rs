use crate::{
    EFFECTIVE_ACCESS, FileRights, QUERY_SECURITY, SET_OWNER, SET_SECURITY, SecurityDescriptor,
};
use alloc::vec::Vec;
use user_api::Error;
use user_api::security::file_security;

pub fn security(path: &str) -> Result<SecurityDescriptor, Error> {
    let mut buffer = Vec::new();
    loop {
        let count = file_security(path, QUERY_SECURITY, &mut buffer)?;
        let size = usize::try_from(count).map_err(|_| Error::Overflow)?;
        if size <= buffer.len() {
            return SecurityDescriptor::decode(&buffer[..size]).ok_or(Error::InvalidData);
        }
        if size > u32::MAX as usize {
            return Err(Error::Overflow);
        }
        buffer
            .try_reserve(size - buffer.len())
            .map_err(|_| Error::Allocation)?;
        buffer.resize(size, 0);
    }
}

pub fn set_security(path: &str, descriptor: &SecurityDescriptor) -> Result<(), Error> {
    file_security(path, SET_SECURITY, &mut descriptor.encode())?;
    Ok(())
}

pub fn effective_access(path: &str) -> Result<FileRights, Error> {
    let bits = file_security(path, EFFECTIVE_ACCESS, &mut [])?;
    FileRights::from_bits(u32::try_from(bits).map_err(|_| Error::InvalidData)?)
        .ok_or(Error::InvalidData)
}

pub fn set_owner(path: &str, owner: u64) -> Result<(), Error> {
    if owner == 0 {
        return Err(Error::InvalidArgument);
    }
    file_security(path, SET_OWNER, &mut owner.to_le_bytes())?;
    Ok(())
}
