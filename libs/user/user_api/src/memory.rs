use crate::{Error, Handle, check};
use core::mem::forget;
use core::num::NonZeroUsize;
use user_sys::{
    sys_memory_commit, sys_memory_decommit, sys_memory_release, sys_memory_reserve,
    sys_section_create, sys_section_map, sys_view_reserve,
};
use user_types::memory::{SECTION_READ_ONLY, SECTION_READ_WRITE, SECTION_UNMAP};

#[derive(Debug)]
pub struct Reservation {
    base: NonZeroUsize,
    bytes: usize,
}

impl Reservation {
    pub fn reserve(bytes: usize, commit: usize) -> Result<Self, Error> {
        if bytes == 0 || commit > bytes {
            return Err(Error::InvalidArgument);
        }
        let address = check(unsafe { sys_memory_reserve(bytes as u64, commit as u64) })?;
        let base = NonZeroUsize::new(address as usize).ok_or(Error::InvalidData)?;
        Ok(Self { base, bytes })
    }

    pub unsafe fn from_raw(base: usize, bytes: usize) -> Self {
        Self {
            base: NonZeroUsize::new(base).expect("invalid null reservation"),
            bytes,
        }
    }

    pub fn into_raw(self) -> (usize, usize) {
        let range = (self.base.get(), self.bytes);
        forget(self);
        range
    }

    pub const fn as_ptr(&self) -> *mut u8 {
        self.base.get() as *mut u8
    }

    pub const fn size(&self) -> usize {
        self.bytes
    }

    fn address(&self, offset: usize, bytes: usize) -> Result<u64, Error> {
        if bytes == 0 || offset.checked_add(bytes).ok_or(Error::Overflow)? > self.bytes {
            return Err(Error::InvalidArgument);
        }
        Ok(self.base.get().checked_add(offset).ok_or(Error::Overflow)? as u64)
    }

    pub fn commit(&mut self, offset: usize, bytes: usize) -> Result<(), Error> {
        let address = self.address(offset, bytes)?;
        check(unsafe { sys_memory_commit(address, bytes as u64) })?;
        Ok(())
    }

    pub fn decommit(&mut self, offset: usize, bytes: usize) -> Result<(), Error> {
        let address = self.address(offset, bytes)?;
        check(unsafe { sys_memory_decommit(address, bytes as u64) })?;
        Ok(())
    }

    pub fn release(self) -> Result<(), (Error, Self)> {
        if let Err(error) = check(unsafe { sys_memory_release(self.base.get() as u64) }) {
            return Err((error, self));
        }
        forget(self);
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        unsafe { sys_memory_release(self.base.get() as u64) };
    }
}

#[derive(Debug)]
pub struct View {
    handle: Handle,
    base: NonZeroUsize,
    bytes: usize,
}

impl View {
    pub fn reserve(bytes: usize) -> Result<Self, Error> {
        if bytes == 0 {
            return Err(Error::InvalidArgument);
        }
        let mut address = 0;
        let handle =
            unsafe { Handle::from_result(sys_view_reserve(bytes as u64, &raw mut address))? };
        let base = NonZeroUsize::new(address as usize).ok_or(Error::InvalidData)?;
        Ok(Self {
            handle,
            base,
            bytes,
        })
    }

    pub const fn handle(&self) -> &Handle {
        &self.handle
    }

    pub const fn as_ptr(&self) -> *mut u8 {
        self.base.get() as *mut u8
    }

    pub const fn size(&self) -> usize {
        self.bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Protection {
    ReadOnly = SECTION_READ_ONLY,
    ReadWrite = SECTION_READ_WRITE,
}

#[derive(Debug)]
pub struct Section(Handle);

impl Section {
    pub fn new(bytes: usize) -> Result<Self, Error> {
        if bytes == 0 {
            return Err(Error::InvalidArgument);
        }
        unsafe { Handle::from_result(sys_section_create(bytes as u64)).map(Self::from_handle) }
    }

    pub fn from_handle(handle: Handle) -> Self {
        Self(handle)
    }

    pub const fn handle(&self) -> &Handle {
        &self.0
    }

    pub fn map(&self, view: &Handle, protection: Protection) -> Result<usize, Error> {
        let bytes =
            check(unsafe { sys_section_map(self.0.as_raw(), view.as_raw(), protection as u32) })?;
        usize::try_from(bytes).map_err(|_| Error::Overflow)
    }

    pub fn unmap(&self, view: &Handle) -> Result<(), Error> {
        check(unsafe { sys_section_map(self.0.as_raw(), view.as_raw(), SECTION_UNMAP) })?;
        Ok(())
    }
}
