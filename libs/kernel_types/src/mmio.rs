use alloc::sync::Arc;
use core::marker::PhantomData;
use core::mem::{align_of, size_of};

use crate::arch::VirtAddr;
use crate::memory::KernelMapping;

pub struct MmioRegion {
    mapping: Arc<KernelMapping>,
    address: VirtAddr,
    length: u64,
}

impl MmioRegion {
    pub fn new(mapping: KernelMapping, offset: u64, length: u64) -> Option<Self> {
        if length == 0 || offset.checked_add(length)? > mapping.size() {
            return None;
        }
        let address = VirtAddr::new(mapping.address().as_u64().checked_add(offset)?);
        address.as_u64().checked_add(length)?;
        Some(Self {
            mapping: Arc::new(mapping),
            address,
            length,
        })
    }

    pub fn subregion(&self, offset: u64, length: u64) -> Option<Self> {
        if length == 0 || offset.checked_add(length)? > self.length {
            return None;
        }
        Some(Self {
            mapping: self.mapping.clone(),
            address: VirtAddr::new(self.address.as_u64().checked_add(offset)?),
            length,
        })
    }

    pub fn address(&self) -> VirtAddr {
        self.address
    }

    pub fn len(&self) -> u64 {
        self.length
    }

    pub fn register<T>(&self, offset: u64) -> Option<MmioRegister<T>> {
        let size = size_of::<T>() as u64;
        if size == 0 || offset.checked_add(size)? > self.length {
            return None;
        }
        let address = self.address.as_u64().checked_add(offset)?;
        if address % align_of::<T>() as u64 != 0 {
            return None;
        }
        Some(MmioRegister {
            _mapping: self.mapping.clone(),
            address: VirtAddr::new(address),
            _value: PhantomData,
        })
    }
}

pub struct MmioRegister<T> {
    _mapping: Arc<KernelMapping>,
    address: VirtAddr,
    _value: PhantomData<T>,
}

impl<T> MmioRegister<T> {
    #[inline]
    pub fn as_ptr(&self) -> *mut T {
        self.address.as_u64() as *mut T
    }
}
