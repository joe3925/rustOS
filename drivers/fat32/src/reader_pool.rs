use crate::block_dev::BlockDev;
use alloc::boxed::Box;
use core::ops::{Deref, DerefMut};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, Ordering};

#[derive(Default)]
pub(crate) struct ReaderPool {
    slots: [AtomicPtr<BlockDev>; 16],
}

pub(crate) struct ReaderLease<'a> {
    pool: &'a ReaderPool,
    reader: Option<Box<BlockDev>>,
}

impl ReaderPool {
    pub fn acquire<E>(
        &self,
        create: impl FnOnce() -> Result<BlockDev, E>,
    ) -> Result<ReaderLease<'_>, E> {
        for slot in &self.slots {
            if slot.load(Ordering::Relaxed).is_null() {
                continue;
            }
            let reader = slot.swap(null_mut(), Ordering::Acquire);
            if !reader.is_null() {
                return Ok(ReaderLease {
                    pool: self,
                    reader: Some(unsafe { Box::from_raw(reader) }),
                });
            }
        }
        Ok(ReaderLease {
            pool: self,
            reader: Some(Box::new(create()?)),
        })
    }

    pub fn put(&self, reader: Box<BlockDev>) {
        let reader = Box::into_raw(reader);
        for slot in &self.slots {
            if slot.load(Ordering::Relaxed).is_null()
                && slot.compare_exchange(null_mut(), reader, Ordering::Release, Ordering::Relaxed).is_ok()
            {
                return;
            }
        }
        unsafe { drop(Box::from_raw(reader)) };
    }
}

impl Drop for ReaderLease<'_> {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.take() {
            self.pool.put(reader);
        }
    }
}

impl Deref for ReaderLease<'_> {
    type Target = BlockDev;

    fn deref(&self) -> &BlockDev {
        self.reader.as_deref().unwrap()
    }
}

impl DerefMut for ReaderLease<'_> {
    fn deref_mut(&mut self) -> &mut BlockDev {
        self.reader.as_deref_mut().unwrap()
    }
}

impl Drop for ReaderPool {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            let reader = *slot.get_mut();
            if !reader.is_null() {
                unsafe { drop(Box::from_raw(reader)) };
            }
        }
    }
}
