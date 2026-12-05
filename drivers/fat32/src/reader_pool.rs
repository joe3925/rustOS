use crate::block_dev::BlockDev;
use alloc::boxed::Box;
use core::ops::{Deref, DerefMut};
use core::ptr::with_exposed_provenance_mut;
use core::sync::atomic::Ordering;
use portable_atomic::AtomicU128;

pub(crate) struct ReaderSlot {
    pub reader: BlockDev,
    pub next: usize,
}

pub(crate) struct ReaderPool {
    pub state: AtomicU128,
}

pub(crate) struct ReaderPoolState {
    pub head: usize,
    pub idle: u32,
}

impl ReaderPoolState {
    pub fn unpack(state: u128) -> Self {
        Self {
            head: state as u64 as usize,
            idle: (state >> 96) as u32,
        }
    }

    pub fn pack(self) -> u128 {
        self.head as u128 | ((self.idle as u128) << 96)
    }
}

pub(crate) struct ReaderLease<'a> {
    pool: &'a ReaderPool,
    slot: Option<Box<ReaderSlot>>,
}

impl ReaderPool {
    pub fn acquire<E>(
        &self,
        create: impl FnOnce() -> Result<BlockDev, E>,
    ) -> Result<ReaderLease<'_>, E> {
        let mut slot = match self.take() {
            Some(slot) => slot,
            None => Box::new(ReaderSlot {
                reader: create()?,
                next: 0,
            }),
        };
        let next = core::mem::take(&mut slot.next);
        if next != 0 {
            self.put(unsafe { Box::from_raw(with_exposed_provenance_mut(next)) });
        }
        Ok(ReaderLease {
            pool: self,
            slot: Some(slot),
        })
    }

    fn take(&self) -> Option<Box<ReaderSlot>> {
        let mut old = self.state.load(Ordering::Acquire);
        loop {
            let before = ReaderPoolState::unpack(old);
            let after = ReaderPoolState { head: 0, idle: 0 };
            match self.state.compare_exchange_weak(
                old,
                after.pack(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return if before.head == 0 {
                        None
                    } else {
                        Some(unsafe { Box::from_raw(with_exposed_provenance_mut(before.head)) })
                    };
                }
                Err(actual) => old = actual,
            }
        }
    }

    pub fn put(&self, slot: Box<ReaderSlot>) {
        let mut node = Box::into_raw(slot);
        while !node.is_null() {
            let address = node.expose_provenance();
            let next = unsafe { (*node).next };
            let mut old = self.state.load(Ordering::Acquire);
            loop {
                let before = ReaderPoolState::unpack(old);
                if before.idle >= 16 {
                    unsafe { drop(Box::from_raw(node)) };
                    break;
                }
                unsafe { (*node).next = before.head };
                let after = ReaderPoolState {
                    head: address,
                    idle: before.idle + 1,
                };
                match self.state.compare_exchange_weak(
                    old,
                    after.pack(),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => old = actual,
                }
            }
            node = with_exposed_provenance_mut(next);
        }
    }
}

impl Drop for ReaderLease<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            self.pool.put(slot);
        }
    }
}

impl Deref for ReaderLease<'_> {
    type Target = BlockDev;

    fn deref(&self) -> &BlockDev {
        &self.slot.as_ref().unwrap().reader
    }
}

impl DerefMut for ReaderLease<'_> {
    fn deref_mut(&mut self) -> &mut BlockDev {
        &mut self.slot.as_mut().unwrap().reader
    }
}

impl Drop for ReaderPool {
    fn drop(&mut self) {
        let mut head = ReaderPoolState::unpack(*self.state.get_mut()).head;
        while head != 0 {
            let slot: Box<ReaderSlot> = unsafe { Box::from_raw(with_exposed_provenance_mut(head)) };
            head = slot.next;
        }
    }
}
