use super::{Registration, UserBufferAccess};
use crate::Error;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use spin::Mutex;

#[derive(Debug)]
struct Storage {
    registration: Registration,
    bytes: Vec<u8>,
}

#[derive(Debug)]
pub struct IoBuffer {
    storage: Option<Storage>,
    pool: Option<BufferPool>,
}

impl IoBuffer {
    pub fn allocate(length: usize) -> Result<Self, Error> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| Error::Allocation)?;
        bytes.resize(length, 0);
        Self::from_vec(bytes)
    }

    pub fn from_vec(mut bytes: Vec<u8>) -> Result<Self, Error> {
        let registration = unsafe {
            Registration::new(bytes.as_mut_ptr(), bytes.len(), UserBufferAccess::ReadWrite)?
        };
        Ok(Self {
            storage: Some(Storage {
                registration,
                bytes,
            }),
            pool: None,
        })
    }

    pub fn into_vec(mut self) -> Vec<u8> {
        self.storage.take().unwrap().bytes
    }

    pub(super) fn registration(&self) -> &Registration {
        &self.storage.as_ref().unwrap().registration
    }
}

impl Deref for IoBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.storage.as_ref().unwrap().bytes
    }
}

impl DerefMut for IoBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.storage.as_mut().unwrap().bytes
    }
}

impl Drop for IoBuffer {
    fn drop(&mut self) {
        if let (Some(pool), Some(storage)) = (&self.pool, self.storage.take()) {
            let mut free = pool.free.lock();
            if free.len() < pool.capacity {
                free.push(storage);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct BufferPool {
    length: usize,
    capacity: usize,
    free: Arc<Mutex<Vec<Storage>>>,
}

impl BufferPool {
    pub fn new(length: usize, capacity: usize) -> Result<Self, Error> {
        if length == 0 {
            return Err(Error::InvalidArgument);
        }
        let mut free = Vec::new();
        free.try_reserve_exact(capacity)
            .map_err(|_| Error::Allocation)?;
        Ok(Self {
            length,
            capacity,
            free: Arc::new(Mutex::new(free)),
        })
    }

    pub fn acquire(&self) -> Result<IoBuffer, Error> {
        let storage = self.free.lock().pop();
        let mut buffer = if let Some(mut storage) = storage {
            storage.bytes.fill(0);
            IoBuffer {
                storage: Some(storage),
                pool: None,
            }
        } else {
            IoBuffer::allocate(self.length)?
        };
        buffer.pool = Some(self.clone());
        Ok(buffer)
    }
}
