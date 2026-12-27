use super::{
    Completion, CompletionQueue, IoBuffer, IoDomain, Operation, RequestId, UserIoCompletion,
};
use crate::{Error, Handle};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::marker::PhantomData;
use core::mem::forget;
use core::ops::Range;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use spin::Mutex;
use user_types::io::UserIoOp;

struct Pending {
    id: RequestId,
    token: u64,
    original: u64,
    waker: Option<Waker>,
    result: Option<Result<Completion, Error>>,
    buffer: Option<IoBuffer>,
    abandoned: bool,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.result.is_none() {
            forget(self.buffer.take());
        }
    }
}

struct Table {
    slots: Vec<Option<Pending>>,
    free: Vec<usize>,
    generation: u32,
    active: usize,
    closed: bool,
    failure: Option<Error>,
}

impl Table {
    fn remove(&mut self, index: usize) -> Pending {
        let entry = self.slots[index].take().unwrap();
        self.free.push(index);
        entry
    }
}

struct Shared {
    queue: CompletionQueue,
    table: Mutex<Table>,
}

#[derive(Clone)]
pub struct Submitter {
    shared: Arc<Shared>,
}

pub struct Driver {
    shared: Arc<Shared>,
}

impl Driver {
    pub fn new(domain: &IoDomain, capacity: usize) -> Result<Self, Error> {
        let queue = CompletionQueue::new(domain, capacity, capacity)?;
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(capacity)
            .map_err(|_| Error::Allocation)?;
        let table = Mutex::new(Table {
            slots,
            free: Vec::new(),
            generation: 0,
            active: 0,
            closed: false,
            failure: None,
        });
        Ok(Self {
            shared: Arc::new(Shared { queue, table }),
        })
    }

    pub fn submitter(&self) -> Submitter {
        Submitter {
            shared: self.shared.clone(),
        }
    }

    pub fn drive(&mut self, timeout: Option<Duration>) -> Result<usize, Error> {
        {
            let table = self.shared.table.lock();
            if table.closed && table.active == 0 {
                return Err(table.failure.unwrap_or(Error::Closed));
            }
        }
        let mut batch = [UserIoCompletion::default(); 16];
        let count = self.shared.queue.wait(&mut batch, timeout)?;
        let mut wakes = [const { None }; 16];
        let mut invalid = false;
        for (mut raw, wake) in batch.into_iter().zip(&mut wakes).take(count) {
            let index = raw.user_token as u32 as usize;
            let mut table = self.shared.table.lock();
            let Some(entry) = table.slots.get_mut(index).and_then(Option::as_mut) else {
                invalid = true;
                continue;
            };
            if entry.token != raw.user_token || entry.id != raw.request_id || entry.result.is_some()
            {
                invalid = true;
                continue;
            }
            raw.user_token = entry.original;
            entry.result = Some(unsafe { Completion::from_raw(raw) });
            *wake = entry.waker.take();
            let abandoned = entry.abandoned;
            table.active -= 1;
            if abandoned {
                let retired = table.remove(index);
                drop(table);
                drop(retired);
            }
        }
        for wake in wakes.into_iter().flatten() {
            wake.wake();
        }
        if invalid {
            self.fail(Error::InvalidData);
            return Err(Error::InvalidData);
        }
        Ok(count)
    }

    fn fail(&mut self, error: Error) {
        let mut table = self.shared.table.lock();
        if table.failure.is_some() {
            return;
        }
        table.closed = true;
        table.failure = Some(error);
        table.active = 0;
        for index in 0..table.slots.len() {
            let Some(entry) = &mut table.slots[index] else {
                continue;
            };
            if entry.result.is_some() {
                continue;
            }
            let id = entry.id;
            forget(entry.buffer.take());
            entry.result = Some(Err(error));
            let wake = entry.waker.take();
            drop(table);
            let _ = self.shared.queue.cancel(id);
            if let Some(waker) = wake {
                waker.wake();
            }
            table = self.shared.table.lock();
        }
    }

    pub fn shutdown(&mut self) -> Result<(), Error> {
        {
            let mut table = self.shared.table.lock();
            if let Some(error) = table.failure {
                return Err(error);
            }
            table.closed = true;
            for entry in table.slots.iter().flatten().filter(|e| e.result.is_none()) {
                let _ = self.shared.queue.cancel(entry.id);
            }
        }
        while self.shared.table.lock().active != 0 {
            if let Err(error) = self.drive(None) {
                self.fail(error);
                return Err(error);
            }
        }
        Ok(())
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

impl Submitter {
    fn start<B>(&self, mut wire: UserIoOp, buffer: Option<IoBuffer>) -> Result<Request<B>, Error> {
        let mut table = self.shared.table.lock();
        if table.closed {
            return Err(Error::Closed);
        }
        let index = table.free.last().copied().unwrap_or(table.slots.len());
        let slot = u32::try_from(index).map_err(|_| Error::Overflow)?;
        if table.free.is_empty() {
            table.slots.try_reserve(1).map_err(|_| Error::Allocation)?;
            table
                .free
                .try_reserve(index + 1)
                .map_err(|_| Error::Allocation)?;
            table.slots.push(None);
            table.free.push(index);
        }
        table.generation = table.generation.wrapping_add(1);
        let token = (u64::from(table.generation) << 32) | u64::from(slot);
        let original = wire.user_token;
        wire.user_token = token;
        let id = self
            .shared
            .queue
            .submit(unsafe { Operation::from_raw(wire) })?;
        table.free.pop();
        table.slots[index] = Some(Pending {
            id,
            token,
            original,
            waker: None,
            result: None,
            buffer,
            abandoned: false,
        });
        table.active += 1;
        Ok(Request {
            shared: self.shared.clone(),
            index,
            id,
            finished: false,
            output: PhantomData,
        })
    }

    pub fn submit(&self, operation: Operation<'_>) -> Result<Request, Error> {
        self.start(*operation.wire(), None)
    }

    pub fn read(
        &self,
        file: &Handle,
        buffer: IoBuffer,
        range: Range<usize>,
        offset: Option<u64>,
    ) -> Result<Request<IoBuffer>, Error> {
        let op = Operation::read(file, buffer.registration(), range, offset)?;
        self.start(*op.wire(), Some(buffer))
    }

    pub fn write(
        &self,
        file: &Handle,
        buffer: IoBuffer,
        range: Range<usize>,
        offset: Option<u64>,
    ) -> Result<Request<IoBuffer>, Error> {
        let op = Operation::write(file, buffer.registration(), range, offset)?;
        self.start(*op.wire(), Some(buffer))
    }

    pub fn append(
        &self,
        file: &Handle,
        buffer: IoBuffer,
        range: Range<usize>,
    ) -> Result<Request<IoBuffer>, Error> {
        let op = Operation::append(file, buffer.registration(), range)?;
        self.start(*op.wire(), Some(buffer))
    }

    pub fn list_dir(&self, path: &str, buffer: IoBuffer) -> Result<Request<IoBuffer>, Error> {
        let op = Operation::list_dir(path, Some((buffer.registration(), 0..buffer.len())))?;
        self.start(*op.wire(), Some(buffer))
    }

    pub fn ioctl(
        &self,
        device: &Handle,
        code: u32,
        input: &[u8],
        buffer: IoBuffer,
    ) -> Result<Request<IoBuffer>, Error> {
        let op = Operation::ioctl(
            device,
            code,
            input,
            Some((buffer.registration(), 0..buffer.len())),
        )?;
        self.start(*op.wire(), Some(buffer))
    }
}

#[must_use]
pub struct Request<B = ()> {
    shared: Arc<Shared>,
    index: usize,
    id: RequestId,
    finished: bool,
    output: PhantomData<B>,
}

impl<B> Request<B> {
    pub fn id(&self) -> RequestId {
        self.id
    }

    pub fn cancel(&self) -> Result<(), Error> {
        self.shared.queue.cancel(self.id)
    }

    fn poll_entry(&mut self, cx: &mut Context<'_>) -> Poll<Pending> {
        assert!(!self.finished, "request already consumed");
        let next = cx.waker().clone();
        let mut table = self.shared.table.lock();
        let slot = &mut table.slots[self.index];
        let entry = slot.as_mut().unwrap();
        if entry.result.is_some() {
            self.finished = true;
            return Poll::Ready(table.remove(self.index));
        }
        let old = entry.waker.replace(next);
        drop(table);
        drop(old);
        Poll::Pending
    }
}

impl Future for Request {
    type Output = Result<Completion, Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.poll_entry(cx)
            .map(|mut entry| entry.result.take().unwrap())
    }
}

impl Future for Request<IoBuffer> {
    type Output = Result<(IoBuffer, Completion), Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.poll_entry(cx).map(|mut entry| {
            let buffer = entry.buffer.take();
            let completion = entry.result.take().unwrap()?;
            Ok((buffer.unwrap(), completion))
        })
    }
}

impl<B> Drop for Request<B> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut table = self.shared.table.lock();
        let slot = &mut table.slots[self.index];
        let entry = slot.as_mut().unwrap();
        if entry.result.is_some() {
            let retired = table.remove(self.index);
            drop(table);
            drop(retired);
        } else {
            entry.abandoned = true;
            let waker = entry.waker.take();
            drop(table);
            drop(waker);
            let _ = self.cancel();
        }
    }
}
