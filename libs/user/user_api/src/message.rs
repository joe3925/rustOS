use crate::{Error, Handle, check};
use core::marker::PhantomData;
use core::mem::{MaybeUninit, size_of};
use core::ptr::null_mut;
use core::slice::from_raw_parts;
use core::sync::atomic::{AtomicU64, Ordering};
use user_sys::{
    sys_create_mq, sys_message_complete, sys_mq_claim, sys_mq_notify, sys_mq_request, sys_system_mq,
};
pub use user_types::message::{NO_OVERFLOW, QueueConfig};
use user_types::message::{
    Attachment, DESCRIPTORS_OFFSET, Descriptor, FLAG_AWAIT_RECEIPT, MAX_ATTACHMENTS,
    MAX_CLAIM_HANDLES, MAX_MESSAGE_BYTES, MAX_QUEUE_BYTES, MAX_QUEUE_SLOTS, MIN_QUEUE_SLOTS,
    MQ_DIRECT, MessageSend, NOTIFY_OFFSET, QueueLayout, SYSTEM_PROCESS_EXIT,
};
use user_types::object::ObjectRights;

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct Grant<'a> {
    entry: Attachment,
    owner: PhantomData<&'a Handle>,
}

impl<'a> Grant<'a> {
    pub fn queue(handle: &'a Handle) -> Self {
        Self {
            entry: Attachment {
                handle: handle.as_raw(),
                rights: ObjectRights::SUBMIT.bits(),
            },
            owner: PhantomData,
        }
    }

    pub fn presentation(handle: &'a Handle) -> Self {
        Self {
            entry: Attachment {
                handle: handle.as_raw(),
                rights: ObjectRights::SUBMIT.bits(),
            },
            owner: PhantomData,
        }
    }

    pub fn view(handle: &'a Handle) -> Self {
        Self {
            entry: Attachment {
                handle: handle.as_raw(),
                rights: ObjectRights::MAP.bits(),
            },
            owner: PhantomData,
        }
    }
}

pub struct Message<'a> {
    wire: MessageSend,
    borrowed: PhantomData<(&'a [u8], &'a [Grant<'a>])>,
}

impl<'a> Message<'a> {
    pub fn new(kind: u32, data: &'a [u8], grants: &'a [Grant<'a>]) -> Result<Self, Error> {
        if data.len() > MAX_MESSAGE_BYTES as usize || grants.len() > MAX_ATTACHMENTS as usize {
            return Err(Error::InvalidArgument);
        }
        Ok(Self {
            wire: MessageSend {
                data: data.as_ptr() as u64,
                handles: grants.as_ptr() as u64,
                kind,
                length: data.len() as u32,
                count: grants.len() as u32,
                reserved: 0,
            },
            borrowed: PhantomData,
        })
    }

    pub fn wire(&self) -> MessageSend {
        self.wire
    }

    pub fn as_wire(&self) -> &MessageSend {
        &self.wire
    }

    pub fn try_send(&self, target: &Handle) -> Result<(), Error> {
        self.send_with_flags(target, NO_OVERFLOW)
    }

    pub fn send(&self, target: &Handle) -> Result<(), Error> {
        self.send_with_flags(target, 0)
    }

    fn send_with_flags(&self, target: &Handle, flags: u32) -> Result<(), Error> {
        let result = if self.wire.count == 0 {
            let metadata = (u64::from(self.wire.kind) << 32) | u64::from(self.wire.length);
            unsafe {
                sys_mq_request(target.as_raw(), self.wire.data as *const u8, metadata, MQ_DIRECT | u64::from(flags))
            }
        } else {
            let mut wire = self.wire;
            wire.reserved |= flags;
            unsafe { sys_mq_request(target.as_raw(), (&raw const wire).cast(), 0, 0) }
        };
        check(result)?;
        Ok(())
    }
}

pub struct MessageQueue {
    handle: Handle,
    layout: Result<QueueLayout, Error>,
    consumed: u64,
}

impl MessageQueue {
    pub fn create(config: QueueConfig) -> Result<Self, Error> {
        if !config.valid() {
            return Err(Error::InvalidArgument);
        }
        let mut layout = MaybeUninit::uninit();
        unsafe {
            let handle = Handle::from_result(sys_create_mq(&config, layout.as_mut_ptr()))?;
            Self::from_layout(handle, layout.assume_init())
        }
    }

    pub fn create_named(
        directory: &Handle,
        name: &str,
        config: QueueConfig,
    ) -> Result<Self, Error> {
        let queue = Self::create(config)?;
        directory.publish(name, queue.handle())?;
        Ok(queue)
    }

    pub unsafe fn system() -> Result<Self, Error> {
        let mut layout = MaybeUninit::uninit();
        unsafe {
            let handle = Handle::from_result(sys_system_mq(layout.as_mut_ptr()))?;
            Self::from_layout(handle, layout.assume_init())
        }
    }

    pub unsafe fn from_layout(handle: Handle, layout: QueueLayout) -> Result<Self, Error> {
        let layout = validate_layout(layout)?;
        let consumed = unsafe { &*(layout.consumed as *const AtomicU64) }.load(Ordering::SeqCst);
        Ok(Self {
            handle,
            layout: Ok(layout),
            consumed,
        })
    }

    pub fn handle(&self) -> &Handle {
        &self.handle
    }

    pub fn consumed(&self) -> u64 {
        self.consumed
    }

    pub fn peek(&self) -> Result<Option<Descriptor>, Error> {
        let layout = self.layout?;
        let head = unsafe { &*(layout.published as *const AtomicU64) }.load(Ordering::Acquire);
        if head == self.consumed {
            return Ok(None);
        }
        if head < self.consumed || head - self.consumed > u64::from(layout.slots) {
            return Err(Error::InvalidData);
        }
        let index = (self.consumed % u64::from(layout.slots)) as usize;
        let descriptor = unsafe { (layout.descriptors as *const Descriptor).add(index).read() };
        let receipt = u32::from(descriptor.flags & FLAG_AWAIT_RECEIPT != 0);
        if descriptor.sequence != self.consumed
            || descriptor.offset >= layout.bytes
            || descriptor.length > layout.bytes.min(MAX_MESSAGE_BYTES)
            || descriptor.flags & !FLAG_AWAIT_RECEIPT != 0
            || !(receipt..=MAX_ATTACHMENTS + receipt).contains(&u32::from(descriptor.count))
        {
            return Err(Error::InvalidData);
        }
        Ok(Some(descriptor))
    }

    pub fn receive(&mut self) -> Result<Option<Received<'_>>, Error> {
        let Some(descriptor) = self.peek()? else {
            return Ok(None);
        };
        let count = usize::from(descriptor.count);
        let mut ids = [0u64; MAX_CLAIM_HANDLES];
        if count != 0 {
            let installed = check(unsafe {
                sys_mq_claim(
                    self.handle.as_raw(),
                    descriptor.sequence,
                    ids.as_mut_ptr(),
                    count,
                )
            })?;
            if installed != count as u64 || ids[..count].contains(&0) {
                for raw in ids.into_iter().filter(|&raw| raw != 0) {
                    drop(unsafe { Handle::from_raw(raw) });
                }
                return Err(Error::InvalidData);
            }
        }
        let mut raw = ids[..count].iter().copied();
        let receipt = if descriptor.flags & FLAG_AWAIT_RECEIPT != 0 {
            raw.next_back()
                .map(|id| Receipt(unsafe { Handle::from_raw(id) }))
        } else {
            None
        };
        let mut attachments = [const { None }; MAX_ATTACHMENTS as usize];
        for (slot, id) in attachments.iter_mut().zip(raw) {
            *slot = Some(unsafe { Handle::from_raw(id) });
        }
        Ok(Some(Received {
            address: self.layout?.payload + u64::from(descriptor.offset),
            descriptor,
            attachments,
            receipt,
            queue: self,
        }))
    }

    pub fn discard(&mut self) -> Result<bool, Error> {
        if self.peek()?.is_none() {
            return Ok(false);
        }
        self.advance(false)?;
        Ok(true)
    }

    pub fn notify(&mut self, grow: bool) -> Result<(), Error> {
        let current = self.layout?;
        let mut output = MaybeUninit::uninit();
        let pointer = if grow {
            output.as_mut_ptr()
        } else {
            null_mut()
        };
        self.layout =
            check(unsafe { sys_mq_notify(self.handle.as_raw(), pointer) }).and_then(|_| {
                if grow {
                    validate_layout(unsafe { output.assume_init() })
                } else {
                    Ok(current)
                }
            });
        self.layout.map(|_| ())
    }

    fn advance(&mut self, grow: bool) -> Result<(), Error> {
        let layout = self.layout?;
        self.consumed += 1;
        unsafe { &*(layout.consumed as *const AtomicU64) }.store(self.consumed, Ordering::SeqCst);
        let notification = unsafe { &*((layout.published + NOTIFY_OFFSET) as *const AtomicU64) };
        if notification.load(Ordering::SeqCst) != 0 {
            self.notify(grow)?;
        }
        Ok(())
    }
}

fn validate_layout(layout: QueueLayout) -> Result<QueueLayout, Error> {
    if !(MIN_QUEUE_SLOTS..=MAX_QUEUE_SLOTS).contains(&layout.slots)
        || !(1..=MAX_QUEUE_BYTES).contains(&layout.bytes)
        || layout.consumed == 0
        || layout.consumed >= layout.published
        || !(layout.consumed as *const AtomicU64).is_aligned()
        || !(layout.published as *const AtomicU64).is_aligned()
        || layout.published.checked_add(DESCRIPTORS_OFFSET) != Some(layout.descriptors)
        || layout
            .payload
            .checked_sub(layout.descriptors)
            .is_none_or(|bytes| bytes < u64::from(layout.slots) * size_of::<Descriptor>() as u64)
        || layout
            .payload
            .checked_add(2 * u64::from(layout.bytes))
            .is_none()
    {
        return Err(Error::InvalidData);
    }
    Ok(layout)
}

pub struct Receipt(Handle);

impl Receipt {
    pub fn complete(self, status: u64, result: u64) -> Result<(), Error> {
        check(unsafe { sys_message_complete(self.0.as_raw(), status, result) })?;
        self.0.into_raw();
        Ok(())
    }
}

pub struct Received<'a> {
    queue: &'a mut MessageQueue,
    descriptor: Descriptor,
    address: u64,
    pub attachments: [Option<Handle>; MAX_ATTACHMENTS as usize],
    pub receipt: Option<Receipt>,
}

impl Received<'_> {
    pub fn descriptor(&self) -> Descriptor {
        self.descriptor
    }

    pub fn payload(&self) -> &[u8] {
        unsafe { from_raw_parts(self.address as *const u8, self.descriptor.length as usize) }
    }

    pub fn exited_process(&self) -> Option<u64> {
        if self.descriptor.sender != 0 || self.descriptor.kind != SYSTEM_PROCESS_EXIT {
            return None;
        }
        Some(u64::from_le_bytes(self.payload().try_into().ok()?))
    }

    pub fn finish(self, grow: bool) -> Result<(), Error> {
        self.queue.advance(grow)
    }
}

impl Drop for Received<'_> {
    fn drop(&mut self) {
        if self.queue.consumed == self.descriptor.sequence {
            let _ = self.queue.advance(false);
        }
    }
}
