use crate::io::{BlockingQueue, ioctl};
use crate::memory::{Protection, Section, View};
use crate::message::MessageQueue;
use crate::object::{ObjectRights, ObjectTag};
use crate::{Error, Handle, system};
use core::mem::size_of;
use core::sync::atomic::Ordering;
use user_types::device::input::{
    INPUT_CAPACITY, INPUT_INTERFACE, INPUT_VERSION, IOCTL_INPUT_ACQUIRE, IOCTL_INPUT_RELEASE,
    IOCTL_INPUT_SET_OUTPUT, IOCTL_INPUT_STATE, InputConsumer, InputEvent, InputProducer, InputSlot,
    InputState,
};
use user_types::object::DeviceInfo;

pub struct InputStream {
    device: Handle,
    view: View,
    _section: Section,
    page: usize,
    cursor: u64,
}

impl InputStream {
    pub fn acquire(
        io: &mut BlockingQueue,
        path: &str,
        queue: &MessageQueue,
    ) -> Result<(Self, InputState), Error> {
        let device = Handle::open(
            path,
            ObjectTag::Device,
            ObjectRights::OBSERVE
                | ObjectRights::CONSUME
                | ObjectRights::CONFIGURE
                | ObjectRights::ACQUIRE_MEMORY,
        )?;
        if device.query::<DeviceInfo>()?.interface_id.as_str() != INPUT_INTERFACE {
            return Err(Error::InvalidData);
        }
        let page = system::info()?.page_size as usize;
        let bytes = page * 2 + INPUT_CAPACITY * size_of::<InputSlot>();
        let view = View::reserve(bytes)?;
        let handle = queue.handle().as_raw().to_le_bytes();
        let mut initial = [0; InputState::SIZE];
        let (used, section) = ioctl(io, &device, IOCTL_INPUT_ACQUIRE, &handle, &mut initial)?;
        if used != initial.len() {
            return Err(Error::InvalidData);
        }
        let state = InputState::from_le_bytes(initial);
        let section = section.ok_or(Error::InvalidData)?;
        if section.map(view.handle(), Protection::ReadWrite)? < bytes {
            return Err(Error::InvalidData);
        }
        let stream = Self {
            device,
            view,
            _section: section,
            page,
            cursor: state.sequence,
        };
        let header = stream.header();
        if header.version != INPUT_VERSION
            || header.capacity as usize != INPUT_CAPACITY
            || header.event_size as usize != InputEvent::SIZE
            || header.generation == 0
        {
            return Err(Error::InvalidData);
        }
        Ok((stream, state))
    }

    fn header(&self) -> &InputProducer {
        unsafe { &*self.view.as_ptr().add(self.page).cast::<InputProducer>() }
    }

    pub fn sequence(&self) -> u64 {
        self.cursor
    }

    pub fn is_live(&self) -> bool {
        self.header().live.load(Ordering::SeqCst) != 0
    }

    pub fn read(&mut self, events: &mut [InputEvent]) -> Result<usize, Error> {
        if !self.is_live() {
            return Err(Error::Closed);
        }
        let available = self
            .header()
            .published
            .load(Ordering::SeqCst)
            .wrapping_sub(self.cursor);
        if available > INPUT_CAPACITY as u64 {
            return Err(Error::Overflow);
        }
        let count = events.len().min(available as usize);
        let ring = unsafe { self.view.as_ptr().add(2 * self.page).cast::<InputSlot>() };
        for (offset, event) in events[..count].iter_mut().enumerate() {
            let sequence = self.cursor.wrapping_add(offset as u64);
            let slot = unsafe { &*ring.add(sequence as usize & (INPUT_CAPACITY - 1)) };
            *event = slot.read(sequence).ok_or(Error::Overflow)?;
        }
        self.cursor = self.cursor.wrapping_add(count as u64);
        Ok(count)
    }

    pub fn arm(&self) -> bool {
        let control = unsafe { &*self.view.as_ptr().cast::<InputConsumer>() };
        control.armed.store(1, Ordering::SeqCst);
        if self.header().published.load(Ordering::SeqCst) == self.cursor && self.is_live() {
            return true;
        }
        control.armed.store(0, Ordering::SeqCst);
        false
    }

    pub fn resync(&mut self, io: &mut BlockingQueue) -> Result<InputState, Error> {
        let mut bytes = [0; InputState::SIZE];
        let (used, _) = ioctl(io, &self.device, IOCTL_INPUT_STATE, &[], &mut bytes)?;
        if used != bytes.len() {
            return Err(Error::InvalidData);
        }
        let state = InputState::from_le_bytes(bytes);
        self.cursor = state.sequence;
        Ok(state)
    }

    pub fn set_leds(&self, io: &mut BlockingQueue, leds: u8) -> Result<(), Error> {
        ioctl(io, &self.device, IOCTL_INPUT_SET_OUTPUT, &[leds], &mut [])?;
        Ok(())
    }

    pub fn release(self, io: &mut BlockingQueue) -> Result<(), Error> {
        let generation = self.header().generation.to_le_bytes();
        ioctl(io, &self.device, IOCTL_INPUT_RELEASE, &generation, &mut [])?;
        Ok(())
    }
}
