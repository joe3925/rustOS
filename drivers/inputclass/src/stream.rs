use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use kernel_api::message::QueueTarget;
use kernel_api::shared_memory::SharedMemory;
use user_types::device::input::{
    INPUT_AVAILABLE, INPUT_CAPACITY, InputConsumer, InputEvent, InputProducer, InputSlot,
};

pub struct Stream {
    pub memory: SharedMemory,
    pub target: Arc<QueueTarget>,
    pub page: usize,
}

impl Stream {
    pub fn producer(&self) -> &InputProducer {
        unsafe { &*self.memory.as_ptr().add(self.page).cast::<InputProducer>() }
    }

    pub fn notify_if_armed(&self) -> Option<Arc<QueueTarget>> {
        let consumer = unsafe { &*self.memory.as_ptr().cast::<InputConsumer>() };
        let armed = &consumer.armed;
        if armed.load(Ordering::SeqCst) != 0 && armed.swap(0, Ordering::SeqCst) != 0 {
            Some(self.target.clone())
        } else {
            None
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.producer().live.store(0, Ordering::SeqCst);
        if let Some(target) = self.notify_if_armed() {
            let _ = target.notify(INPUT_AVAILABLE);
        }
    }
}

impl super::Input {
    pub fn take_closed_stream(&mut self) -> Option<Stream> {
        self.stream.take_if(|stream| stream.target.is_closed())
    }

    pub fn publish(&mut self, event: InputEvent) {
        if let Some(stream) = &self.stream {
            let sequence = self.state.sequence;
            let slots = unsafe {
                stream
                    .memory
                    .as_ptr()
                    .add(2 * stream.page)
                    .cast::<InputSlot>()
            };
            let slot = unsafe { &*slots.add(sequence as usize % INPUT_CAPACITY) };
            slot.publish(sequence, event);
        }
        self.state.apply(&event);
    }

    pub fn flush(&self) -> Option<Arc<QueueTarget>> {
        let stream = self.stream.as_ref()?;
        stream
            .producer()
            .published
            .store(self.state.sequence, Ordering::SeqCst);
        stream.notify_if_armed()
    }
}
