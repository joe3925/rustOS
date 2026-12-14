use alloc::sync::Arc;
use core::any::Any;
use core::fmt::{Debug, Formatter, Result};
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use crate::executable::program::{Message, ProgramHandle};
use crate::object_manager::manager::{Object, ObjectPayload};
use spin::Mutex;
use super::request::{IO_STATUS_CANCELLED, IO_STATUS_MESSAGE_ERROR_BASE, IoRequestOutput};

struct DeliveryInner {
    completion: Option<IoRequestOutput>,
    waiter: Option<Waker>,
}

pub struct MessageDelivery {
    inner: Mutex<DeliveryInner>,
}

impl Debug for MessageDelivery {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> Result {
        formatter
            .debug_struct("MessageDelivery")
            .finish_non_exhaustive()
    }
}

impl MessageDelivery {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(DeliveryInner {
                completion: None,
                waiter: None,
            }),
        })
    }

    pub fn complete(&self, output: IoRequestOutput) -> bool {
        let waiter = {
            let mut inner = self.inner.lock();
            if inner.completion.is_some() {
                return false;
            }
            inner.completion = Some(output);
            inner.waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
        true
    }

    fn poll_completion(&self, cx: &mut Context<'_>) -> Poll<IoRequestOutput> {
        let mut inner = self.inner.lock();
        if let Some(output) = inner.completion {
            return Poll::Ready(output);
        }
        if let Some(waiter) = &mut inner.waiter {
            waiter.clone_from(cx.waker());
        } else {
            inner.waiter = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

pub(crate) struct MessageReceipt(pub Arc<MessageDelivery>);

impl Drop for MessageReceipt {
    fn drop(&mut self) {
        self.0.complete(IoRequestOutput::error(IO_STATUS_CANCELLED));
    }
}

pub(crate) struct MessageSendFuture {
    target: ProgramHandle,
    message: Option<(Message, u64, Arc<Object>)>,
    delivery: Arc<MessageDelivery>,
}

impl MessageSendFuture {
    pub fn new(target: ProgramHandle, message: Message, sender_pid: u64, sender: Arc<Object>) -> Self {
        Self {
            target,
            message: Some((message, sender_pid, sender)),
            delivery: MessageDelivery::new(),
        }
    }
}

impl Future for MessageSendFuture {
    type Output = IoRequestOutput;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some((message, sender_pid, sender)) = self.message.take() {
            let erased: Arc<dyn Any + Send + Sync> = Arc::new(MessageReceipt(self.delivery.clone()));
            let control = Object::new(ObjectPayload::Generic(erased));
            if let Err(error) = self.target.read().receive_message(message, sender_pid, sender, Some(control)) {
                return Poll::Ready(IoRequestOutput::error(IO_STATUS_MESSAGE_ERROR_BASE | error as u64));
            }
        }

        self.delivery.poll_completion(cx)
    }
}

impl Drop for MessageSendFuture {
    fn drop(&mut self) {
        let _ = self
            .delivery
            .complete(IoRequestOutput::error(IO_STATUS_CANCELLED));
    }
}
