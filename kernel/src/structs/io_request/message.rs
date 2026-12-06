use alloc::sync::Arc;
use core::any::Any;
use core::fmt::{Debug, Formatter, Result};
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use crate::executable::program::{Message, ProgramHandle};
use crate::object_manager::behavior::CONFIGURE_BIT;
use crate::object_manager::manager::{InterfaceMask, Object, ObjectPayload};
use kernel_types::object_manager::ObjectTag;
use spin::Mutex;
use super::request::{IO_STATUS_CANCELLED, IoRequestOutput};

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

pub(crate) struct MessageSendFuture {
    target: ProgramHandle,
    message: Option<Message>,
    delivery: Arc<MessageDelivery>,
}

impl MessageSendFuture {
    pub fn new(target: ProgramHandle, message: Message) -> Self {
        Self {
            target,
            message: Some(message),
            delivery: MessageDelivery::new(),
        }
    }
}

impl Future for MessageSendFuture {
    type Output = IoRequestOutput;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(mut message) = self.message.take() {
            let erased: Arc<dyn Any + Send + Sync> = self.delivery.clone();
            let control = Object::new(ObjectPayload::Generic(erased));
            let handle = self.target.read().create_user_handle_with_interface(
                control,
                InterfaceMask::new(ObjectTag::Generic, CONFIGURE_BIT),
            );
            if handle == 0 {
                return Poll::Ready(IoRequestOutput::error(IO_STATUS_CANCELLED));
            }
            message.delivery = Some(handle);
            self.target.write().receive_message(message);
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
