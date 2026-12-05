use core::sync::atomic::{AtomicBool, Ordering};
use core::future::Future;
use core::task::{Context, Poll, Waker};

pub fn drive_future<F: Future>(future: F, waker: &Waker, mut wait: impl FnMut()) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut context = Context::from_waker(waker);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        wait();
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct BlockOnThreadState {
    ready: AtomicBool,
    active: AtomicBool,
}

impl BlockOnThreadState {
    pub const fn new() -> Self {
        Self {
            ready: AtomicBool::new(false),
            active: AtomicBool::new(false),
        }
    }

    #[inline(always)]
    pub fn try_enter(&self) -> bool {
        self.active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    #[inline(always)]
    pub fn exit(&self) {
        self.active.store(false, Ordering::Release);
    }

    #[inline(always)]
    pub fn clear_ready(&self) {
        self.ready.store(false, Ordering::Release);
    }

    #[inline(always)]
    pub fn take_ready(&self) -> bool {
        self.ready.swap(false, Ordering::AcqRel)
    }

    #[inline(always)]
    pub fn mark_ready(&self) {
        self.ready.store(true, Ordering::Release);
    }
}
