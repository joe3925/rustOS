use core::alloc::Layout;
use core::future::Future;
use core::marker::PhantomData;
use core::mem::{MaybeUninit, align_of, size_of};
use core::pin::Pin;
use core::ptr::{NonNull, drop_in_place, null_mut};
use core::task::{Context, Poll};
use crate::future_allocation::{FutureAllocation, FutureStorage};

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AbiFutureAllocation {
    pub ptr: *mut (),
    pub reserved: [u64; 2],
    pub capacity: u32,
    pub align: u32,
}

impl AbiFutureAllocation {
    pub const fn null() -> Self {
        Self {
            ptr: null_mut(),
            reserved: [0; 2],
            capacity: 0,
            align: 0,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiPoll {
    Pending = 0,
    Ready = 1,
}

pub type AbiFuturePollFn<T> =
    unsafe extern "C" fn(future: *mut (), context: *mut (), output: *mut MaybeUninit<T>) -> AbiPoll;
pub type AbiFutureDropFn = unsafe extern "C" fn(*mut ());

#[repr(C)]
pub struct AbiFuture<'a, T> {
    allocation: AbiFutureAllocation,
    poll_fn: AbiFuturePollFn<T>,
    drop_fn: AbiFutureDropFn,
    live: bool,
    _output: PhantomData<fn() -> T>,
    _borrow: PhantomData<&'a mut ()>,
}

unsafe impl<T: Send> Send for AbiFuture<'_, T> {}

impl<T> AbiFuture<'_, T> {
    pub fn code_addresses(&self) -> [usize; 2] {
        [self.poll_fn as usize, self.drop_fn as usize]
    }

    pub fn is_live(&self) -> bool {
        self.live
    }

    unsafe fn destroy_live(&mut self) {
        if !self.live {
            return;
        }
        self.live = false;
        unsafe {
            (self.drop_fn)(self.allocation.ptr);
            FutureAllocation {
                ptr: NonNull::new_unchecked(self.allocation.ptr),
                storage: FutureStorage::Heap(Layout::from_size_align_unchecked(
                    self.allocation.capacity as usize,
                    self.allocation.align as usize,
                )),
            }.release();
        }
    }
}

impl<T> Future for AbiFuture<'_, T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let this = unsafe { self.get_unchecked_mut() };
        assert!(this.live, "AbiFuture polled after completion");
        let mut output = MaybeUninit::uninit();
        let state = unsafe {
            (this.poll_fn)(
                this.allocation.ptr,
                (cx as *mut Context<'_>).cast(),
                &mut output,
            )
        };
        match state {
            AbiPoll::Pending => Poll::Pending,
            AbiPoll::Ready => {
                unsafe { this.destroy_live() };
                Poll::Ready(unsafe { output.assume_init() })
            }
        }
    }
}

impl<T> Drop for AbiFuture<'_, T> {
    fn drop(&mut self) {
        unsafe { self.destroy_live() };
    }
}

pub trait FutureExt: Future + Sized + Send {
    fn into_abi<'a>(self) -> AbiFuture<'a, Self::Output>
    where
        Self: 'a;
}

impl<F> FutureExt for F
where
    F: Future + Send,
{
    #[inline]
    fn into_abi<'a>(self) -> AbiFuture<'a, Self::Output>
    where
        Self: 'a,
    {
        let capacity = u32::try_from(size_of::<F>().max(1)).expect("future too large");
        let align = u32::try_from(align_of::<F>()).expect("future alignment too large");
        let storage = FutureAllocation::allocate(size_of::<F>(), align_of::<F>())
            .expect("AbiFuture allocation failed");
        let allocation = AbiFutureAllocation {
            ptr: storage.ptr.as_ptr(),
            reserved: [0; 2],
            capacity,
            align,
        };
        unsafe {
            allocation.ptr.cast::<F>().write(self);
        }
        AbiFuture {
            allocation,
            poll_fn: poll_future::<F>,
            drop_fn: drop_future::<F>,
            live: true,
            _output: PhantomData,
            _borrow: PhantomData,
        }
    }
}

unsafe extern "C" fn poll_future<F>(
    future: *mut (),
    context: *mut (),
    output: *mut MaybeUninit<F::Output>,
) -> AbiPoll
where
    F: Future,
{
    let future = unsafe { &mut *future.cast::<F>() };
    let context = unsafe { &mut *context.cast::<Context<'_>>() };
    match unsafe { Pin::new_unchecked(future) }.poll(context) {
        Poll::Pending => AbiPoll::Pending,
        Poll::Ready(value) => {
            unsafe { (*output).write(value) };
            AbiPoll::Ready
        }
    }
}

unsafe extern "C" fn drop_future<F>(future: *mut ()) {
    unsafe { drop_in_place(future.cast::<F>()) };
}
