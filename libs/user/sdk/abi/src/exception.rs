use crate::{borrow, handle_close, output, status};
use core::mem::ManuallyDrop;
use core::slice::from_raw_parts_mut;
use user_api::exception::{self, Handler, Image};
use user_api::user_types::exception::{
    ExceptionContext, ExceptionFrame, ImageInfo, StackBounds, UnwindCursor, UnwindFrame,
};
use user_api::user_types::object::RawHandle;
use user_api::user_types::status::{IO_STATUS_INVALID_PARAMETER, IO_STATUS_SUCCESS};
use user_api::{Error, Handle};

#[repr(C)]
pub struct ExceptionImage {
    handle: RawHandle,
    info: ImageInfo,
}

#[repr(C)]
pub struct ExceptionHandlerFrame {
    image: ExceptionImage,
    frame: UnwindFrame,
    context: ExceptionContext,
}

impl From<Image> for ExceptionImage {
    fn from(image: Image) -> Self {
        let (handle, info) = image.into_parts();
        Self {
            handle: handle.into_raw(),
            info,
        }
    }
}

unsafe fn write_handler(
    out: *mut ExceptionHandlerFrame,
    call: impl FnOnce() -> Result<Option<Handler>, Error>,
) -> u64 {
    if out.is_null() || !out.is_aligned() {
        return IO_STATUS_INVALID_PARAMETER;
    }
    match call() {
        Ok(Some(handler)) => unsafe {
            out.write(ExceptionHandlerFrame {
                image: handler.image.into(),
                frame: handler.frame,
                context: handler.context,
            });
        },
        Ok(None) => unsafe { out.write_bytes(0, 1) },
        Err(error) => return status(error),
    }
    IO_STATUS_SUCCESS
}

#[unsafe(no_mangle)]
unsafe extern "C" fn exception_read(id: u64, out: *mut ExceptionFrame) -> u64 {
    unsafe { output(out, || exception::read(id)) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn exception_continue(id: u64, context: *const ExceptionContext) -> u64 {
    if context.is_null() || !context.is_aligned() {
        return IO_STATUS_INVALID_PARAMETER;
    }
    unsafe { exception::continue_execution(id, &*context) }
        .map_or_else(status, |never| match never {})
}

#[unsafe(no_mangle)]
unsafe extern "C" fn exception_unhandled(id: u64) -> u64 {
    unsafe { exception::unhandled(id) }.map_or_else(status, |never| match never {})
}

#[unsafe(no_mangle)]
unsafe extern "C" fn exception_stack_bounds(out: *mut StackBounds) -> u64 {
    unsafe { output(out, exception::stack_bounds) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn image_acquire(pc: u64, out: *mut ExceptionImage) -> u64 {
    unsafe { output(out, || Image::acquire(pc).map(Into::into)) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn image_release(image: *mut ExceptionImage) -> u64 {
    if image.is_null() || !image.is_aligned() {
        return IO_STATUS_INVALID_PARAMETER;
    }
    let handle = unsafe { (&raw mut (*image).handle).replace(0) };
    unsafe { handle_close(handle) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn exception_unwind(
    image: *const ExceptionImage,
    cursor: *mut UnwindCursor,
    bounds: *const StackBounds,
    out: *mut UnwindFrame,
) -> u64 {
    if image.is_null()
        || !image.is_aligned()
        || cursor.is_null()
        || !cursor.is_aligned()
        || bounds.is_null()
        || !bounds.is_aligned()
    {
        return IO_STATUS_INVALID_PARAMETER;
    }
    unsafe {
        output(out, || {
            let handle = borrow(&(*image).handle)?;
            let lease = ManuallyDrop::new(Image::from_parts(
                Handle::from_raw(handle.as_raw()),
                (*image).info,
            ));
            lease.virtual_unwind(&mut *cursor, *bounds)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn exception_search(
    cursor: *mut UnwindCursor,
    bounds: *const StackBounds,
    out: *mut ExceptionHandlerFrame,
) -> u64 {
    if cursor.is_null() || !cursor.is_aligned() || bounds.is_null() || !bounds.is_aligned() {
        return IO_STATUS_INVALID_PARAMETER;
    }
    unsafe { write_handler(out, || exception::search(&mut *cursor, *bounds)) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn exception_unwind_to(
    cursor: *mut UnwindCursor,
    bounds: *const StackBounds,
    target: *const UnwindFrame,
    out: *mut ExceptionHandlerFrame,
) -> u64 {
    if cursor.is_null()
        || !cursor.is_aligned()
        || bounds.is_null()
        || !bounds.is_aligned()
        || target.is_null()
        || !target.is_aligned()
    {
        return IO_STATUS_INVALID_PARAMETER;
    }
    unsafe {
        write_handler(out, || {
            exception::unwind_to(&mut *cursor, *bounds, &*target)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn exception_backtrace(
    context: *const ExceptionContext,
    bounds: *const StackBounds,
    addresses: *mut u64,
    capacity: usize,
    count: *mut usize,
) -> u64 {
    if context.is_null()
        || !context.is_aligned()
        || bounds.is_null()
        || !bounds.is_aligned()
        || count.is_null()
        || !count.is_aligned()
        || capacity > isize::MAX as usize / size_of::<u64>()
        || (capacity != 0 && (addresses.is_null() || !addresses.is_aligned()))
    {
        return IO_STATUS_INVALID_PARAMETER;
    }
    let output = if capacity == 0 {
        &mut []
    } else {
        unsafe {
            addresses.write_bytes(0, capacity);
            from_raw_parts_mut(addresses, capacity)
        }
    };
    let trace = unsafe { exception::backtrace(&*context, *bounds, output) };
    unsafe { count.write(trace.count) };
    trace.status.map_or_else(status, |_| IO_STATUS_SUCCESS)
}
