pub mod capture;

use crate::{Error, Handle, check};
pub use capture::{capture, raise};
#[cfg(any(target_os = "leeward", leeward))]
use core::arch::asm;
use core::convert::Infallible;
use core::ptr::copy;
use pe_unwind::{ReadMemory, Stack, control_pc, virtual_unwind};
use user_sys::{
    sys_exception_continue, sys_exception_read, sys_exception_unhandled, sys_image_acquire,
};
pub use user_types::exception::*;
#[cfg(not(any(target_os = "leeward", leeward)))]
use user_types::status::{CommonErr, SyscallError};

#[macro_export]
macro_rules! exception_dispatcher {
    (|$id:ident| $body:block) => {
        const _: () = {
            #[used]
            #[unsafe(link_section = ".drectve")]
            static EXPORT: [u8; b" /export:leeward_exception_dispatch_v1 ".len()] =
                *b" /export:leeward_exception_dispatch_v1 ";

            #[unsafe(no_mangle)]
            extern "C" fn leeward_exception_dispatch_v1($id: u64) -> ! {
                $body
            }
        };
    };
}

pub fn read(id: u64) -> Result<ExceptionFrame, Error> {
    let mut frame = ExceptionFrame::default();
    let capacity = size_of::<ExceptionFrame>();
    check(unsafe { sys_exception_read(id, &raw mut frame, capacity) })?;
    if frame.version != EXCEPTION_VERSION
        || frame.size as usize != capacity
        || frame.id == EXCEPTION_CURRENT
        || (id != EXCEPTION_CURRENT && frame.id != id)
        || frame.record.parameter_count as usize > frame.record.parameters.len()
    {
        return Err(Error::InvalidData);
    }
    Ok(frame)
}

pub unsafe fn continue_execution(id: u64, context: &ExceptionContext) -> Result<Infallible, Error> {
    check(unsafe { sys_exception_continue(id, context) })?;
    Err(Error::InvalidData)
}

pub unsafe fn unhandled(id: u64) -> Result<Infallible, Error> {
    check(unsafe { sys_exception_unhandled(id) })?;
    Err(Error::InvalidData)
}

pub fn stack_bounds() -> Result<StackBounds, Error> {
    #[cfg(any(target_os = "leeward", leeward))]
    {
        let (low, high, bottom): (u64, u64, u64);
        unsafe {
            #[cfg(target_arch = "x86_64")]
            asm!(
                "mov {}, rsp",
                "mov {}, qword ptr gs:[8]",
                "mov {}, qword ptr gs:[16]",
                out(reg) low, out(reg) high, out(reg) bottom,
                options(nostack, preserves_flags, readonly),
            );
            #[cfg(target_arch = "aarch64")]
            asm!(
                "mov {}, sp",
                "ldp {}, {}, [x18, #8]",
                out(reg) low, out(reg) high, out(reg) bottom,
                options(nostack, preserves_flags, readonly),
            );
        }
        if !(bottom..high).contains(&low) {
            return Err(Error::InvalidData);
        }
        Ok(StackBounds { low, high })
    }
    #[cfg(not(any(target_os = "leeward", leeward)))]
    Err(Error::Syscall(SyscallError::Common(
        CommonErr::NotImplemented,
        0,
    )))
}

#[derive(Debug)]
pub struct Image {
    handle: Handle,
    info: ImageInfo,
}

struct Memory {
    low: u64,
    high: u64,
}

impl ReadMemory for Memory {
    fn read(&self, address: u64, output: &mut [u8]) -> bool {
        if address < self.low
            || address
                .checked_add(output.len() as u64)
                .is_none_or(|end| end > self.high)
        {
            return false;
        }
        unsafe { copy(address as *const u8, output.as_mut_ptr(), output.len()) };
        true
    }
}

impl Image {
    pub fn acquire(pc: u64) -> Result<Self, Error> {
        let mut info = ImageInfo::default();
        let handle = unsafe { Handle::from_result(sys_image_acquire(pc, &raw mut info))? };
        if info.base == 0
            || pc < info.base
            || pc - info.base >= info.size
            || info.base.checked_add(info.size).is_none()
            || u64::from(info.exception_rva) + u64::from(info.exception_size) > info.size
        {
            return Err(Error::InvalidData);
        }
        Ok(Self { handle, info })
    }

    pub unsafe fn from_parts(handle: Handle, info: ImageInfo) -> Self {
        Self { handle, info }
    }

    pub fn into_parts(self) -> (Handle, ImageInfo) {
        (self.handle, self.info)
    }

    pub fn handle(&self) -> &Handle {
        &self.handle
    }

    pub fn info(&self) -> &ImageInfo {
        &self.info
    }

    pub unsafe fn virtual_unwind(
        &self,
        cursor: &mut UnwindCursor,
        bounds: StackBounds,
    ) -> Result<UnwindFrame, Error> {
        let info = self.info;
        let image_memory = Memory {
            low: info.base,
            high: info.base.checked_add(info.size).ok_or(Error::Overflow)?,
        };
        let stack_memory = Memory {
            low: bounds.low,
            high: bounds.high,
        };
        if bounds.low == 0 || info.base == 0 {
            return Err(Error::InvalidArgument);
        }
        let image = pe_unwind::Image::new(
            info.base,
            info.size,
            info.exception_rva,
            info.exception_size,
            &image_memory,
        )
        .map_err(|_| Error::InvalidData)?;
        let stack = Stack::new(bounds.low, bounds.high, &stack_memory)
            .map_err(|_| Error::InvalidArgument)?;
        virtual_unwind(cursor, &image, &stack).map_err(|error| match error {
            pe_unwind::Error::InvalidContext => Error::InvalidArgument,
            _ => Error::InvalidData,
        })
    }
}

#[derive(Debug)]
pub struct Backtrace {
    pub count: usize,
    pub status: Result<(), Error>,
}

pub unsafe fn backtrace(
    context: &ExceptionContext,
    bounds: StackBounds,
    out: &mut [u64],
) -> Backtrace {
    let mut cursor = UnwindCursor {
        context: *context,
        return_address: 0,
        reserved: 0,
    };
    let mut count = 0;
    let status = loop {
        let pc = cursor.context.pc();
        if pc == 0 && cursor.return_address == 1 {
            break Ok(());
        }
        let Some(address) = out.get_mut(count) else {
            break Err(Error::BufferTooSmall(count + 1));
        };
        *address = pc;
        count += 1;
        let result = Image::acquire(control_pc(pc, cursor.return_address != 0))
            .and_then(|image| unsafe { image.virtual_unwind(&mut cursor, bounds) });
        if let Err(error) = result {
            break Err(error);
        }
    };
    Backtrace { count, status }
}

pub struct Handler {
    pub image: Image,
    pub frame: UnwindFrame,
    pub context: ExceptionContext,
}

pub unsafe fn search(
    cursor: &mut UnwindCursor,
    bounds: StackBounds,
) -> Result<Option<Handler>, Error> {
    unsafe { next_handler(cursor, bounds, None) }
}

pub unsafe fn unwind_to(
    cursor: &mut UnwindCursor,
    bounds: StackBounds,
    target: &UnwindFrame,
) -> Result<Option<Handler>, Error> {
    if target.handler == 0
        || target.flags & EXCEPTION_DISPATCH_HANDLER == 0
        || !(bounds.low..=bounds.high).contains(&target.establisher_frame)
    {
        return Err(Error::InvalidArgument);
    }
    unsafe { next_handler(cursor, bounds, Some(target)) }
}

unsafe fn next_handler(
    cursor: &mut UnwindCursor,
    bounds: StackBounds,
    target: Option<&UnwindFrame>,
) -> Result<Option<Handler>, Error> {
    let filter = if target.is_some() {
        EXCEPTION_UNWIND_HANDLER
    } else {
        EXCEPTION_DISPATCH_HANDLER
    };
    let mut next = *cursor;
    for _ in 0..4096 {
        let context = next.context;
        if context.pc() == 0 && next.return_address == 1 {
            if target.is_some() {
                return Err(Error::InvalidData);
            }
            *cursor = next;
            return Ok(None);
        }
        let pc = control_pc(context.pc(), next.return_address != 0);
        let image = Image::acquire(pc)?;
        let before = next.return_address;
        let frame = unsafe { image.virtual_unwind(&mut next, bounds)? };
        if let Some(target) = target {
            if target.image_base == frame.image_base
                && target.control_pc == frame.control_pc
                && target.establisher_frame == frame.establisher_frame
            {
                *cursor = UnwindCursor {
                    context,
                    return_address: before,
                    reserved: 0,
                };
                return Ok(None);
            }
            if next.context.sp() > target.establisher_frame {
                return Err(Error::InvalidData);
            }
        }
        if frame.flags & filter != 0 && frame.handler != 0 {
            *cursor = next;
            return Ok(Some(Handler {
                image,
                frame,
                context,
            }));
        }
    }
    Err(Error::Overflow)
}
