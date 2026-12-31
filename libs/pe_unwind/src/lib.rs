#![no_std]

#[cfg(target_arch = "aarch64")]
use user_types::exception::EXCEPTION_ARCH_ARM64;
#[cfg(target_arch = "x86_64")]
use user_types::exception::EXCEPTION_ARCH_X64;
use user_types::exception::{
    CONTEXT_FULL, EXCEPTION_VERSION, ExceptionContext, UnwindCursor, UnwindFrame,
};

#[cfg(target_arch = "aarch64")]
mod arm64;
#[cfg(target_arch = "x86_64")]
mod x64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    BadStack,
    BadImage,
    Unsupported,
    InvalidContext,
}

pub trait ReadMemory {
    fn read(&self, address: u64, output: &mut [u8]) -> bool;
}

#[derive(Clone, Copy)]
pub struct Image<'a> {
    base: u64,
    end: u64,
    pdata: u64,
    len: usize,
    reader: &'a dyn ReadMemory,
}

impl<'a> Image<'a> {
    pub fn new(
        base: u64,
        size: u64,
        exception_rva: u32,
        exception_size: u32,
        reader: &'a dyn ReadMemory,
    ) -> Result<Self, Error> {
        let end = base.checked_add(size).ok_or(Error::BadImage)?;
        if size == 0
            || size > u32::MAX as u64
            || (exception_rva == 0) != (exception_size == 0)
            || exception_rva & 3 != 0
            || u64::from(exception_rva) + u64::from(exception_size) > size
        {
            return Err(Error::BadImage);
        }
        Ok(Self {
            base,
            end,
            pdata: base + u64::from(exception_rva),
            len: exception_size as usize,
            reader,
        })
    }

    fn read(&self, address: u64, output: &mut [u8]) -> Result<(), Error> {
        if address < self.base
            || address
                .checked_add(output.len() as u64)
                .is_none_or(|end| end > self.end)
            || !self.reader.read(address, output)
        {
            return Err(Error::BadImage);
        }
        Ok(())
    }

    fn bytes<const N: usize>(&self, address: u64) -> Result<[u8; N], Error> {
        let mut bytes = [0; N];
        self.read(address, &mut bytes)?;
        Ok(bytes)
    }

    fn u32(&self, address: u64) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.bytes(address)?))
    }
}

pub struct Stack<'a> {
    low: u64,
    high: u64,
    reader: &'a dyn ReadMemory,
}

impl<'a> Stack<'a> {
    pub fn new(low: u64, high: u64, reader: &'a dyn ReadMemory) -> Result<Self, Error> {
        if low >= high {
            return Err(Error::BadStack);
        }
        Ok(Self { low, high, reader })
    }

    fn u64(&self, address: u64) -> Result<u64, Error> {
        let mut bytes = [0; 8];
        if address & 7 != 0
            || address < self.low
            || address.checked_add(8).is_none_or(|end| end > self.high)
            || !self.reader.read(address, &mut bytes)
        {
            return Err(Error::BadStack);
        }
        Ok(u64::from_le_bytes(bytes))
    }
}

pub fn control_pc(pc: u64, return_address: bool) -> u64 {
    if return_address {
        pc.saturating_sub(if cfg!(target_arch = "aarch64") { 4 } else { 1 })
    } else {
        pc
    }
}

pub fn virtual_unwind(
    cursor: &mut UnwindCursor,
    image: &Image<'_>,
    stack: &Stack<'_>,
) -> Result<UnwindFrame, Error> {
    #[cfg(target_arch = "x86_64")]
    let (arch, mask) = (EXCEPTION_ARCH_X64, 7);
    #[cfg(target_arch = "aarch64")]
    let (arch, mask) = (EXCEPTION_ARCH_ARM64, 15);
    let context = &mut cursor.context;
    if cursor.return_address > 1
        || cursor.reserved != 0
        || context.version != EXCEPTION_VERSION
        || context.size as usize != size_of::<ExceptionContext>()
        || context.architecture != arch
        || context.groups != CONTEXT_FULL
    {
        return Err(Error::InvalidContext);
    }
    let (pc, sp) = (context.pc(), context.sp());
    let control_pc = control_pc(pc, cursor.return_address != 0);
    if !(image.base..image.end).contains(&control_pc)
        || pc == 0
        || cfg!(target_arch = "aarch64") && pc & 3 != 0
    {
        return Err(Error::InvalidContext);
    }
    if !(stack.low..=stack.high).contains(&sp) || sp & mask != 0 {
        return Err(Error::BadStack);
    }
    let mut frame = UnwindFrame {
        image_base: image.base,
        control_pc,
        establisher_frame: sp,
        ..UnwindFrame::default()
    };
    let mut caller = context.registers;
    #[cfg(target_arch = "x86_64")]
    let (next_pc, next_sp, return_address) = {
        let caller = unsafe { &mut caller.x64 };
        let mut return_address = 1;
        x64::unwind(caller, image, stack, &mut frame, &mut return_address)?;
        if ((caller.rip as i64) << 16 >> 16) as u64 != caller.rip {
            return Err(Error::BadStack);
        }
        (caller.rip, caller.rsp, return_address)
    };
    #[cfg(target_arch = "aarch64")]
    let (next_pc, next_sp, return_address) = {
        let caller = unsafe { &mut caller.arm64 };
        arm64::unwind(caller, image, stack, &mut frame)?;
        if caller.pc & 3 != 0 || !matches!(caller.pc >> 56, 0 | 0xff) {
            return Err(Error::BadStack);
        }
        (caller.pc, caller.sp, 1)
    };
    if next_sp < sp
        || next_sp > stack.high
        || next_sp & mask != 0
        || (pc, sp) == (next_pc, next_sp)
        || !(stack.low..=stack.high).contains(&frame.establisher_frame)
    {
        return Err(Error::BadStack);
    }
    context.registers = caller;
    cursor.return_address = return_address;
    Ok(frame)
}
