use crate::profiling::backtrace::{BacktraceStatus, StackBounds, UnwindStep};
use crate::util::boot_info;
use core::ptr::copy;
use kernel_types::arch::VirtAddr;
use kernel_types::memory::PeInfo;
use pe_unwind::{Error, Image, ReadMemory, Stack, control_pc, virtual_unwind};
use user_types::exception::UnwindCursor;

struct KernelMemory;

impl ReadMemory for KernelMemory {
    fn read(&self, address: u64, output: &mut [u8]) -> bool {
        unsafe { copy(address as *const u8, output.as_mut_ptr(), output.len()) };
        true
    }
}

#[derive(Clone, Copy)]
pub(crate) struct PeUnwindModule<'a>(Image<'a>);

impl<'a> PeUnwindModule<'a> {
    pub(crate) unsafe fn from_image(pe: &'a PeInfo) -> Option<Self> {
        Image::new(
            pe.loaded_image_base.as_u64(),
            u64::from(pe.size_of_image),
            pe.exception_rva,
            pe.exception_size,
            &KernelMemory,
        )
        .ok()
        .map(Self)
    }

    pub(crate) fn kernel() -> Option<Self> {
        let boot = boot_info();
        let pdata = boot
            .kernel_sections
            .as_slice()
            .iter()
            .find(|section| section.name == *b".pdata\0\0")?;
        Image::new(
            boot.kernel_image_base,
            boot.kernel_image_size,
            pdata.virtual_address,
            pdata.virtual_size,
            &KernelMemory,
        )
        .ok()
        .map(Self)
    }
}

pub(crate) fn unwind_next(
    cursor: &mut UnwindCursor,
    module: Option<PeUnwindModule>,
    bounds: StackBounds,
) -> UnwindStep {
    let ret = cursor.return_address != 0;
    let image = if let Some(module) = module {
        module.0
    } else {
        let pc = control_pc(cursor.context.pc(), ret);
        let Ok(leaf) = Image::new(pc, 1, 0, 0, &KernelMemory) else {
            return UnwindStep {
                pc: None,
                status: BacktraceStatus::UNKNOWN_FRAME,
            };
        };
        leaf
    };
    let frame = Stack::new(bounds.low.as_u64(), bounds.high.as_u64(), &KernelMemory)
        .and_then(|stack| virtual_unwind(cursor, &image, &stack));
    match frame {
        Ok(frame) => {
            let mut status = if frame.leaf != 0 {
                BacktraceStatus::NO_UNWIND_INFO | BacktraceStatus::LEAF_FALLBACK
            } else {
                BacktraceStatus::PE_UNWIND
            };
            if module.is_none() {
                status |= BacktraceStatus::UNKNOWN_FRAME;
            }
            let pc = cursor.context.pc();
            UnwindStep {
                pc: (pc != 0).then(|| VirtAddr::new(pc)),
                status,
            }
        }
        Err(error) => {
            let status = match error {
                Error::BadStack => BacktraceStatus::BAD_STACK_READ,
                Error::Unsupported => BacktraceStatus::UNSUPPORTED_OPERATION,
                Error::BadImage | Error::InvalidContext => BacktraceStatus::BAD_UNWIND_INFO,
            };
            UnwindStep { pc: None, status }
        }
    }
}
