use alloc::fmt::{Display, Formatter, Result};
use core::hint::black_box;
use core::sync::atomic::Ordering;
use crate::panic_exception;
use crate::platform::{ActivePlatform, PagingPlatform};
use crate::scheduling::state::State;
use crate::scheduling::task::{
    KernelStackFaultResolution, deliver_user_exception, resolve_current_kernel_stack_fault,
    resolve_current_user_stack_fault,
};
use crate::util::PANIC_ACTIVE;
use super::super::cpu::current_percpu;
use super::super::memory::paging::tables::kernel_cr3;
use super::super::memory::user_copy::{leeward_user_copy_access, leeward_user_copy_finish};
use user_types::exception::{
    ACCESS_EXECUTE, ACCESS_READ, ACCESS_WRITE, EXCEPTION_ACCESS_VIOLATION,
    EXCEPTION_ARRAY_BOUNDS_EXCEEDED, EXCEPTION_BREAKPOINT, EXCEPTION_DATATYPE_MISALIGNMENT,
    EXCEPTION_FLT_DENORMAL_OPERAND, EXCEPTION_FLT_DIVIDE_BY_ZERO, EXCEPTION_FLT_INEXACT_RESULT,
    EXCEPTION_FLT_INVALID_OPERATION, EXCEPTION_FLT_OVERFLOW, EXCEPTION_FLT_STACK_CHECK,
    EXCEPTION_FLT_UNDERFLOW, EXCEPTION_ILLEGAL_INSTRUCTION, EXCEPTION_INT_DIVIDE_BY_ZERO,
    EXCEPTION_INT_OVERFLOW, EXCEPTION_PRIV_INSTRUCTION, EXCEPTION_SINGLE_STEP, ExceptionRecord,
};
use x86_64::registers::control::{Cr2, Cr3};
use x86_64::structures::idt::PageFaultErrorCode;

fn user_exception(state: &mut State, code: u32, vector: u64, error: u64) -> bool {
    if state.cs & 3 != 3 {
        return false;
    }
    let instruction = state.rip.saturating_sub(u64::from(code == EXCEPTION_BREAKPOINT));
    deliver_user_exception(state, ExceptionRecord::new(code, instruction), vector, error);
    true
}

fn user_float_exception(state: &mut State, vector: u64) -> bool {
    if state.cs & 3 != 3 {
        return false;
    }
    let area = current_percpu().active_exception_fpu.load(Ordering::Relaxed) as *const u8;
    if area.is_null() {
        return user_exception(state, EXCEPTION_FLT_INVALID_OPERATION, vector, 0);
    }
    let (status, control) = unsafe {
        if vector == 19 {
            let mxcsr = area.add(24).cast::<u32>().read();
            (mxcsr, mxcsr >> 7)
        } else {
            (u32::from(area.add(2).cast::<u16>().read()), u32::from(area.cast::<u16>().read()))
        }
    };
    let code = match (status & !control & 0x3f).trailing_zeros() {
        0 if vector == 16 && status & 0x40 != 0 => EXCEPTION_FLT_STACK_CHECK,
        1 => EXCEPTION_FLT_DENORMAL_OPERAND,
        2 => EXCEPTION_FLT_DIVIDE_BY_ZERO,
        3 => EXCEPTION_FLT_OVERFLOW,
        4 => EXCEPTION_FLT_UNDERFLOW,
        5 => EXCEPTION_FLT_INEXACT_RESULT,
        _ => EXCEPTION_FLT_INVALID_OPERATION,
    };
    user_exception(state, code, vector, 0)
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn divide_by_zero_fault(stack_frame: &mut State) {
    if user_exception(stack_frame, EXCEPTION_INT_DIVIDE_BY_ZERO, 0, 0) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: DIVIDE BY ZERO\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn debug_exception(stack_frame: &mut State) {
    if user_exception(stack_frame, EXCEPTION_SINGLE_STEP, 1, 0) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: DEBUG\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn non_maskable_interrupt(stack_frame: &mut State) {
    if PANIC_ACTIVE.load(Ordering::Acquire) {
        panic!("CPU stopped for panic");
    }
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn breakpoint_exception(stack_frame: &mut State) {
    if user_exception(stack_frame, EXCEPTION_BREAKPOINT, 3, 0) {
        return;
    }
    if cfg!(debug_assertions) {
        black_box(0);
    } else {
        panic_exception!(
            stack_frame,
            "EXCEPTION: BREAKPOINT\n {:#?}",
            stack_frame.into_interrupt_stack_frame()
        );
    }
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn overflow_exception(stack_frame: &mut State) {
    if user_exception(stack_frame, EXCEPTION_INT_OVERFLOW, 4, 0) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: OVERFLOW\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn bound_range_exceeded_exception(stack_frame: &mut State) {
    if user_exception(stack_frame, EXCEPTION_ARRAY_BOUNDS_EXCEEDED, 5, 0) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: BOUND RANGE EXCEEDED\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn invalid_opcode_exception(stack_frame: &mut State) {
    if user_exception(stack_frame, EXCEPTION_ILLEGAL_INSTRUCTION, 6, 0) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: INVALID OPCODE\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn device_not_available_exception(stack_frame: &mut State) {
    if user_exception(stack_frame, EXCEPTION_ILLEGAL_INSTRUCTION, 7, 0) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: DEVICE NOT AVAILABLE\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn double_fault(stack_frame: &mut State, _error_code: u64) -> ! {
    panic_exception!(
        stack_frame,
        "EXCEPTION: DOUBLE FAULT\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn invalid_tss_exception(stack_frame: &mut State, error_code: u64) {
    if user_exception(stack_frame, EXCEPTION_ACCESS_VIOLATION, 10, error_code) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: INVALID TSS\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn segment_not_present_exception(stack_frame: &mut State, error_code: u64) {
    if user_exception(stack_frame, EXCEPTION_ACCESS_VIOLATION, 11, error_code) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: SEGMENT NOT PRESENT\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn stack_segment_fault(stack_frame: &mut State, error_code: u64) {
    if user_exception(stack_frame, EXCEPTION_ACCESS_VIOLATION, 12, error_code) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: STACK SEGMENT FAULT\n{:#?}",
        stack_frame
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn general_protection_fault(stack_frame: &mut State, error_code: u64) {
    if user_exception(stack_frame, EXCEPTION_ACCESS_VIOLATION, 13, error_code) {
        return;
    }
    let decoded = decode_gpf_error_code(error_code);
    panic_exception!(
        stack_frame,
        "EXCEPTION: GENERAL PROTECTION FAULT\nerror_code=0x{:X}\n{}\n{:#?}",
        error_code,
        decoded,
        stack_frame.into_interrupt_stack_frame(),
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn page_fault(stack_frame: &mut State, error_code: PageFaultErrorCode) {
    let fault = Cr2::read_raw();
    if stack_frame.cs & 3 == 0
        && stack_frame.rip == (&raw const leeward_user_copy_access) as u64
        && error_code.bits() & !(PageFaultErrorCode::PROTECTION_VIOLATION | PageFaultErrorCode::CAUSED_BY_WRITE).bits() == 0
    {
        let layout = ActivePlatform::user_virtual_layout();
        let operand = if error_code.contains(PageFaultErrorCode::CAUSED_BY_WRITE) {
            stack_frame.rdi
        } else {
            stack_frame.rsi
        };
        if operand >= layout.start && operand <= fault && fault < layout.end && fault - operand < stack_frame.rcx {
            stack_frame.rip = (&raw const leeward_user_copy_finish) as u64;
            return;
        }
    }

    let is_protection = error_code.contains(PageFaultErrorCode::PROTECTION_VIOLATION);
    let is_user = error_code.contains(PageFaultErrorCode::USER_MODE);
    if stack_frame.cs & 3 == 3 && is_user && !error_code.contains(PageFaultErrorCode::MALFORMED_TABLE) {
        let access = if error_code.contains(PageFaultErrorCode::INSTRUCTION_FETCH) {
            ACCESS_EXECUTE
        } else if error_code.contains(PageFaultErrorCode::CAUSED_BY_WRITE) {
            ACCESS_WRITE
        } else {
            ACCESS_READ
        };
        let mut record = ExceptionRecord::access_violation(stack_frame.rip, fault, access);
        if !is_protection && access != ACCESS_EXECUTE {
            match resolve_current_user_stack_fault(stack_frame, fault) {
                Ok(()) => return,
                Err(code) => record.code = code,
            }
        }
        return deliver_user_exception(stack_frame, record, 14, error_code.bits());
    }
    if !is_protection && !is_user && stack_frame.cs & 3 == 0 {
        match resolve_current_kernel_stack_fault(fault, stack_frame.rsp) {
            KernelStackFaultResolution::Grown => return,
            KernelStackFaultResolution::Overflow => {
                unsafe { Cr3::write(kernel_cr3(), Cr3::read().1) };
                panic_exception!(
                    stack_frame,
                    "KERNEL STACK OVERFLOW\nerror_code={:?}\ncr2={:#x}\n{:#?}",
                    error_code,
                    fault,
                    *stack_frame
                );
            }
            KernelStackFaultResolution::GrowthFailed(error) => {
                unsafe { Cr3::write(kernel_cr3(), Cr3::read().1) };
                panic_exception!(
                    stack_frame,
                    "KERNEL STACK GROWTH FAILED\nerror_code={:?}\ncr2={:#x}\nerror={:?}\n{:#?}",
                    error_code,
                    fault,
                    error,
                    *stack_frame
                );
            }
            KernelStackFaultResolution::NotStack => {}
        }
    }

    unsafe { Cr3::write(kernel_cr3(), Cr3::read().1) };

    panic_exception!(
        stack_frame,
        "EXCEPTION: PAGE FAULT\nerror_code={:?}\ncr2={:#x}\n{:#?}",
        error_code,
        fault,
        stack_frame
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn x87_floating_point_exception(stack_frame: &mut State) {
    if user_float_exception(stack_frame, 16) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: x87 FLOATING POINT\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn alignment_check_exception(stack_frame: &mut State, error_code: u64) {
    if user_exception(stack_frame, EXCEPTION_DATATYPE_MISALIGNMENT, 17, error_code) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: ALIGNMENT CHECK\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn machine_check_exception(stack_frame: &mut State) -> ! {
    panic_exception!(
        stack_frame,
        "EXCEPTION: MACHINE CHECK\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn simd_floating_point_exception(stack_frame: &mut State) {
    if user_float_exception(stack_frame, 19) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: SIMD FLOATING POINT\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn virtualization_exception(stack_frame: &mut State) {
    if user_exception(stack_frame, EXCEPTION_PRIV_INSTRUCTION, 20, 0) {
        return;
    }
    panic_exception!(
        stack_frame,
        "EXCEPTION: VIRTUALIZATION\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}
#[derive(Clone, Copy)]
struct DecodedGpfErrorCode {
    source_bits: u64,
    table_indicator: u64,
    index: u64,
}

impl Display for DecodedGpfErrorCode {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        let source = match self.source_bits {
            0 => "GDT",
            1 => "IDT",
            2 => "LDT",
            _ => "Reserved",
        };

        let table = if self.table_indicator == 0 {
            "GDT"
        } else {
            "LDT"
        };

        write!(
            f,
            "Decoded GPF error code:\nsource={}\ntable={}\nsegment_selector_index={}",
            source, table, self.index
        )
    }
}

fn decode_gpf_error_code(error_code: u64) -> DecodedGpfErrorCode {
    DecodedGpfErrorCode {
        source_bits: error_code & 0b111,
        table_indicator: (error_code >> 3) & 1,
        index: (error_code >> 4) & 0x1FFF,
    }
}
