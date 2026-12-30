use alloc::fmt::{Display, Formatter, Result};
use core::hint::black_box;
use core::sync::atomic::Ordering;
use crate::panic_exception;
use crate::scheduling::state::State;
use crate::scheduling::task::{
    KernelStackFaultResolution, UserFault, raise_user_fatal, resolve_current_kernel_stack_fault,
    resolve_current_user_stack_fault,
};
use crate::util::PANIC_ACTIVE;
use super::super::memory::paging::tables::kernel_cr3;
use x86_64::registers::control::{Cr2, Cr3};
use x86_64::structures::idt::{InterruptStackFrame, PageFaultErrorCode};

fn user_exception(state: &mut State, reason: &'static str, code: u64) -> bool {
    if state.cs & 3 != 3 {
        return false;
    }
    let fault = UserFault {
        reason,
        instruction: state.rip,
        address: None,
        code,
    };
    raise_user_fatal(state, fault);
    true
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn divide_by_zero_fault(stack_frame: &mut State) {
    if user_exception(stack_frame, "divide by zero", 0) {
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
    if user_exception(stack_frame, "debug exception", 0) {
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
    if user_exception(stack_frame, "breakpoint", 0) {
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
    if user_exception(stack_frame, "integer overflow", 0) {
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
    if user_exception(stack_frame, "bound range exceeded", 0) {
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
    if user_exception(stack_frame, "illegal instruction", 0) {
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
    if user_exception(stack_frame, "device not available", 0) {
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
pub(crate) fn invalid_tss_exception(stack_frame: &mut State, _error_code: u64) {
    panic_exception!(
        stack_frame,
        "EXCEPTION: INVALID TSS\n{:#?}",
        stack_frame.into_interrupt_stack_frame()
    );
}

#[kernel_macros::exception_handler]
#[unsafe(no_mangle)]
pub(crate) fn segment_not_present_exception(stack_frame: &mut State, error_code: u64) {
    if user_exception(stack_frame, "segment not present", error_code) {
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
    if user_exception(stack_frame, "stack segment fault", error_code) {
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
    if user_exception(stack_frame, "general protection fault", error_code) {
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

    let is_protection = error_code.contains(PageFaultErrorCode::PROTECTION_VIOLATION);
    let is_user = error_code.contains(PageFaultErrorCode::USER_MODE);
    if stack_frame.cs & 3 == 3 && is_user && !error_code.contains(PageFaultErrorCode::MALFORMED_TABLE) {
        let reason = if error_code.contains(PageFaultErrorCode::INSTRUCTION_FETCH) {
            "instruction access violation"
        } else if is_protection {
            "data access violation"
        } else {
            match resolve_current_user_stack_fault(stack_frame, fault) {
                Ok(()) => return,
                Err(reason) => reason,
            }
        };
        let fault_info = UserFault {
            reason,
            instruction: stack_frame.rip,
            address: Some(fault),
            code: error_code.bits(),
        };
        return raise_user_fatal(stack_frame, fault_info);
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
    if user_exception(stack_frame, "x87 floating point exception", 0) {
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
    if user_exception(stack_frame, "alignment fault", error_code) {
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
    if user_exception(stack_frame, "SIMD floating point exception", 0) {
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
