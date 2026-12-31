use super::syndrome::*;
use super::{Aarch64ExceptionInfo, Aarch64ExceptionOrigin};
use crate::panic_exception;
use crate::scheduling::state::State;
use crate::scheduling::task::{
    KernelStackFaultResolution, deliver_user_exception, resolve_current_kernel_stack_fault,
    resolve_current_user_stack_fault,
};
use core::arch::asm;
use user_types::exception::{
    ACCESS_EXECUTE, ACCESS_READ, ACCESS_WRITE, EXCEPTION_ACCESS_VIOLATION, EXCEPTION_BREAKPOINT,
    EXCEPTION_DATATYPE_MISALIGNMENT, EXCEPTION_FLT_DENORMAL_OPERAND, EXCEPTION_FLT_DIVIDE_BY_ZERO,
    EXCEPTION_FLT_INEXACT_RESULT, EXCEPTION_FLT_INVALID_OPERATION, EXCEPTION_FLT_OVERFLOW,
    EXCEPTION_FLT_UNDERFLOW, EXCEPTION_ILLEGAL_INSTRUCTION, EXCEPTION_NONCONTINUABLE,
    EXCEPTION_PRIV_INSTRUCTION, EXCEPTION_SINGLE_STEP, ExceptionRecord,
};

pub(crate) fn dispatch_sync(state: &mut State, origin: Aarch64ExceptionOrigin) {
    let syndrome: u64;
    let fault_address: u64;

    unsafe {
        asm!(
            "mrs {value}, esr_el1",
            value = out(reg) syndrome,
            options(nomem, nostack, preserves_flags)
        );
        asm!(
            "mrs {value}, far_el1",
            value = out(reg) fault_address,
            options(nomem, nostack, preserves_flags)
        );
    }

    let info = Aarch64ExceptionInfo {
        origin,
        syndrome,
        fault_address,
    };

    let class = exception_class(syndrome);
    if matches!(origin, Aarch64ExceptionOrigin::LowerElAarch64 | Aarch64ExceptionOrigin::LowerElAarch32) {
        let pc = state.elr;
        let mut record = match class {
            ESR_EL1_EC_DATA_ABORT_LOWER_EL | ESR_EL1_EC_INSTRUCTION_ABORT_LOWER_EL => {
                let access = if class == ESR_EL1_EC_INSTRUCTION_ABORT_LOWER_EL {
                    ACCESS_EXECUTE
                } else if syndrome & ESR_EL1_ISS_WNR != 0 {
                    ACCESS_WRITE
                } else {
                    ACCESS_READ
                };
                if syndrome & ESR_EL1_ISS_FNV != 0 {
                    ExceptionRecord::new(EXCEPTION_ACCESS_VIOLATION, pc)
                } else {
                    let mut record = ExceptionRecord::access_violation(pc, fault_address, access);
                    if class == ESR_EL1_EC_DATA_ABORT_LOWER_EL {
                        if is_translation_fault(syndrome) {
                            record.code = match resolve_current_user_stack_fault(state, fault_address) {
                                Ok(()) => return,
                                Err(code) => code,
                            };
                        } else if syndrome & ESR_EL1_ISS_DFSC_MASK == ESR_EL1_DFSC_ALIGNMENT {
                            record.code = EXCEPTION_DATATYPE_MISALIGNMENT;
                        }
                    }
                    record
                }
            }
            ESR_EL1_EC_BRK => {
                state.elr = pc.wrapping_add(4);
                ExceptionRecord::new(EXCEPTION_BREAKPOINT, pc)
            }
            ESR_EL1_EC_BREAKPOINT_LOWER_EL => ExceptionRecord::new(EXCEPTION_BREAKPOINT, pc),
            ESR_EL1_EC_SOFTWARE_STEP_LOWER_EL => ExceptionRecord::new(EXCEPTION_SINGLE_STEP, pc),
            ESR_EL1_EC_WATCHPOINT_LOWER_EL => {
                let mut record = ExceptionRecord::new(EXCEPTION_SINGLE_STEP, pc);
                if syndrome & ESR_EL1_ISS_FNV == 0 {
                    record.parameter_count = 2;
                    record.parameters[0] = if syndrome & ESR_EL1_ISS_WNR != 0 { ACCESS_WRITE } else { ACCESS_READ };
                    record.parameters[1] = fault_address;
                }
                record
            }
            ESR_EL1_EC_PC_ALIGNMENT | ESR_EL1_EC_SP_ALIGNMENT => {
                ExceptionRecord::new(EXCEPTION_DATATYPE_MISALIGNMENT, pc)
            }
            ESR_EL1_EC_FP_EXCEPTION => {
                let code = if syndrome & ESR_EL1_ISS_TFV == 0 || syndrome & 1 != 0 {
                    EXCEPTION_FLT_INVALID_OPERATION
                } else if syndrome & 2 != 0 {
                    EXCEPTION_FLT_DIVIDE_BY_ZERO
                } else if syndrome & 4 != 0 {
                    EXCEPTION_FLT_OVERFLOW
                } else if syndrome & 8 != 0 {
                    EXCEPTION_FLT_UNDERFLOW
                } else if syndrome & 16 != 0 {
                    EXCEPTION_FLT_INEXACT_RESULT
                } else if syndrome & 128 != 0 {
                    EXCEPTION_FLT_DENORMAL_OPERAND
                } else {
                    EXCEPTION_FLT_INVALID_OPERATION
                };
                ExceptionRecord::new(code, pc)
            }
            ESR_EL1_EC_WFI_WFE | ESR_EL1_EC_SYSTEM_REGISTER => {
                ExceptionRecord::new(EXCEPTION_PRIV_INSTRUCTION, pc)
            }
            _ => ExceptionRecord::new(EXCEPTION_ILLEGAL_INSTRUCTION, pc),
        };
        if matches!(origin, Aarch64ExceptionOrigin::LowerElAarch32) {
            record.flags |= EXCEPTION_NONCONTINUABLE;
        }
        return deliver_user_exception(state, record, class, syndrome);
    }

    match class {
        ESR_EL1_EC_DATA_ABORT_CURRENT_EL | ESR_EL1_EC_DATA_ABORT_LOWER_EL => {
            data_abort(state, info)
        }
        ESR_EL1_EC_INSTRUCTION_ABORT_CURRENT_EL | ESR_EL1_EC_INSTRUCTION_ABORT_LOWER_EL => {
            instruction_abort(state, info)
        }
        ESR_EL1_EC_BREAKPOINT_CURRENT_EL
        | ESR_EL1_EC_BREAKPOINT_LOWER_EL
        | ESR_EL1_EC_SOFTWARE_STEP_CURRENT_EL
        | ESR_EL1_EC_SOFTWARE_STEP_LOWER_EL
        | ESR_EL1_EC_WATCHPOINT_CURRENT_EL
        | ESR_EL1_EC_WATCHPOINT_LOWER_EL
        | ESR_EL1_EC_BRK => debug_exception(state, info),
        _ => unhandled_synchronous_exception(state, info),
    }
}

pub(crate) fn handle_fiq(state: &mut State, origin: Aarch64ExceptionOrigin) -> ! {
    panic_exception!(
        state,
        "AArch64 FIQ origin={origin:?} ELR={:#018x}",
        state.elr
    )
}

pub(crate) fn dispatch_serror(state: &mut State, origin: Aarch64ExceptionOrigin) -> ! {
    let syndrome: u64;

    unsafe {
        asm!(
            "mrs {value}, esr_el1",
            value = out(reg) syndrome,
            options(nomem, nostack, preserves_flags)
        );
    }

    panic_exception!(
        state,
        "AArch64 SError origin={origin:?} ESR={syndrome:#018x} ELR={:#018x}",
        state.elr
    )
}

#[kernel_macros::exception_handler]
pub(crate) fn data_abort(state: &mut State, info: Aarch64ExceptionInfo) {
    if matches!(info.origin, Aarch64ExceptionOrigin::CurrentElSp0)
        && is_translation_fault(info.syndrome)
    {
        match resolve_current_kernel_stack_fault(info.fault_address, state.sp) {
            KernelStackFaultResolution::Grown => return,
            KernelStackFaultResolution::Overflow => {
                panic_exception!(
                    state,
                    "AArch64 KERNEL STACK OVERFLOW ESR={:#018x} FAR={:#018x} ELR={:#018x}",
                    info.syndrome,
                    info.fault_address,
                    state.elr
                )
            }
            KernelStackFaultResolution::GrowthFailed(error) => {
                panic_exception!(
                    state,
                    "AArch64 KERNEL STACK GROWTH FAILED ESR={:#018x} FAR={:#018x} ELR={:#018x} error={error:?}",
                    info.syndrome,
                    info.fault_address,
                    state.elr
                )
            }
            KernelStackFaultResolution::NotStack => {}
        }
    }

    panic_exception!(
        state,
        "AArch64 DATA ABORT origin={:?} ESR={:#018x} FAR={:#018x} ELR={:#018x}",
        info.origin,
        info.syndrome,
        info.fault_address,
        state.elr
    )
}

#[kernel_macros::exception_handler]
pub(crate) fn instruction_abort(state: &mut State, info: Aarch64ExceptionInfo) -> ! {
    panic_exception!(
        state,
        "AArch64 INSTRUCTION ABORT origin={:?} ESR={:#018x} FAR={:#018x} ELR={:#018x}",
        info.origin,
        info.syndrome,
        info.fault_address,
        state.elr
    )
}

#[kernel_macros::exception_handler]
pub(crate) fn debug_exception(state: &mut State, info: Aarch64ExceptionInfo) -> ! {
    panic_exception!(
        state,
        "AArch64 DEBUG EXCEPTION origin={:?} ESR={:#018x} FAR={:#018x} ELR={:#018x}",
        info.origin,
        info.syndrome,
        info.fault_address,
        state.elr
    )
}

#[kernel_macros::exception_handler]
pub(crate) fn unhandled_synchronous_exception(state: &mut State, info: Aarch64ExceptionInfo) -> ! {
    panic_exception!(
        state,
        "AArch64 SYNCHRONOUS EXCEPTION origin={:?} ESR={:#018x} FAR={:#018x} ELR={:#018x}",
        info.origin,
        info.syndrome,
        info.fault_address,
        state.elr
    )
}
