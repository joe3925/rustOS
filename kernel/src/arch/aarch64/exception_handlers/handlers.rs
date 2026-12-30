use core::arch::asm;
use crate::panic_exception;
use crate::scheduling::state::State;
use crate::scheduling::task::{
    KernelStackFaultResolution, UserFault, raise_user_fatal, resolve_current_kernel_stack_fault,
    resolve_current_user_stack_fault,
};
use super::{Aarch64ExceptionInfo, Aarch64ExceptionOrigin};
use super::syndrome::*;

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
        let (reason, address) = match class {
            ESR_EL1_EC_DATA_ABORT_LOWER_EL if is_translation_fault(syndrome) => {
                match resolve_current_user_stack_fault(state, fault_address) {
                    Ok(()) => return,
                    Err(reason) => (reason, Some(fault_address)),
                }
            }
            ESR_EL1_EC_DATA_ABORT_LOWER_EL => ("data abort", Some(fault_address)),
            ESR_EL1_EC_INSTRUCTION_ABORT_LOWER_EL => ("instruction abort", Some(fault_address)),
            ESR_EL1_EC_BREAKPOINT_LOWER_EL | ESR_EL1_EC_BRK => ("breakpoint", None),
            ESR_EL1_EC_SOFTWARE_STEP_LOWER_EL => ("single step", None),
            ESR_EL1_EC_WATCHPOINT_LOWER_EL => ("watchpoint", Some(fault_address)),
            _ => ("synchronous exception", None),
        };
        let fault_info = UserFault {
            reason,
            instruction: state.elr,
            address,
            code: syndrome,
        };
        return raise_user_fatal(state, fault_info);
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
