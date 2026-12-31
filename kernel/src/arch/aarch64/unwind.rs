use super::platform::Aarch64Platform;
use super::scheduling::platform_impl::task_return_trampoline;
use super::scheduling::state::TaskContext;
use crate::platform::UnwindPlatform;
use core::arch::asm;
use core::mem::offset_of;
use user_types::exception::{
    Arm64Registers, CONTEXT_FULL, EXCEPTION_ARCH_ARM64, EXCEPTION_VERSION, ExceptionContext,
    ExceptionRegisters,
};

impl UnwindPlatform for Aarch64Platform {
    const TASK_RETURN_TRAMPOLINE: extern "C" fn() -> ! = task_return_trampoline;

    #[inline(always)]
    fn begin_current_unwind() -> ExceptionContext {
        let mut registers = Arm64Registers::default();
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            asm!(
                "adr x16, 2f",
                "str x16, [x17, {pc}]",
                "mov x16, sp",
                "str x16, [x17, {sp}]",
                "str x19, [x17, {x19}]",
                "str x20, [x17, {x20}]",
                "str x21, [x17, {x21}]",
                "str x22, [x17, {x22}]",
                "str x23, [x17, {x23}]",
                "str x24, [x17, {x24}]",
                "str x25, [x17, {x25}]",
                "str x26, [x17, {x26}]",
                "str x27, [x17, {x27}]",
                "str x28, [x17, {x28}]",
                "str x29, [x17, {fp}]",
                "str x30, [x17, {lr}]",
                "2:",
                in("x17") &mut registers,
                pc = const offset_of!(Arm64Registers, pc),
                sp = const offset_of!(Arm64Registers, sp),
                x19 = const offset_of!(Arm64Registers, x) + 19 * 8,
                x20 = const offset_of!(Arm64Registers, x) + 20 * 8,
                x21 = const offset_of!(Arm64Registers, x) + 21 * 8,
                x22 = const offset_of!(Arm64Registers, x) + 22 * 8,
                x23 = const offset_of!(Arm64Registers, x) + 23 * 8,
                x24 = const offset_of!(Arm64Registers, x) + 24 * 8,
                x25 = const offset_of!(Arm64Registers, x) + 25 * 8,
                x26 = const offset_of!(Arm64Registers, x) + 26 * 8,
                x27 = const offset_of!(Arm64Registers, x) + 27 * 8,
                x28 = const offset_of!(Arm64Registers, x) + 28 * 8,
                fp = const offset_of!(Arm64Registers, x) + 29 * 8,
                lr = const offset_of!(Arm64Registers, x) + 30 * 8,
                lateout("x16") _,
                options(nostack, preserves_flags),
            );
        }

        ExceptionContext {
            version: EXCEPTION_VERSION,
            size: size_of::<ExceptionContext>() as u32,
            architecture: EXCEPTION_ARCH_ARM64,
            groups: CONTEXT_FULL,
            registers: ExceptionRegisters { arm64: registers },
        }
    }

    fn begin_unwind(state: &TaskContext) -> ExceptionContext {
        let registers = Arm64Registers {
            x: state.x,
            sp: state.sp,
            pc: state.elr,
            pstate: state.spsr,
            ..Arm64Registers::default()
        };

        ExceptionContext {
            version: EXCEPTION_VERSION,
            size: size_of::<ExceptionContext>() as u32,
            architecture: EXCEPTION_ARCH_ARM64,
            groups: CONTEXT_FULL,
            registers: ExceptionRegisters { arm64: registers },
        }
    }
}
