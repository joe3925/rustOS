use super::platform::X86Platform;
use super::scheduling::platform_impl::task_return_trampoline;
use super::scheduling::state::State;
use crate::platform::UnwindPlatform;
use core::arch::asm;
use core::mem::offset_of;
use user_types::exception::{
    CONTEXT_FULL, EXCEPTION_ARCH_X64, EXCEPTION_VERSION, ExceptionContext, ExceptionRegisters,
    X64Registers,
};

impl UnwindPlatform for X86Platform {
    const TASK_RETURN_TRAMPOLINE: extern "C" fn() -> ! = task_return_trampoline;

    #[inline(always)]
    fn begin_current_unwind() -> ExceptionContext {
        let mut registers = X64Registers::default();
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            asm!(
                "lea rax, [rip + 2f]",
                "mov [rcx + {rip}], rax",
                "mov [rcx + {rsp}], rsp",
                "mov [rcx + {rbx}], rbx",
                "mov [rcx + {rbp}], rbp",
                "mov [rcx + {rsi}], rsi",
                "mov [rcx + {rdi}], rdi",
                "mov [rcx + {r12}], r12",
                "mov [rcx + {r13}], r13",
                "mov [rcx + {r14}], r14",
                "mov [rcx + {r15}], r15",
                "2:",
                in("rcx") &mut registers,
                rip = const offset_of!(X64Registers, rip),
                rsp = const offset_of!(X64Registers, rsp),
                rbx = const offset_of!(X64Registers, rbx),
                rbp = const offset_of!(X64Registers, rbp),
                rsi = const offset_of!(X64Registers, rsi),
                rdi = const offset_of!(X64Registers, rdi),
                r12 = const offset_of!(X64Registers, r12),
                r13 = const offset_of!(X64Registers, r13),
                r14 = const offset_of!(X64Registers, r14),
                r15 = const offset_of!(X64Registers, r15),
                lateout("rax") _,
                options(nostack, preserves_flags),
            );
        }

        ExceptionContext {
            version: EXCEPTION_VERSION,
            size: size_of::<ExceptionContext>() as u32,
            architecture: EXCEPTION_ARCH_X64,
            groups: CONTEXT_FULL,
            registers: ExceptionRegisters { x64: registers },
        }
    }

    fn begin_unwind(state: &State) -> ExceptionContext {
        let registers = X64Registers {
            rip: state.rip,
            rsp: state.rsp,
            rbx: state.rbx,
            rbp: state.rbp,
            rdi: state.rdi,
            rsi: state.rsi,
            r12: state.r12,
            r13: state.r13,
            r14: state.r14,
            r15: state.r15,
            ..X64Registers::default()
        };

        ExceptionContext {
            version: EXCEPTION_VERSION,
            size: size_of::<ExceptionContext>() as u32,
            architecture: EXCEPTION_ARCH_X64,
            groups: CONTEXT_FULL,
            registers: ExceptionRegisters { x64: registers },
        }
    }
}
