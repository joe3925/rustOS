mod handlers;
mod syndrome;
mod wrapper;

use crate::platform::{ActivePlatform, PagingPlatform};
use crate::scheduling::state::{FpuState, State};
use kernel_abi::arch::INSTRUCTION_ALIGNMENT;
use user_types::exception::{
    Arm64Registers, CONTEXT_FULL, EXCEPTION_ARCH_ARM64, EXCEPTION_VERSION, ExceptionContext,
    ExceptionRegisters, Vector128,
};

pub(crate) use handlers::{dispatch_serror, dispatch_sync, handle_fiq};

const USER_PSTATE: u64 = 0xf000_0000;
const USER_FPCR: u64 = 0x07ff_bf07;
const USER_FPSR: u64 = 0xf800_009f;

unsafe extern "C" {
    #[link_name = "aarch64_return_to_user"]
    pub(crate) fn return_to_user(state: &State, fpu: &FpuState) -> !;
}

pub(crate) fn capture_context(state: &State, fpu: &FpuState) -> ExceptionContext {
    let arm64 = Arm64Registers {
        x: state.x,
        sp: state.sp,
        pc: state.elr,
        pstate: state.spsr & USER_PSTATE,
        q: fpu.q.map(|q| Vector128 { low: q as u64, high: (q >> 64) as u64 }),
        fpcr: fpu.fpcr & USER_FPCR,
        fpsr: fpu.fpsr & USER_FPSR,
    };
    ExceptionContext {
        version: EXCEPTION_VERSION,
        size: size_of::<ExceptionContext>() as u32,
        architecture: EXCEPTION_ARCH_ARM64,
        groups: CONTEXT_FULL,
        registers: ExceptionRegisters { arm64 },
    }
}

pub(crate) fn restore_context(
    context: &ExceptionContext,
    state: &mut State,
    fpu: &mut FpuState,
    tls: u64,
) -> bool {
    let layout = ActivePlatform::user_virtual_layout();
    let regs = unsafe { &context.registers.arm64 };
    if !(layout.start..layout.end).contains(&regs.pc)
        || !(layout.start..=layout.end).contains(&regs.sp)
        || !regs.pc.is_multiple_of(INSTRUCTION_ALIGNMENT)
        || !regs.sp.is_multiple_of(layout.stack_alignment)
        || regs.pstate & !USER_PSTATE != 0
        || regs.fpcr & !USER_FPCR != 0
        || regs.fpsr & !USER_FPSR != 0
    {
        return false;
    }

    state.x = regs.x;
    state.x[18] = tls;
    state.elr = regs.pc;
    state.sp = regs.sp;
    state.spsr = regs.pstate;
    fpu.q = regs.q.map(|q| (u128::from(q.high) << 64) | u128::from(q.low));
    fpu.fpcr = regs.fpcr;
    fpu.fpsr = regs.fpsr;
    true
}

pub(crate) fn enter_dispatch(state: &mut State, entry: u64, top: u64, id: u64, tls: u64) {
    *state = State::new();
    state.elr = entry;
    state.sp = top & !15;
    state.x[0] = id;
    state.x[18] = tls;
}

#[derive(Clone, Copy, Debug)]
#[repr(u64)]
pub(crate) enum Aarch64ExceptionOrigin {
    CurrentElSp0 = 0,
    CurrentElSpx = 1,
    LowerElAarch64 = 2,
    LowerElAarch32 = 3,
}

impl Aarch64ExceptionOrigin {
    pub(crate) fn from_raw(value: u64) -> Self {
        match value {
            0 => Self::CurrentElSp0,
            1 => Self::CurrentElSpx,
            2 => Self::LowerElAarch64,
            3 => Self::LowerElAarch32,
            _ => panic!("invalid AArch64 exception origin {value}"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub(crate) struct Aarch64ExceptionInfo {
    pub origin: Aarch64ExceptionOrigin,
    pub syndrome: u64,
    pub fault_address: u64,
}
