use super::scheduling::platform_impl::new_task_context;
use super::scheduling::state::{FpuState, State, XSTATE_MASK};
use crate::platform::{ActivePlatform, PagingPlatform};
use core::arch::asm;
use core::mem::offset_of;
use core::ptr::{copy_nonoverlapping, from_mut, from_ref};
use kernel_types::arch::VirtAddr;
use user_types::exception::{
    CONTEXT_FULL, EXCEPTION_ARCH_X64, EXCEPTION_VERSION, ExceptionContext, ExceptionRegisters,
    X64FloatState, X64Registers,
};
use x86_64::registers::rflags::RFlags;

mod wrapper;

pub(crate) mod exception_handlers;

const FIXED_FLAGS: u64 = RFlags::INTERRUPT_FLAG.bits() | 2;
const USER_FLAGS: u64 = FIXED_FLAGS
    | RFlags::CARRY_FLAG.bits()
    | RFlags::PARITY_FLAG.bits()
    | RFlags::AUXILIARY_CARRY_FLAG.bits()
    | RFlags::ZERO_FLAG.bits()
    | RFlags::SIGN_FLAG.bits()
    | RFlags::TRAP_FLAG.bits()
    | RFlags::DIRECTION_FLAG.bits()
    | RFlags::OVERFLOW_FLAG.bits()
    | RFlags::RESUME_FLAG.bits()
    | RFlags::ALIGNMENT_CHECK.bits()
    | RFlags::ID.bits();

const _: () = {
    assert!(offset_of!(X64FloatState, mxcsr) == 24);
    assert!(offset_of!(X64FloatState, st) == 32);
    assert!(offset_of!(X64FloatState, xmm) == 160);
};

pub(crate) fn capture_context(state: &State, fpu: &FpuState) -> ExceptionContext {
    let mut fp = X64FloatState { control: 0x037f, ..X64FloatState::default() };
    unsafe {
        let src = from_ref(fpu).cast::<u8>();
        let dst = from_mut(&mut fp).cast::<u8>();
        let present = if XSTATE_MASK == 0 { 3 } else { src.add(512).cast::<u64>().read() };
        if present & 1 != 0 {
            copy_nonoverlapping(src, dst, 5);
            copy_nonoverlapping(src.add(6), dst.add(6), 18);
            for index in 0..8 {
                let offset = 32 + index * 16;
                copy_nonoverlapping(src.add(offset), dst.add(offset), 10);
            }
        }
        copy_nonoverlapping(src.add(24), dst.add(24), 8);
        if present & 2 != 0 {
            copy_nonoverlapping(src.add(160), dst.add(160), 256);
        }
    }
    fp.opcode &= 0x07ff;
    ExceptionContext {
        version: EXCEPTION_VERSION,
        size: size_of::<ExceptionContext>() as u32,
        architecture: EXCEPTION_ARCH_X64,
        groups: CONTEXT_FULL,
        registers: ExceptionRegisters {
            x64: X64Registers {
                rax: state.rax,
                rcx: state.rcx,
                rdx: state.rdx,
                rbx: state.rbx,
                rbp: state.rbp,
                rsi: state.rsi,
                rdi: state.rdi,
                r8: state.r8,
                r9: state.r9,
                r10: state.r10,
                r11: state.r11,
                r12: state.r12,
                r13: state.r13,
                r14: state.r14,
                r15: state.r15,
                rip: state.rip,
                rsp: state.rsp,
                rflags: (state.rflags & USER_FLAGS) | FIXED_FLAGS,
                fp,
                reserved: [0; 30],
            },
        },
    }
}

pub(crate) fn restore_context(
    context: &ExceptionContext,
    state: &mut State,
    fpu: &mut FpuState,
    _tls: u64,
) -> bool {
    let regs = unsafe { &context.registers.x64 };
    let layout = ActivePlatform::user_virtual_layout();
    let user = layout.start..layout.end;
    let area = from_mut(fpu).cast::<u8>();
    let mask = unsafe { area.add(28).cast::<u32>().read() };
    let mask = if mask == 0 { 0xffbf } else { mask & 0xffff };
    if !user.contains(&regs.rip)
        || !user.contains(&regs.rsp)
        || regs.rflags & !USER_FLAGS != 0
        || regs.reserved != [0; 30]
        || regs.fp.mxcsr & !mask != 0
        || regs.fp.reserved != 0
        || regs.fp.opcode & !0x07ff != 0
        || regs.fp.control & !0x1f7f != 0
        || regs.fp.st.iter().any(|value| value.high >> 16 != 0)
    {
        return false;
    }
    *state = State {
        rax: regs.rax,
        rcx: regs.rcx,
        rdx: regs.rdx,
        rbx: regs.rbx,
        rbp: regs.rbp,
        rsi: regs.rsi,
        rdi: regs.rdi,
        r8: regs.r8,
        r9: regs.r9,
        r10: regs.r10,
        r11: regs.r11,
        r12: regs.r12,
        r13: regs.r13,
        r14: regs.r14,
        r15: regs.r15,
        rip: regs.rip,
        cs: state.cs,
        rflags: regs.rflags | FIXED_FLAGS,
        rsp: regs.rsp,
        ss: state.ss,
    };
    unsafe {
        let mut fp = regs.fp;
        fp.mxcsr_mask = mask;
        fp.control |= 0x40;
        area.cast::<X64FloatState>().write(fp);
        if XSTATE_MASK != 0 {
            *area.add(512).cast::<u64>() |= 3;
        }
    }
    true
}

pub(crate) fn enter_dispatch(state: &mut State, entry: u64, top: u64, id: u64, _tls: u64) {
    *state = State {
        cs: state.cs,
        ss: state.ss,
        ..new_task_context(entry as usize, id as usize, VirtAddr::new(top))
    };
}

pub(crate) unsafe fn return_to_user(state: &State, fpu: &FpuState) -> ! {
    const { assert!(size_of::<State>() == 20 * size_of::<u64>()) };
    unsafe {
        asm!(
            "cld",
            "sub rsp, {size}",
            "mov rdi, rsp",
            "mov ecx, {words}",
            "rep movsq",
            ".if {mask}",
            "mov eax, {mask}",
            "xor edx, edx",
            "xrstor64 [r8]",
            ".else",
            "fxrstor64 [r8]",
            ".endif",
            "pop rax", "pop rcx", "pop rdx", "pop rbx",
            "pop rbp", "pop rsi", "pop rdi", "pop r8",
            "pop r9", "pop r10", "pop r11", "pop r12",
            "pop r13", "pop r14", "pop r15",
            "swapgs",
            "iretq",
            in("rsi") state,
            in("r8") fpu,
            size = const size_of::<State>(),
            words = const size_of::<State>() / size_of::<u64>(),
            mask = const XSTATE_MASK,
            options(noreturn)
        )
    }
}
