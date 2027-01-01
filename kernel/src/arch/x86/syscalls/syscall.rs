use core::arch::naked_asm;
use core::mem::size_of;
use crate::structs::per_cpu::{
    PERCPU_EXCEPTION_STACK_TOP_OFF, PERCPU_SYSCALL_USER_RSP_OFF, PERCPU_SYSCALL_USER_STACK_OFF,
};
use crate::syscalls::dispatch;
use super::super::cpu::platform_cpu_id;
use super::super::gdt::PER_CPU_GDT;
use super::super::interrupts::entry::{FPU_ALIGNMENT, FPU_STATE_OFFSET};
use super::super::scheduling::state::{FpuState, XSTATE_MASK};
use crate::{x86_stack_fpu_restore, x86_stack_fpu_save};
use user_types::syscall::{
    IO_ARGUMENT_COUNT, SYS_COMPLETION_WAIT_REGISTERS, SYS_IO_SUBMIT_VOLATILE_FPU, SYS_IO_VOLATILE_FPU,
};
use x86_64::VirtAddr;
use x86_64::registers::control::{Efer, EferFlags};
use x86_64::registers::model_specific::{LStar, SFMask, Star};
use x86_64::registers::rflags::RFlags;

pub fn syscall_init() {
    let gdt = PER_CPU_GDT.lock();
    unsafe { Efer::update(|e| e.set(EferFlags::SYSTEM_CALL_EXTENSIONS, true)) };
    SFMask::write(
        RFlags::INTERRUPT_FLAG | RFlags::DIRECTION_FLAG | RFlags::TRAP_FLAG
            | RFlags::ALIGNMENT_CHECK | RFlags::NESTED_TASK,
    );
    LStar::write(VirtAddr::new(syscall_entry as *const () as u64));
    let id = platform_cpu_id() as usize;
    let selectors = unsafe { gdt.selectors_per_cpu.get_by_id(id) };
    let kernel_cs = selectors.kernel_code_selector;
    let kernel_ss = selectors.kernel_data_selector;
    let user_cs = selectors.user_code_selector;
    let user_ss = selectors.user_data_selector;

    Star::write(user_cs, user_ss, kernel_cs, kernel_ss).expect("Bad STAR segment selectors");
}

const _: () = assert!(IO_ARGUMENT_COUNT == 7);

#[unsafe(naked)]
pub unsafe extern "C" fn syscall_entry() -> ! {
    naked_asm!(
        "swapgs",
        "mov qword ptr gs:[{user_rsp}], rsp",
        "mov rsp, qword ptr gs:[{stack_top}]",
        "push qword ptr gs:[{user_rsp}]",
        "push rbx",
        "push rcx",
        "mov rcx, qword ptr gs:[{user_stack}]",
        "push r11",
        "push r14",
        "push r13",
        "push r12",
        "push r9",
        "push r8",
        "push rdx",
        "push r10",
        "mov rbx, rsp",
        "mov r8, rcx",
        "mov rcx, rax",
        "mov rdx, {volatile_call}",
        "cmp rcx, rdx",
        "je 4f",
        "mov rdx, {volatile_wait}",
        "cmp rcx, rdx",
        "jne 2f",
        "4:",
        "btr rcx, {volatile_bit}",
        ".if {xstate_mask} == 7",
        "sub rsp, 40",
        "vstmxcsr [rsp + 32]",
        "vzeroupper",
        "mov rdx, rbx",
        "xor r9d, r9d",
        "call {handler}",
        "vxorps xmm0, xmm0, xmm0",
        "vxorps xmm1, xmm1, xmm1",
        "vxorps xmm2, xmm2, xmm2",
        "vxorps xmm3, xmm3, xmm3",
        "vxorps xmm4, xmm4, xmm4",
        "vxorps xmm5, xmm5, xmm5",
        "vzeroupper",
        "vldmxcsr [rsp + 32]",
        "mov rsp, rbx",
        ".else",
        "jmp 2f",
        ".endif",
        "3:",
        "pop  r10",
        "pop  rdx",
        "pop  r8",
        "pop  r9",
        "pop  r12",
        "pop  r13",
        "pop  r14",
        "pop  r11",
        "pop  rcx",
        "pop  rbx",
        "pop  rsp",
        "swapgs",
        "sysretq",
        "2:",
        x86_stack_fpu_save!(),
        "mov rdx, rbx",
        "lea r9, [rsp + {fpu_state_offset}]",
        "call {handler}",
        "mov r8, rax",
        x86_stack_fpu_restore!(),
        "mov rax, r8",
        "jmp 3b",

        user_stack = const PERCPU_SYSCALL_USER_STACK_OFF,

        user_rsp = const PERCPU_SYSCALL_USER_RSP_OFF,
        stack_top = const PERCPU_EXCEPTION_STACK_TOP_OFF,

        entry_frame_size = const FPU_STATE_OFFSET
            + size_of::<FpuState>(),
        fpu_state_offset = const FPU_STATE_OFFSET,
        fpu_alignment = const FPU_ALIGNMENT,
        xstate_mask = const XSTATE_MASK,
        volatile_call = const SYS_IO_SUBMIT_VOLATILE_FPU,
        volatile_wait = const SYS_IO_VOLATILE_FPU | SYS_COMPLETION_WAIT_REGISTERS,
        volatile_bit = const SYS_IO_VOLATILE_FPU.trailing_zeros(),
        handler = sym dispatch,
    );
}
