use core::arch::naked_asm;
use core::mem::size_of;
use crate::structs::per_cpu::{PERCPU_EXCEPTION_STACK_TOP_OFF, PERCPU_SYSCALL_USER_RSP_OFF};
use crate::syscalls::dispatch;
use super::super::cpu::platform_cpu_id;
use super::super::gdt::PER_CPU_GDT;
use super::super::interrupts::entry::{FPU_ALIGNMENT, FPU_STATE_OFFSET};
use super::super::scheduling::state::{FpuState, XSTATE_MASK};
use crate::{x86_stack_fpu_restore, x86_stack_fpu_save};
use x86_64::VirtAddr;
use x86_64::registers::control::{Efer, EferFlags};
use x86_64::registers::model_specific::{LStar, SFMask, Star};
use x86_64::registers::rflags::RFlags;

pub fn syscall_init() {
    let gdt = PER_CPU_GDT.lock();
    unsafe { Efer::update(|e| e.set(EferFlags::SYSTEM_CALL_EXTENSIONS, true)) };
    SFMask::write(RFlags::INTERRUPT_FLAG | RFlags::DIRECTION_FLAG | RFlags::TRAP_FLAG | RFlags::ALIGNMENT_CHECK);
    LStar::write(VirtAddr::new(syscall_entry as *const () as u64));
    let id = platform_cpu_id() as usize;
    let selectors = unsafe { gdt.selectors_per_cpu.get_by_id(id) };
    let kernel_cs = selectors.kernel_code_selector;
    let kernel_ss = selectors.kernel_data_selector;
    let user_cs = selectors.user_code_selector;
    let user_ss = selectors.user_data_selector;

    Star::write(user_cs, user_ss, kernel_cs, kernel_ss).expect("Bad STAR segment selectors");
}
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SyscallFrame {
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
}
#[unsafe(naked)]
pub unsafe extern "C" fn syscall_entry() -> ! {
    naked_asm!(
        "swapgs",
        "lfence",
        "mov qword ptr gs:[{user_rsp}], rsp",
        "mov rsp, qword ptr gs:[{stack_top}]",
        "push qword ptr gs:[{user_rsp}]",
        "push rax",
        "push rbx",
        "push rcx",
        "push rdx",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "mov rbx, rsp",
        "cld",
        x86_stack_fpu_save!(),
        "mov  rcx, rbx",
        "call {handler}",
        x86_stack_fpu_restore!(),
        "pop  r11",
        "pop  r10",
        "pop  r9",
        "pop  r8",
        "pop  rdx",
        "pop  rcx",
        "pop  rbx",
        "pop  rax",
        "pop  rsp",
        "swapgs",
        "sysretq",

        user_rsp = const PERCPU_SYSCALL_USER_RSP_OFF,
        stack_top = const PERCPU_EXCEPTION_STACK_TOP_OFF,

        entry_frame_size = const FPU_STATE_OFFSET
            + size_of::<FpuState>(),
        fpu_state_offset = const FPU_STATE_OFFSET,
        fpu_alignment = const FPU_ALIGNMENT,
        xstate_mask = const XSTATE_MASK,
        handler = sym syscall_handler,
    );
}

#[unsafe(no_mangle)]
pub extern "C" fn syscall_handler(frame: &mut SyscallFrame) {
    frame.rax = dispatch(frame.rax as usize, &[frame.r10, frame.rdx, frame.r8, frame.r9]);
}
