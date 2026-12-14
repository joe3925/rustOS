use core::arch::naked_asm;
use core::mem::size_of;
use core::sync::atomic::Ordering;
use crate::platform::{ActivePlatform, InterruptPlatform};
use crate::scheduling::runtime::yield_now;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::{SYSCALL_ACTIVE, SYSCALL_EXIT_PENDING};
use crate::structs::per_cpu::{PERCPU_EXCEPTION_STACK_TOP_OFF, PERCPU_SYSCALL_USER_RSP_OFF};
use crate::executable::program::{UserHandle, UserMessage};
use crate::structs::io_request::request::{RequestId, UserIoCompletion, UserIoOp};
use crate::syscalls::syscall_impl::*;
use kernel_types::executor::{UserExecutorDomainCreate, UserExecutorDomainUpdate};
use super::super::cpu::platform_cpu_id;
use super::super::gdt::PER_CPU_GDT;
use super::super::interrupts::entry::FPU_STATE_OFFSET;
use super::super::scheduling::state::FpuState;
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
        "and rsp, -16",
        "sub rsp, {entry_frame_size}",
        "fxsave64 [rsp + {fpu_state_offset}]",
        "mov  rcx, rbx",
        "call {handler}",
        "fxrstor64 [rsp + {fpu_state_offset}]",
        "mov rsp, rbx",
        "pop  r11",
        "pop  r10",
        "pop  r9",
        "pop  r8",
        "pop  rdx",
        "pop  rcx",
        "pop  rbx",
        "pop  rax",
        "pop  rsp",
        "sysretq",

        user_rsp = const PERCPU_SYSCALL_USER_RSP_OFF,
        stack_top = const PERCPU_EXCEPTION_STACK_TOP_OFF,

        entry_frame_size = const FPU_STATE_OFFSET
            + size_of::<FpuState>(),
        fpu_state_offset = const FPU_STATE_OFFSET,
        handler = sym syscall_handler,
    );
}
type Handler = fn([u64; 4]) -> Result<u64, SyscallError>;

macro_rules! make_wrapper {
    ($wrap:ident, $real:path,) => {
        #[inline(always)]
        fn $wrap(_: [u64; 4]) -> Result<u64, SyscallError> {
            $real()
        }
    };
    ($wrap:ident, $real:path $(, $t:ty )* $(,)?) => {
        #[inline(always)]
        fn $wrap(args: [u64; 4]) -> Result<u64, SyscallError> {
            let mut args = args.into_iter();
            $real($(args.next().expect("syscall register count") as $t),*)
        }
    };
}

make_wrapper!(wrap_print, sys_print, *const u8, usize);
make_wrapper!(wrap_destroy, sys_destroy_task, u64);
make_wrapper!(wrap_create, sys_create_task, usize);
make_wrapper!(
    wrap_completion_queue_create,
    sys_completion_queue_create,
    UserHandle,
    usize,
    usize,
    u64
);
make_wrapper!(
    wrap_executor_domain_create,
    sys_executor_domain_create,
    *const UserExecutorDomainCreate
);
make_wrapper!(
    wrap_executor_domain_configure,
    sys_executor_domain_configure,
    UserHandle,
    *const UserExecutorDomainUpdate
);
make_wrapper!(
    wrap_object_query,
    sys_object_query,
    UserHandle,
    u32,
    *mut u8,
    usize
);
make_wrapper!(wrap_io_enqueue, sys_io_enqueue, UserHandle, *const UserIoOp);
make_wrapper!(
    wrap_io_enqueue_many,
    sys_io_enqueue_many,
    UserHandle,
    *const UserIoOp,
    usize,
    *mut RequestId
);
make_wrapper!(
    wrap_completion_poll,
    sys_completion_poll,
    UserHandle,
    *mut UserIoCompletion,
    usize
);
make_wrapper!(
    wrap_completion_wait,
    sys_completion_wait,
    UserHandle,
    *mut UserIoCompletion,
    usize,
    u64
);
make_wrapper!(wrap_io_cancel, sys_io_cancel, UserHandle, RequestId);
make_wrapper!(wrap_get_thread, sys_get_thread,);
make_wrapper!(wrap_mq_request, sys_mq_request, UserHandle, *const UserMessage);
make_wrapper!(wrap_mq_route_add, sys_rule_add, *const UserRoutingRule);
make_wrapper!(wrap_mq_route_clear, sys_rule_clear, *const UserRoutingRule);
make_wrapper!(wrap_get_default_mq_handle, sys_get_default_mq_handle,);
make_wrapper!(wrap_create_mq, sys_create_mq,);
make_wrapper!(
    wrap_object_acquire,
    sys_object_acquire,
    u64,
    usize,
    u32,
    u64
);
make_wrapper!(wrap_object_close, sys_object_close, UserHandle);
make_wrapper!(wrap_object_duplicate, sys_object_duplicate, UserHandle, u64);
make_wrapper!(
    wrap_io_buffer_register,
    sys_io_buffer_register,
    u64,
    usize,
    u32
);
make_wrapper!(
    wrap_symlink_create,
    sys_symlink_create,
    u64,
    usize,
    UserHandle,
    u64
);
make_wrapper!(wrap_symlink_withdraw, sys_symlink_withdraw, UserHandle);
make_wrapper!(
    wrap_message_complete,
    sys_message_complete,
    UserHandle,
    u64,
    u64
);
const SYSCALL_TABLE: &[Handler] = &[
    wrap_print,
    wrap_destroy,
    wrap_create,
    wrap_completion_queue_create,
    wrap_io_enqueue,
    wrap_io_enqueue_many,
    wrap_completion_poll,
    wrap_completion_wait,
    wrap_io_cancel,
    wrap_get_thread,
    wrap_mq_request,
    wrap_mq_route_add,
    wrap_mq_route_clear,
    wrap_get_default_mq_handle,
    wrap_create_mq,
    wrap_object_acquire,
    wrap_object_close,
    wrap_symlink_create,
    wrap_symlink_withdraw,
    wrap_message_complete,
    wrap_object_duplicate,
    wrap_io_buffer_register,
    wrap_executor_domain_create,
    wrap_executor_domain_configure,
    wrap_object_query,
];

#[unsafe(no_mangle)]
pub extern "C" fn syscall_handler(frame: &mut SyscallFrame) {
    let task = scheduler().get_local_current_task().expect("syscall without a running task");
    if task.syscall_state.compare_exchange(0, SYSCALL_ACTIVE, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        ActivePlatform::enable_interrupts();
        let num = frame.rax as usize;
        frame.rax = SYSCALL_TABLE.get(num)
            .ok_or(SyscallError::Common(CommonErr::NotImplemented, num as u32))
            .and_then(|handler| handler([frame.r10, frame.rdx, frame.r8, frame.r9]))
            .unwrap_or_else(SyscallError::encode);
        ActivePlatform::disable_interrupts();
        if task.syscall_state.fetch_and(!SYSCALL_ACTIVE, Ordering::AcqRel) & SYSCALL_EXIT_PENDING == 0 {
            return;
        }
    }
    task.terminate();
    drop(task);
    ActivePlatform::enable_interrupts();
    loop {
        yield_now();
    }
}
