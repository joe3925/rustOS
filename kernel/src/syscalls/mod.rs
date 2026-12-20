use core::sync::atomic::Ordering;
use crate::executable::program::UserHandle;
use crate::structs::io_request::message::{MessageSend, QueueLayout};
use crate::platform::{ActivePlatform, InterruptPlatform};
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::{SYSCALL_ACTIVE, SYSCALL_EXIT_PENDING, yield_terminated_task};
use crate::structs::io_request::request::{RequestId, UserIoCompletion, UserIoOp};
use kernel_types::executor::{UserExecutorDomainCreate, UserExecutorDomainUpdate};
use syscall_impl::*;

pub(crate) mod syscall_impl;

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
make_wrapper!(wrap_mq_request, sys_mq_request, UserHandle, *const MessageSend);
make_wrapper!(wrap_mq_claim, sys_mq_claim, UserHandle, u64, *mut u64, usize);
make_wrapper!(wrap_mq_notify, sys_mq_notify, UserHandle, *mut QueueLayout);
make_wrapper!(wrap_system_mq, sys_system_mq, *mut QueueLayout);
make_wrapper!(wrap_create_mq, sys_create_mq, u32, u32, *mut QueueLayout);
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
make_wrapper!(wrap_get_working_dir, sys_get_working_dir, UserHandle);

make_wrapper!(wrap_section_create, sys_section_create, u64);
make_wrapper!(wrap_view_reserve, sys_view_reserve, u64, *mut u64);
make_wrapper!(wrap_section_map, sys_section_map, UserHandle, UserHandle, u32);

make_wrapper!(wrap_service_list, sys_service_list, *mut u8, usize);
make_wrapper!(wrap_service_publish, sys_service_publish, u64, usize, UserHandle, u32);
make_wrapper!(wrap_service_connect, sys_service_connect, u64, usize);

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
    wrap_mq_claim,
    wrap_mq_notify,
    wrap_system_mq,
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
    wrap_get_working_dir,
    wrap_section_create,
    wrap_view_reserve,
    wrap_section_map,
    wrap_service_list,
    wrap_service_publish,
    wrap_service_connect,
];

#[cfg_attr(target_arch = "aarch64", unsafe(export_name = "aarch64_syscall_dispatch"))]
pub(crate) extern "C" fn dispatch(num: usize, args: &[u64; 4]) -> u64 {
    let task = scheduler().get_local_current_task().expect("syscall without a running task");
    if task.syscall_state.compare_exchange(0, SYSCALL_ACTIVE, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        ActivePlatform::enable_interrupts();
        let result = SYSCALL_TABLE.get(num)
            .ok_or(SyscallError::Common(CommonErr::NotImplemented, num as u32))
            .and_then(|handler| handler(*args))
            .unwrap_or_else(SyscallError::encode);
        ActivePlatform::disable_interrupts();
        if task.syscall_state.fetch_and(!SYSCALL_ACTIVE, Ordering::AcqRel) & SYSCALL_EXIT_PENDING == 0 {
            return result;
        }
    }
    task.terminate();
    drop(task);
    ActivePlatform::enable_interrupts();
    yield_terminated_task(0);
    unreachable!()
}
