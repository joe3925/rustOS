pub const ARGUMENT_COUNT: usize = 4;
pub const IO_ARGUMENT_COUNT: usize = 7;
pub const SYS_IO_SUBMIT: usize = 49;
pub const SYS_IO_SUBMIT_VOLATILE_FPU: usize = (1 << 32) | SYS_IO_SUBMIT;
pub const IO_SUBMIT_QUEUE: u64 = 1 << 63;
pub const IO_SUBMIT_DESCRIPTOR: u64 = 1 << 62;

#[macro_export]
macro_rules! user_syscalls {
    ($consumer:ident) => {
        $consumer! {
            SYS_PRINT = 0 => sys_print(ptr: *const u8, length: usize);
            SYS_DESTROY_TASK = 1 => sys_destroy_task(task_handle: $crate::object::UserHandle);
            SYS_CREATE_TASK = 2 => sys_create_task(entry: usize, context: usize, stack_reserve: u64, stack_commit: u64);
            SYS_COMPLETION_QUEUE_CREATE = 3 => sys_completion_queue_create(
                executor_domain_handle: $crate::object::UserHandle,
                request_capacity: usize,
                completion_capacity: usize,
                flags: u64
            );
            SYS_IO_ENQUEUE_MANY = 5 => sys_io_enqueue_many(
                handle: $crate::object::UserHandle,
                ops_ptr: *const $crate::io::UserIoOp,
                count: usize,
                out_cancellations: *mut $crate::io::RequestId
            );
            SYS_COMPLETION_POLL = 6 => sys_completion_poll(
                handle: $crate::object::UserHandle,
                out_completions: *mut $crate::io::UserIoCompletion,
                max: usize
            );
            SYS_COMPLETION_WAIT = 7 => sys_completion_wait(
                handle: $crate::object::UserHandle,
                out_completions: *mut $crate::io::UserIoCompletion,
                max: usize,
                timeout_ns: u64
            );
            SYS_IO_CANCEL = 8 => sys_io_cancel(
                handle: $crate::object::UserHandle,
                cancellation: $crate::io::RequestId
            );
            SYS_GET_THREAD = 9 => sys_get_thread();
            SYS_MQ_REQUEST = 10 => sys_mq_request(
                target: $crate::object::UserHandle,
                ptr: *const $crate::message::MessageSend
            );
            SYS_MQ_CLAIM = 11 => sys_mq_claim(
                target: $crate::object::UserHandle,
                sequence: u64,
                output: *mut u64,
                count: usize
            );
            SYS_MQ_NOTIFY = 12 => sys_mq_notify(
                target: $crate::object::UserHandle,
                output: *mut $crate::message::QueueLayout
            );
            SYS_SYSTEM_MQ = 13 => sys_system_mq(output: *mut $crate::message::QueueLayout);
            SYS_CREATE_MQ = 14 => sys_create_mq(
                slots: u32,
                bytes: u32,
                output: *mut $crate::message::QueueLayout
            );
            SYS_OBJECT_ACQUIRE = 15 => sys_object_acquire(
                path_ptr: u64,
                path_len: usize,
                expected_tag: u32,
                rights_bits: u64
            );
            SYS_OBJECT_CLOSE = 16 => sys_object_close(handle: $crate::object::UserHandle);
            SYS_DIRECTORY_PUBLISH = 17 => sys_directory_publish(
                parent: $crate::object::UserHandle,
                name: *const $crate::io::UserPathDescriptor,
                queue: $crate::object::UserHandle,
                recipient: *const $crate::object::UserPrincipal
            );
            SYS_DIRECTORY_REMOVE = 18 => sys_directory_remove(
                parent: $crate::object::UserHandle,
                name: *const $crate::io::UserPathDescriptor
            );
            SYS_MESSAGE_COMPLETE = 19 => sys_message_complete(
                delivery_handle: $crate::object::UserHandle,
                status: u64,
                result: u64
            );
            SYS_OBJECT_DUPLICATE = 20 => sys_object_duplicate(
                handle: $crate::object::UserHandle,
                rights_bits: u64
            );
            SYS_IO_BUFFER_REGISTER = 21 => sys_io_buffer_register(
                user_address: u64,
                length: usize,
                access: u32
            );
            SYS_EXECUTOR_DOMAIN_CREATE = 22 => sys_executor_domain_create(
                config_ptr: *const $crate::executor::UserExecutorDomainCreate
            );
            SYS_EXECUTOR_DOMAIN_CONFIGURE = 23 => sys_executor_domain_configure(
                handle: $crate::object::UserHandle,
                update_ptr: *const $crate::executor::UserExecutorDomainUpdate
            );
            SYS_OBJECT_QUERY = 24 => sys_object_query(
                handle: $crate::object::UserHandle,
                information_class: u32,
                output: *mut u8,
                output_len: usize
            );
            SYS_GET_WORKING_DIR = 25 => sys_get_working_dir(target_prog: $crate::object::UserHandle);
            SYS_SECTION_CREATE = 26 => sys_section_create(bytes: u64);
            SYS_VIEW_RESERVE = 27 => sys_view_reserve(bytes: u64, address: *mut u64);
            SYS_SECTION_MAP = 28 => sys_section_map(
                section: $crate::object::UserHandle,
                view: $crate::object::UserHandle,
                mode: u32
            );
            SYS_DIRECTORY_CREATE = 29 => sys_directory_create(
                parent: $crate::object::UserHandle,
                name: *const $crate::io::UserPathDescriptor
            );
            SYS_DIRECTORY_SET_ACCESS = 30 => sys_directory_set_access(
                directory: $crate::object::UserHandle,
                principal: *const $crate::object::UserPrincipal,
                rights: u64
            );
            SYS_DIRECTORY_LIST = 31 => sys_directory_list(
                directory: $crate::object::UserHandle,
                output: *mut u8,
                capacity: usize
            );
            SYS_MEMORY_RESERVE = 32 => sys_memory_reserve(bytes: u64, commit: u64);
            SYS_MEMORY_COMMIT = 33 => sys_memory_commit(address: u64, bytes: u64);
            SYS_MEMORY_DECOMMIT = 34 => sys_memory_decommit(address: u64, bytes: u64);
            SYS_MEMORY_RELEASE = 35 => sys_memory_release(address: u64);
            SYS_SECURITY_CONTEXT_CREATE = 36 => sys_security_context_create(
                request: *const $crate::security::SecurityContextCreate
            );
            SYS_MODULE_RESOLVE = 37 => sys_module_resolve(
                handle: $crate::object::UserHandle,
                name: *const u8,
                length: usize
            );
            SYS_PROCESS_EXIT = 38 => sys_process_exit(code: u32);
            SYS_THREAD_EXIT = 39 => sys_thread_exit();
            SYS_CLOCK_MONOTONIC = 40 => sys_clock_monotonic();
            SYS_WAIT_ON_ADDRESS = 41 => sys_wait_on_address(address: *const u32, expected: u32, timeout_ns: u64);
            SYS_WAKE_BY_ADDRESS = 42 => sys_wake_by_address(address: *const u32, count: u32);
            SYS_SYSTEM_INFO = 43 => sys_system_info(output: *mut $crate::startup::SystemInfo);
            SYS_PROCESS_ID = 44 => sys_process_id();
            SYS_IMAGE_PATH = 45 => sys_image_path(output: *mut u8, capacity: usize);
            SYS_YIELD = 46 => sys_yield();
            SYS_CLOCK_REALTIME = 47 => sys_clock_realtime(output: *mut $crate::startup::WallTime);
            SYS_RANDOM = 48 => sys_random(output: *mut u8, length: usize);
        }
    };
}

macro_rules! syscall_numbers {
    ($($id:ident = $number:literal => $name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(pub const $id: usize = $number;)*
        pub const SYSCALL_COUNT: usize = SYS_IO_SUBMIT + 1;
    };
}

user_syscalls!(syscall_numbers);
