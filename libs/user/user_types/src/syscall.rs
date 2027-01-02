pub const ARGUMENT_COUNT: usize = 4;
pub const IO_ARGUMENT_COUNT: usize = 7;
pub const SYS_IO_SUBMIT: usize = 49;
pub const SYS_IO_VOLATILE_FPU: usize = 1 << 32;
pub const SYS_IO_SUBMIT_VOLATILE_FPU: usize = SYS_IO_VOLATILE_FPU | SYS_IO_SUBMIT;
pub const SYS_COMPLETION_WAIT_REGISTERS: usize = (1 << 33) | SYS_COMPLETION_WAIT;
pub const IO_SUBMIT_QUEUE: u64 = 1 << 63;
pub const IO_SUBMIT_DESCRIPTOR: u64 = 1 << 62;
pub const MAX_REGISTRY_KEY_BYTES: usize = 64 * 1024;
pub const MAX_REGISTRY_EDITS: usize = 1024;
pub const MAX_DRIVER_MANIFEST_BYTES: usize = 64 * 1024;

#[macro_export]
macro_rules! syscalls {
    ($consumer:ident) => {
        $consumer! {
            SYS_PRINT = 0 => sys_print(ptr: *const u8, length: usize);
            SYS_DESTROY_TASK = 1 => sys_destroy_task(task_handle: $crate::object::RawHandle);
            SYS_CREATE_TASK = 2 => sys_create_task(entry: usize, context: usize, stack_reserve: u64, stack_commit: u64);
            SYS_COMPLETION_QUEUE_CREATE = 3 => sys_completion_queue_create(
                executor_domain_handle: $crate::object::RawHandle,
                request_capacity: usize,
                completion_capacity: usize,
                flags: u64
            );
            SYS_IO_ENQUEUE_MANY = 5 => sys_io_enqueue_many(
                handle: $crate::object::RawHandle,
                ops_ptr: *const $crate::io::IoOp,
                count: usize,
                out_cancellations: *mut $crate::io::RequestId
            );
            SYS_COMPLETION_POLL = 6 => sys_completion_poll(
                handle: $crate::object::RawHandle,
                out_completions: *mut $crate::io::IoCompletion,
                max: usize
            );
            SYS_COMPLETION_WAIT = 7 => sys_completion_wait(
                handle: $crate::object::RawHandle,
                out_completions: *mut $crate::io::IoCompletion,
                max: usize,
                timeout_ns: u64
            );
            SYS_IO_CANCEL = 8 => sys_io_cancel(
                handle: $crate::object::RawHandle,
                cancellation: $crate::io::RequestId
            );
            SYS_GET_THREAD = 9 => sys_get_thread();
            SYS_MQ_REQUEST = 10 => sys_mq_request(
                target: $crate::object::RawHandle,
                ptr: *const u8,
                metadata: u64,
                flags: u64
            );
            SYS_MQ_CLAIM = 11 => sys_mq_claim(
                target: $crate::object::RawHandle,
                sequence: u64,
                output: *mut u64,
                count: usize
            );
            SYS_MQ_NOTIFY = 12 => sys_mq_notify(
                target: $crate::object::RawHandle,
                output: *mut $crate::message::QueueLayout
            );
            SYS_SYSTEM_MQ = 13 => sys_system_mq(output: *mut $crate::message::QueueLayout);
            SYS_CREATE_MQ = 14 => sys_create_mq(
                config: *const $crate::message::QueueConfig,
                output: *mut $crate::message::QueueLayout
            );
            SYS_OBJECT_ACQUIRE = 15 => sys_object_acquire(
                path_ptr: u64,
                path_len: usize,
                expected_tag: u32,
                rights_bits: u64
            );
            SYS_OBJECT_CLOSE = 16 => sys_object_close(handle: $crate::object::RawHandle);
            SYS_DIRECTORY_PUBLISH = 17 => sys_directory_publish(
                parent: $crate::object::RawHandle,
                name: *const $crate::io::PathDescriptor,
                queue: $crate::object::RawHandle
            );
            SYS_DIRECTORY_REMOVE = 18 => sys_directory_remove(
                parent: $crate::object::RawHandle,
                name: *const $crate::io::PathDescriptor
            );
            SYS_MESSAGE_COMPLETE = 19 => sys_message_complete(
                delivery_handle: $crate::object::RawHandle,
                status: u64,
                result: u64
            );
            SYS_OBJECT_DUPLICATE = 20 => sys_object_duplicate(
                handle: $crate::object::RawHandle,
                rights_bits: u64
            );
            SYS_IO_BUFFER_REGISTER = 21 => sys_io_buffer_register(
                address: u64,
                length: usize,
                access: u32
            );
            SYS_EXECUTOR_DOMAIN_CREATE = 22 => sys_executor_domain_create(
                config_ptr: *const $crate::executor::ExecutorDomainCreate
            );
            SYS_EXECUTOR_DOMAIN_CONFIGURE = 23 => sys_executor_domain_configure(
                handle: $crate::object::RawHandle,
                update_ptr: *const $crate::executor::ExecutorDomainUpdate
            );
            SYS_OBJECT_QUERY = 24 => sys_object_query(
                handle: $crate::object::RawHandle,
                information_class: u32,
                output: *mut u8,
                output_len: usize
            );
            SYS_GET_WORKING_DIR = 25 => sys_get_working_dir(target_prog: $crate::object::RawHandle);
            SYS_SECTION_CREATE = 26 => sys_section_create(bytes: u64);
            SYS_VIEW_RESERVE = 27 => sys_view_reserve(bytes: u64, address: *mut u64);
            SYS_SECTION_MAP = 28 => sys_section_map(
                section: $crate::object::RawHandle,
                view: $crate::object::RawHandle,
                mode: u32
            );
            SYS_DIRECTORY_CREATE = 29 => sys_directory_create(
                parent: $crate::object::RawHandle,
                name: *const $crate::io::PathDescriptor
            );
            SYS_OBJECT_SET_ACCESS = 30 => sys_object_set_access(
                handle: $crate::object::RawHandle,
                principal: *const $crate::object::PrincipalDescriptor,
                rights: u64
            );
            SYS_DIRECTORY_LIST = 31 => sys_directory_list(
                directory: $crate::object::RawHandle,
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
                handle: $crate::object::RawHandle,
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
            SYS_EXCEPTION_CONTINUE = 50 => sys_exception_continue(
                id: u64,
                context: *const $crate::exception::ExceptionContext
            );
            SYS_EXCEPTION_UNHANDLED = 51 => sys_exception_unhandled(id: u64);
            SYS_EXCEPTION_RAISE = 52 => sys_exception_raise(
                record: *const $crate::exception::ExceptionRecord,
                context: *const $crate::exception::ExceptionContext
            );
            SYS_EXCEPTION_READ = 53 => sys_exception_read(
                id: u64,
                out: *mut $crate::exception::ExceptionFrame,
                capacity: usize
            );
            SYS_IMAGE_ACQUIRE = 54 => sys_image_acquire(
                pc: u64,
                out: *mut $crate::exception::ImageInfo
            );
            SYS_REGISTRY_READ_KEY = 55 => sys_registry_read_key(
                path: *const u8,
                length: usize,
                output: *mut u8,
                capacity: usize
            );
            SYS_THREAD_EXIT_CODE = 56 => sys_thread_exit_code(code: u32);
            SYS_REGISTRY_CREATE_KEY = 57 => sys_registry_create_key(
                path: *const u8,
                length: usize,
                encoded: *const u8,
                size: usize
            );
            SYS_REGISTRY_SET_VALUE = 58 => sys_registry_set_value(encoded: *const u8, size: usize);
            SYS_REGISTRY_WATCH = 59 => sys_registry_watch(
                path: *const u8,
                length: usize,
                queue: $crate::object::RawHandle
            );
            SYS_IMAGE_CONTEXT_CREATE = 60 => sys_image_context_create(
                images: *const $crate::security::ContextImage,
                count: usize,
                privileges: u32
            );
            SYS_DRIVER_VALIDATE = 61 => sys_driver_validate(
                manifest: *const u8,
                manifest_len: usize,
                image: *const u8,
                image_len: usize
            );
            SYS_PNP_REBUILD_INDEX = 62 => sys_pnp_rebuild_index();
            SYS_FILE_SECURITY = 63 => sys_file_security(
                path: *const u8,
                length: usize,
                data: *mut u8,
                control: u64
            );
            SYS_REGISTRY_UPDATE = 64 => sys_registry_update(
                expected: *const u8,
                expected_size: usize,
                updated: *const u8,
                size: usize
            );
        }
    };
}

macro_rules! syscall_numbers {
    ($($id:ident = $number:literal => $name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(pub const $id: usize = $number;)*
        pub const SYSCALL_COUNT: usize = {
            let mut highest = SYS_IO_SUBMIT;
            let mut ids: &[usize] = &[$($number,)*];
            while let [id, rest @ ..] = ids {
                if *id > highest {
                    highest = *id;
                }
                ids = rest;
            }
            highest + 1
        };
    };
}

syscalls!(syscall_numbers);
