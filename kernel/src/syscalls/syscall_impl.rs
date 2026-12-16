use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::str;
use core::sync::atomic::Ordering;
use core::slice::from_raw_parts;
use core::mem::{MaybeUninit, size_of};
use core::ptr::copy_nonoverlapping;
use crate::{format, print};
use crate::executable::program::{
    HandleTable, HandleLookupError, MessageId, MessageQueue, QueuedMessage, PROGRAM_MANAGER, ProgramHandle, RoutingAction, UserMessage,
    RoutingRule, UserHandle,
};
use crate::memory::io_buffer::{MappedIoBufferBacking, UserBufferAccess};
use crate::memory::user_pins::{UserMemoryLock, UserMemoryPins, UserRangePin};
use crate::memory::paging::stack::StackSize;
use crate::object_manager::behavior::DESTROY_BIT;
use crate::object_manager::manager::{
    AccessContext, InterfaceMask, OBJECT_MANAGER, Object, ObjectOperation, ObjectPayload,
    ObjectQueryBuffer, ObjectQueryContext, ObjectQueryError, TaskQueueRef,
};
use crate::platform::{ActivePlatform, PagingPlatform, resolve_mapping_in_root};
use crate::scheduling::runtime::KernelExecutorPlatform;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::{SYSCALL_EXIT_PENDING, Task, TaskHandle};
use crate::structs::completion_queue::{CompletionQueue, CompletionQueueError};
use crate::structs::executor_domain::{DEFAULT_PROCESS_IO_WEIGHT, UserExecutorDomain};
use crate::structs::io_request::message::MessageReceipt;
use crate::structs::io_request::request::{
    FileObject, IoOpcode, IoRequestOutput, KernelIoOp, RequestId, UserIoCompletion, UserIoOp,
    UserPathDescriptor,
};
use crate::util::generate_guid;
use kernel_executor::global_async::{ExecutorDomainConfig, GlobalAsyncExecutor};
use kernel_types::guid_to_string;
use kernel_types::arch::VirtAddr;
use kernel_types::dma::IoBufferError;
use kernel_types::executor::{
    USER_EXECUTOR_UPDATE_WEIGHT, UserExecutorDomainCreate, UserExecutorDomainUpdate,
};
use kernel_types::fs::{OpenFlagsMask, Path};
use kernel_types::io::{IOCTL_DRIVE_IDENTIFY, IOCTL_MOUNTMGR_LIST_FS, IOCTL_MOUNTMGR_QUERY};
use kernel_types::object_manager::{ObjectInformationClass, ObjectTag, OmError, UserObjectBasicInfo};
use kernel_types::status::PageMapError;

const ERR_FLAG: u64 = 1u64 << 63;
#[inline]
pub fn is_err(v: u64) -> bool {
    (v & ERR_FLAG) != 0
}
#[inline]
pub fn err_class(v: u64) -> u16 {
    ((v >> 48) & 0x7FFF) as u16
}
#[inline]
pub fn err_code(v: u64) -> u16 {
    ((v >> 32) & 0xFFFF) as u16
}
#[inline]
pub fn err_arg(v: u64) -> u32 {
    (v & 0xFFFF_FFFF) as u32
}
#[repr(u16)]
pub enum ErrClass {
    Common = 0x0001,
    TaskClass = 0x0002,
    File = 0x0003,
    Message = 0x0004,
    Program = 0x0005,
    Memory = 0x0006,
    Route = 0x0007,
}
#[repr(u16)]
pub enum CommonErr {
    InvalidPtr = 1,
    InvalidHandle = 2,
    BufferTooSmall = 3,
    NotImplemented = 4,
    AccessDenied = 5,
    Closed = 6,
    InterruptContext = 7,
    AlreadyComplete = 8,
    DomainUnavailable = 9,
    ResourceExhausted = 10,
    PublicationFailed = 11,
}
#[repr(u16)]
pub enum TaskErr {
    NotFound = 1,
}
#[repr(u16)]
pub enum FileErr {
    PathInvalid = 1,
    Io = 2,
    NotFound = 3,
    ReadZeroLen = 4,
    AllocFailed = 5,
    MapFailed = 6,
    WriteFailed = 7,
    DeleteFailed = 8,
}
#[repr(u16)]
pub enum MsgErr {
    TargetHandleInvalid = 1,
    TargetResolveFailed = 2,
    TargetProcessMissing = 3,
    UnsupportedTargetType = 4,
    NoMessageInQueue = 5,
    DeliveryFailed = 6,
}
#[repr(u16)]
pub enum ProgErr {
    NotFound = 1,
}
#[repr(u16)]
pub enum MemErr {
    MapFailed = 1,
    AllocFailed = 2,
}
#[repr(u16)]
pub enum RouteErr {
    InvalidPtr = 1,
    InvalidHandle = 2,
    NotOwner = 3,
    DuplicateReroute = 4,
    UnsupportedTargetType = 5,
}

#[repr(C)]
pub struct UserRoutingRule {
    pub msg_kind: u32,
    pub msg_value: u32,
    pub from_pid: u64,
    pub action_type: u32,
    pub queue_handle: UserHandle,
    pub thread_handle: UserHandle,
}

pub(crate) enum SyscallError {
    Common(CommonErr, u32),
    TaskClass(TaskErr, u32),
    File(FileErr, u32),
    Message(MsgErr, u32),
    Program(ProgErr, u32),
    Memory(MemErr, u32),
    Route(RouteErr, u32),
}

impl SyscallError {
    pub(crate) fn encode(self) -> u64 {
        let (class, code, arg) = match self {
            Self::Common(code, arg) => (ErrClass::Common, code as u16, arg),
            Self::TaskClass(code, arg) => (ErrClass::TaskClass, code as u16, arg),
            Self::File(code, arg) => (ErrClass::File, code as u16, arg),
            Self::Message(code, arg) => (ErrClass::Message, code as u16, arg),
            Self::Program(code, arg) => (ErrClass::Program, code as u16, arg),
            Self::Memory(code, arg) => (ErrClass::Memory, code as u16, arg),
            Self::Route(code, arg) => (ErrClass::Route, code as u16, arg),
        };
        ERR_FLAG | ((class as u64) << 48) | ((code as u64) << 32) | arg as u64
    }
}

impl From<OmError> for SyscallError {
    fn from(error: OmError) -> Self {
        match error {
            OmError::OutOfMemory => Self::Memory(MemErr::AllocFailed, 0),
            OmError::NotFound => Self::Common(CommonErr::InvalidHandle, 0),
            _ => Self::Common(CommonErr::PublicationFailed, 0),
        }
    }
}

impl From<PageMapError> for SyscallError {
    fn from(error: PageMapError) -> Self {
        match error {
            PageMapError::NoMemory => Self::Memory(MemErr::AllocFailed, 0),
            _ => Self::Memory(MemErr::MapFailed, 0),
        }
    }
}

impl From<CompletionQueueError> for SyscallError {
    fn from(error: CompletionQueueError) -> Self {
        Self::Common(match error {
            CompletionQueueError::InvalidCapacity => CommonErr::InvalidPtr,
            CompletionQueueError::RequestTableFull
            | CompletionQueueError::CompletionQueueFull
            | CompletionQueueError::AllocationFailed
            | CompletionQueueError::TaskTableFull => CommonErr::ResourceExhausted,
            CompletionQueueError::RequestNotFound => CommonErr::InvalidHandle,
            CompletionQueueError::RequestAlreadyComplete => CommonErr::AlreadyComplete,
            CompletionQueueError::Closed => CommonErr::Closed,
            CompletionQueueError::DomainUnavailable => CommonErr::DomainUnavailable,
            CompletionQueueError::InterruptContext => CommonErr::InterruptContext,
        }, 0)
    }
}

const INVALID_POINTER: SyscallError = SyscallError::Common(CommonErr::InvalidPtr, 0);
const NO_MEMORY: SyscallError = SyscallError::Memory(MemErr::AllocFailed, 0);

unsafe trait UserWire {}

unsafe impl UserWire for UserRoutingRule {}
unsafe impl UserWire for UserExecutorDomainCreate {}
unsafe impl UserWire for UserExecutorDomainUpdate {}
unsafe impl UserWire for UserMessage {}
unsafe impl UserWire for UserIoOp {}
unsafe impl UserWire for UserPathDescriptor {}
unsafe impl UserWire for usize {}

fn user_array_size<T>(ptr: *const T, count: usize) -> Result<usize, SyscallError> {
    if !ptr.is_aligned() {
        return Err(INVALID_POINTER);
    }
    count.checked_mul(size_of::<T>()).ok_or(INVALID_POINTER)
}

fn pin_user_buffer<T>(
    memory: &mut UserMemoryLock<'_>,
    ptr: *const T,
    count: usize,
    writable: bool,
) -> Result<UserRangePin, SyscallError> {
    let size = user_array_size(ptr, count)?;
    memory.pin(ptr as u64, size, writable).map_err(|error| match error {
        PageMapError::TranslationFailed => INVALID_POINTER,
        other => other.into(),
    })
}

fn read_wire<T: UserWire>(memory: &Arc<UserMemoryPins>, ptr: *const T) -> Result<T, SyscallError> {
    let size = user_array_size(ptr, 1)?;
    let mut value = MaybeUninit::<T>::uninit();
    unsafe {
        memory.lock().access_bytes(VirtAddr::from_ptr(ptr), size, false, true, |src, offset, count| {
            copy_nonoverlapping(src, value.as_mut_ptr().cast::<u8>().add(offset), count);
        }).map_err(|_| INVALID_POINTER)?;
        Ok(value.assume_init())
    }
}

fn read_bytes(memory: &Arc<UserMemoryPins>, addr: u64, len: usize) -> Result<Vec<u8>, SyscallError> {
    let mut memory = memory.lock();
    memory.validate_user_range(addr, len, false).map_err(|_| INVALID_POINTER)?;
    let mut bytes = Vec::<u8>::new();
    bytes.try_reserve_exact(len).map_err(|_| NO_MEMORY)?;
    unsafe {
        memory.access_bytes(VirtAddr::new(addr), len, false, true, |src, offset, count| {
            copy_nonoverlapping(src, bytes.as_mut_ptr().add(offset), count);
        }).map_err(|_| INVALID_POINTER)?;
        bytes.set_len(len);
    }
    Ok(bytes)
}

fn copy_user_string(caller: &ProgramHandle, addr: u64, len: usize) -> Result<String, SyscallError> {
    let mut bytes = read_bytes(&caller.read().user_memory, addr, len)?;
    if let Some(end) = bytes.iter().position(|byte| *byte == 0) {
        bytes.truncate(end);
    }
    if bytes.is_empty() {
        return Err(SyscallError::File(FileErr::PathInvalid, 0));
    }
    String::from_utf8(bytes).map_err(|_| SyscallError::File(FileErr::PathInvalid, 0))
}

fn copy_user_path_descriptors(caller: &ProgramHandle, addr: u64, count: usize) -> Result<Vec<Path>, SyscallError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let memory = caller.read().user_memory.clone();
    let descriptors = addr as *const UserPathDescriptor;
    let size = user_array_size(descriptors, count)?;
    memory.lock().validate_user_range(addr, size, false).map_err(|_| INVALID_POINTER)?;
    let mut paths = Vec::new();
    paths.try_reserve(count).map_err(|_| NO_MEMORY)?;
    for index in 0..count {
        let descriptor = read_wire(&memory, descriptors.wrapping_add(index))?;
        let path = copy_user_string(caller, descriptor.address, descriptor.length as usize)?;
        paths.push(resolve_with_working_dir(caller, &path)?);
    }
    Ok(paths)
}

fn process_object(pid: u64, caller: &ProgramHandle) -> Result<Arc<Object>, SyscallError> {
    Ok(OBJECT_MANAGER.process_resource(
        &format!("\\Process\\{}\\Program", pid),
        ObjectPayload::Program(caller.clone()),
    )?)
}

fn default_queue_object(pid: u64, caller: &ProgramHandle) -> Result<(Arc<Object>, TaskQueueRef), SyscallError> {
    let queue = caller.read().default_queue.clone();
    let object = OBJECT_MANAGER.process_resource(
        &format!("\\Process\\{}\\Resources\\Queues\\Default", pid),
        ObjectPayload::Queue(queue.clone()),
    )?;
    Ok((object, queue))
}

fn checked_handle(handle: UserHandle) -> Result<UserHandle, SyscallError> {
    if handle == 0 { Err(NO_MEMORY) } else { Ok(handle) }
}

#[inline]
fn resolve_with_working_dir(caller: &ProgramHandle, raw: &str) -> Result<Path, SyscallError> {
    let base = caller.read().working_dir.clone();
    Path::parse(raw, Some(&base)).map_err(|_| SyscallError::File(FileErr::PathInvalid, 0))
}
fn invalid_handle(handle: UserHandle) -> SyscallError {
    SyscallError::Common(CommonErr::InvalidHandle, handle as u32)
}

fn handle_lookup_error(error: HandleLookupError, handle: UserHandle) -> SyscallError {
    let code = match error {
        HandleLookupError::Invalid => CommonErr::InvalidHandle,
        HandleLookupError::AccessDenied => CommonErr::AccessDenied,
    };
    SyscallError::Common(code, handle as u32)
}

fn current_process() -> Result<(u64, ProgramHandle), SyscallError> {
    let task = scheduler().get_local_current_task().ok_or(SyscallError::TaskClass(TaskErr::NotFound, 0))?;
    let pid = task.inner.read().parent_pid;
    let program = PROGRAM_MANAGER.get(pid).ok_or(SyscallError::Program(ProgErr::NotFound, pid as u32))?;
    if program.read().terminating {
        return Err(SyscallError::Common(CommonErr::Closed, 0));
    }
    Ok((pid, program))
}

fn resolve_completion_queue(
    handle: UserHandle,
    caller_pid: u64,
    handles: &HandleTable,
    operation: ObjectOperation,
) -> Result<Arc<CompletionQueue>, SyscallError> {
    let entry = handles
        .resolve_for(handle, operation)
        .map_err(|error| handle_lookup_error(error, handle))?;

    let queue = match &entry.object.payload {
        ObjectPayload::CompletionQueue(queue) => queue.clone(),
        _ => {
            return Err(invalid_handle(handle));
        }
    };

    if queue.owner_pid != caller_pid {
        return Err(SyscallError::Common(CommonErr::AccessDenied, handle as u32));
    }

    Ok(queue)
}

fn resolve_file_object(handle: UserHandle, caller: &ProgramHandle) -> Result<Arc<FileObject>, SyscallError> {
    let program = caller.read();
    let handles = program.handle_table.read();
    let entry = handles
        .resolve_for(handle, ObjectOperation::Submit)
        .map_err(|error| handle_lookup_error(error, handle))?;

    match &entry.object.payload {
        ObjectPayload::File(file) => Ok(file.clone()),
        _ => Err(invalid_handle(handle)),
    }
}

fn resolve_io_buffer_backing(
    caller: &ProgramHandle,
    handle: UserHandle,
) -> Result<Arc<MappedIoBufferBacking>, SyscallError> {
    let program = caller.read();
    let handles = program.handle_table.read();
    let entry = handles.resolve_for(handle, ObjectOperation::Submit)
        .map_err(|error| handle_lookup_error(error, handle))?;
    match &entry.object.payload {
        ObjectPayload::IoBufferBacking(backing) => Ok(backing.clone()),
        _ => Err(invalid_handle(handle)),
    }
}

fn map_io_buffer_error(error: IoBufferError) -> SyscallError {
    match error {
        IoBufferError::AllocationFailed
        | IoBufferError::LeaseCapacityExceeded { .. }
        | IoBufferError::DmaRecordCapacityExceeded { .. }
        | IoBufferError::PageCapacityExceeded { .. }
        | IoBufferError::ExtentCapacityExceeded { .. }
        | IoBufferError::SegmentCapacityExceeded { .. } => {
            NO_MEMORY
        }
        IoBufferError::LeaseConflict { .. } | IoBufferError::ActiveLeases => {
            SyscallError::Common(CommonErr::AccessDenied, 0)
        }
        IoBufferError::TranslationFailed { .. } | IoBufferError::PhysicalDescriptionMissing => {
            SyscallError::Memory(MemErr::MapFailed, 0)
        }
        IoBufferError::InvalidBackingKind => {
            SyscallError::Common(CommonErr::AccessDenied, 0)
        }
        _ => INVALID_POINTER,
    }
}

pub(crate) fn sys_io_buffer_register(user_address: u64, length: usize, access: u32) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let access = UserBufferAccess::from_raw(access)
        .ok_or(SyscallError::Common(CommonErr::InvalidPtr, access))?;
    let program = caller.read();
    let pin = pin_user_buffer(
        &mut program.user_memory.lock(),
        user_address as *const u8,
        length,
        access == UserBufferAccess::ReadWrite,
    )?;
    let backing = unsafe { MappedIoBufferBacking::new(pin, length, access) }.map_err(map_io_buffer_error)?;
    Ok(program.publish_resource(
        "IoBufferBackings",
        guid_to_string(&generate_guid()),
        ObjectPayload::IoBufferBacking(Arc::new(backing)),
    )?)
}

fn resolve_executor_domain(
    handle: UserHandle,
    caller_pid: u64,
    caller: &ProgramHandle,
    operation: ObjectOperation,
) -> Result<Arc<UserExecutorDomain>, SyscallError> {
    let entry = caller.read().resolve_handle_for(handle, operation)
        .map_err(|error| handle_lookup_error(error, handle))?;
    let domain = match &entry.object.payload {
        ObjectPayload::ExecutorDomain(domain) => domain.clone(),
        _ => {
            return Err(invalid_handle(handle));
        }
    };
    if domain.owner_pid() != caller_pid {
        return Err(SyscallError::Common(CommonErr::AccessDenied, handle as u32));
    }
    Ok(domain)
}

fn resolve_message_queue(
    handle: UserHandle,
    caller_pid: u64,
    caller: &ProgramHandle,
) -> Result<TaskQueueRef, SyscallError> {
    if handle == 0 {
        return Ok(default_queue_object(caller_pid, caller)?.1);
    }

    let entry = caller.read().resolve_handle_for(handle, ObjectOperation::Consume)
        .map_err(|error| handle_lookup_error(error, handle))?;
    match &entry.object.payload {
        ObjectPayload::Queue(queue) => Ok(queue.clone()),
        _ => Err(SyscallError::Message(MsgErr::TargetHandleInvalid, handle as u32)),
    }
}

fn build_file_io_op(
    handles: &HandleTable,
    opcode: IoOpcode,
    op: UserIoOp,
) -> Result<KernelIoOp, SyscallError> {
    let length = usize::try_from(op.length)
        .map_err(|_| INVALID_POINTER)?;
    let (file, backing) = {
        let backing_entry = handles.resolve_for(op.buffer, ObjectOperation::Submit)
            .map_err(|error| handle_lookup_error(error, op.buffer))?;
        let backing = match &backing_entry.object.payload {
            ObjectPayload::IoBufferBacking(backing) => backing.clone(),
            _ => return Err(invalid_handle(op.buffer)),
        };
        let file_entry = handles
            .resolve_for(op.target_handle, ObjectOperation::Submit)
            .map_err(|error| handle_lookup_error(error, op.target_handle))?;
        let file = match &file_entry.object.payload {
            ObjectPayload::File(file) => file.clone(),
            _ => return Err(invalid_handle(op.target_handle)),
        };
        (file, backing)
    };
    if opcode == IoOpcode::FileRead {
        Ok(KernelIoOp::FileRead {
            file,
            buffer: backing
                .create_from_device(op.extra0 as usize, length)
                .map_err(map_io_buffer_error)?,
            offset: op.offset,
        })
    } else {
        Ok(KernelIoOp::FileWrite {
            file,
            buffer: backing
                .create_to_device(op.extra0 as usize, length)
                .map_err(map_io_buffer_error)?,
            offset: op.offset,
        })
    }
}

fn build_kernel_io_op(
    caller_pid: u64,
    caller: &ProgramHandle,
    op: UserIoOp,
) -> Result<KernelIoOp, SyscallError> {
    let opcode = IoOpcode::from_raw(op.opcode).ok_or_else(|| {
        SyscallError::Common(CommonErr::NotImplemented, op.opcode)
    })?;

    match opcode {
        IoOpcode::FileOpen => {
            let path = copy_user_string(caller, op.buffer, op.length as usize)?;

            Ok(KernelIoOp::FileOpen {
                owner_pid: caller_pid,
                owner: caller.clone(),
                path: resolve_with_working_dir(caller, &path)?,
                flags: OpenFlagsMask::from_bits(op.flags),
            })
        }
        IoOpcode::ModuleLoad => {
            if op.flags != 0 || op.target_handle != 0 {
                return Err(INVALID_POINTER);
            }
            let path = copy_user_string(caller, op.buffer, op.length as usize)?;
            let count = usize::try_from(op.extra1)
                .map_err(|_| INVALID_POINTER)?;
            let search_dirs = copy_user_path_descriptors(caller, op.extra0, count)?;
            Ok(KernelIoOp::ModuleLoad {
                owner: caller.clone(),
                path: resolve_with_working_dir(caller, &path)?,
                search_dirs,
            })
        }
        IoOpcode::FileRead | IoOpcode::FileWrite => {
            let program = caller.read();
            let handles = program.handle_table.read();
            build_file_io_op(&handles, opcode, op)
        }
        IoOpcode::FileDelete => {
            if op.target_handle != 0 {
                return Ok(KernelIoOp::FileDeleteHandle {
                    file: resolve_file_object(op.target_handle, caller)?,
                });
            }

            let path = copy_user_string(caller, op.buffer, op.length as usize)?;

            Ok(KernelIoOp::FileDeletePath {
                path: resolve_with_working_dir(caller, &path)?,
            })
        }
        IoOpcode::ListDir => {
            let path = copy_user_string(caller, op.buffer, op.length as usize)?;

            Ok(KernelIoOp::ListDir {
                owner: caller.clone(),
                path: resolve_with_working_dir(caller, &path)?,
            })
        }
        IoOpcode::ChangeDirectory => {
            let path = copy_user_string(caller, op.buffer, op.length as usize)?;

            Ok(KernelIoOp::ChangeDirectory {
                owner: caller.clone(),
                path: resolve_with_working_dir(caller, &path)?,
            })
        }
        IoOpcode::MqReceive => {
            let length = usize::try_from(op.length)
                .map_err(|_| INVALID_POINTER)?;
            let backing = resolve_io_buffer_backing(caller, op.buffer)?;
            let buffer = backing
                .create_from_device(op.extra0 as usize, length)
                .map_err(map_io_buffer_error)?;
            Ok(KernelIoOp::MqReceive {
                owner: caller.clone(),
                queue: resolve_message_queue(op.target_handle, caller_pid, caller)?,
                buffer,
            })
        }
        IoOpcode::ObjectDestroy => {
            let entry = caller.read().resolve_handle_for(op.target_handle, ObjectOperation::Destroy)
                .map_err(|error| handle_lookup_error(error, op.target_handle))?;
            Ok(KernelIoOp::ObjectDestroy {
                object: entry.object,
            })
        }
        IoOpcode::MessageSendAwait => {
            let length = usize::try_from(op.length)
                .map_err(|_| INVALID_POINTER)?;
            if length < size_of::<UserMessage>() {
                return Err(SyscallError::Common(CommonErr::BufferTooSmall, length as u32));
            }
            let backing = resolve_io_buffer_backing(caller, op.buffer)?;
            let buffer = backing
                .create_to_device(op.extra0 as usize, length)
                .map_err(map_io_buffer_error)?;
            let entry = caller.read().resolve_handle_for(op.target_handle, ObjectOperation::Message)
                .map_err(|error| match error {
                    HandleLookupError::Invalid => SyscallError::Message(MsgErr::TargetHandleInvalid, op.target_handle as u32),
                    error => handle_lookup_error(error, op.target_handle),
                })?;
            let target = match &entry.object.payload {
                ObjectPayload::Program(program) => program.clone(),
                _ => {
                    return Err(SyscallError::Message(MsgErr::UnsupportedTargetType, 0));
                }
            };
            let sender_object = process_object(caller_pid, caller)?;
            Ok(KernelIoOp::MessageSendAwait {
                target,
                buffer,
                sender: sender_object,
                sender_pid: caller_pid,
            })
        }
        IoOpcode::TimerWait => Ok(KernelIoOp::TimerWait { timeout_ns: op.offset }),
        IoOpcode::ProcessWait => {
            let entry = caller.read().resolve_handle_for(op.target_handle, ObjectOperation::Wait)
                .map_err(|error| handle_lookup_error(error, op.target_handle))?;
            let ObjectPayload::Program(program) = &entry.object.payload else {
                return Err(invalid_handle(op.target_handle));
            };
            Ok(KernelIoOp::ProcessWait { exited: program.read().exited.clone() })
        }
        IoOpcode::Ioctl => {
            let code = op.flags;
            if !matches!(code, IOCTL_MOUNTMGR_QUERY | IOCTL_MOUNTMGR_LIST_FS | IOCTL_DRIVE_IDENTIFY) {
                return Err(SyscallError::Common(CommonErr::NotImplemented, code));
            }
            let entry = caller.read().resolve_handle_for(op.target_handle, ObjectOperation::Submit)
                .map_err(|error| handle_lookup_error(error, op.target_handle))?;
            let ObjectPayload::Device(target) = &entry.object.payload else {
                return Err(invalid_handle(op.target_handle));
            };
            let backing = resolve_io_buffer_backing(caller, op.buffer)?;
            let buffer = backing.create_from_device(op.extra0 as usize, op.length as usize)
                .map_err(map_io_buffer_error)?;
            Ok(KernelIoOp::Ioctl { target: target.downgrade(), code, buffer })
        }
    }
}

pub(crate) fn sys_print(ptr: *const u8, length: usize) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let bytes = read_bytes(&caller.read().user_memory, ptr as u64, length)?;
    let message = str::from_utf8(&bytes).map_err(|_| SyscallError::Common(CommonErr::InvalidPtr, 1))?;
    print!("{}", message);
    Ok(0)
}

pub(crate) fn sys_destroy_task(task_handle: UserHandle) -> Result<u64, SyscallError> {
    let (caller_pid, caller) = current_process()?;

    let obj = caller.read().resolve_handle_for(task_handle, ObjectOperation::Destroy)
        .map_err(|error| handle_lookup_error(error, task_handle))?.object;
    let th = match &obj.payload {
        ObjectPayload::Thread(th) => th.clone(),
        _ => {
            return Err(SyscallError::Common(CommonErr::InvalidHandle, task_handle as u32));
        }
    };
    if th.inner.read().parent_pid != caller_pid {
        return Err(SyscallError::Common(CommonErr::AccessDenied, task_handle as u32));
    }
    let tid = th.task_id();
    let self_exit = scheduler().get_local_current_task().is_some_and(|task| TaskHandle::ptr_eq(&task, &th));
    if self_exit {
        let main = caller.read().main_thread.as_ref().is_some_and(|task| TaskHandle::ptr_eq(task, &th));
        let _ = OBJECT_MANAGER.unlink_object(&obj);
        obj.mark_dead();
        drop(obj);
        drop(caller);
        if main {
            drop(PROGRAM_MANAGER.kill_program(caller_pid));
        }
        th.terminate();
        return Ok(0);
    }
    match scheduler().delete_task(tid) {
        Ok(_) => {
            let _ = OBJECT_MANAGER.unlink_object(&obj);
            obj.mark_dead();
            Ok(0)
        }
        Err(_) => Err(SyscallError::TaskClass(TaskErr::NotFound, tid as u32)),
    }
}

pub(crate) fn sys_create_task(entry: usize) -> Result<u64, SyscallError> {
    let (caller_pid, caller) = current_process()?;
    let program = caller.read();
    if program.terminating {
        return Err(SyscallError::Common(CommonErr::Closed, 0));
    }
    let entry = read_wire(&program.user_memory, entry as *const usize)?;
    #[cfg(target_arch = "aarch64")]
    if !entry.is_multiple_of(4) {
        return Err(INVALID_POINTER);
    }
    let layout = ActivePlatform::user_virtual_layout();
    if !(layout.start..layout.end).contains(&(entry as u64)) {
        return Err(INVALID_POINTER);
    }
    {
        let _memory = program.user_memory.lock();
        let mapping = resolve_mapping_in_root(program.address_space_root, VirtAddr::new(entry as u64))
            .ok_or(INVALID_POINTER)?;
        if !mapping.user_executable {
            return Err(SyscallError::Common(CommonErr::AccessDenied, 0));
        }
    }
    let mut managed = program.managed_threads.lock();
    managed.try_reserve(1).map_err(|_| NO_MEMORY)?;
    let commit = StackSize::Medium.as_bytes();
    let reserve = program.pe_info.as_ref().map_or(commit, |pe| pe.stack_reserve.max(commit));
    let size = reserve.checked_add(layout.base_page_size).ok_or(NO_MEMORY)?;
    let range = program.tracker.reserve_auto(size).map_err(|_| NO_MEMORY)?;
    let task = Task::new_user_mode(
        entry,
        0,
        range.start().as_u64() + layout.base_page_size..range.end().as_u64(),
        commit,
        &program,
        format!("{} Worker {}", program.title, managed.len()),
        caller_pid,
    )?;
    let base = range.into_allocated_range();
    let result = scheduler().try_add_task_on(task.clone(), None, || NO_MEMORY, |id| {
        let handle = program.publish_resource("Threads", id.to_string(), ObjectPayload::Thread(task.clone()))?;
        managed.push(task);
        Ok(handle)
    });
    if result.is_err() {
        program.unmap_user_vm(base, size as usize)?;
    }
    result
}

pub(crate) fn sys_executor_domain_create(
    config_ptr: *const UserExecutorDomainCreate,
) -> Result<u64, SyscallError> {
    let (caller_pid, caller) = current_process()?;
    let config = read_wire(&caller.read().user_memory, config_ptr)?;
    let domain = GlobalAsyncExecutor::<KernelExecutorPlatform>::global().create_executor_domain(ExecutorDomainConfig {
        weight: if config.weight == 0 {
            DEFAULT_PROCESS_IO_WEIGHT
        } else {
            config.weight
        },
    });
    let user_domain = UserExecutorDomain::new(caller_pid, domain);
    let object = Object::new(ObjectPayload::ExecutorDomain(user_domain));
    checked_handle(caller.read().create_user_handle_for_object(object))
}

pub(crate) fn sys_executor_domain_configure(
    handle: UserHandle,
    update_ptr: *const UserExecutorDomainUpdate,
) -> Result<u64, SyscallError> {
    let (caller_pid, caller) = current_process()?;
    let update = read_wire(&caller.read().user_memory, update_ptr)?;
    if update.fields != USER_EXECUTOR_UPDATE_WEIGHT {
        return Err(SyscallError::Common(CommonErr::InvalidPtr, update.fields));
    }
    let domain = resolve_executor_domain(handle, caller_pid, &caller, ObjectOperation::Configure)?;
    if domain.is_draining() {
        return Err(SyscallError::Common(CommonErr::DomainUnavailable, 0));
    }
    domain.update_config(if update.weight == 0 { DEFAULT_PROCESS_IO_WEIGHT } else { update.weight });
    Ok(0)
}

pub(crate) fn sys_object_query(
    handle: UserHandle,
    information_class: u32,
    output: *mut u8,
    output_len: usize,
) -> Result<u64, SyscallError> {
    let (caller_pid, caller) = current_process()?;
    let entry = match caller.read().resolve_handle_for(handle, ObjectOperation::Observe) {
        Ok(entry) => entry,
        Err(error) => return Err(handle_lookup_error(error, handle)),
    };

    let mut query = ObjectQueryBuffer::new();
    let result = if information_class == ObjectInformationClass::Basic as u32 {
        query.write(&UserObjectBasicInfo {
            object_type: entry.object.tag() as u32,
            reserved: 0,
            granted_interfaces: entry.interface.bits(),
            supported_interfaces: entry.object.behavior().supported_interfaces().bits(),
        })
    } else {
        entry.object.behavior().query(
            ObjectQueryContext { caller_pid },
            information_class,
            &mut query,
        )
    };

    result.map_err(|error| match error {
        ObjectQueryError::UnsupportedClass => SyscallError::Common(CommonErr::NotImplemented, information_class),
        ObjectQueryError::InvalidObject | ObjectQueryError::ResultTooLarge => invalid_handle(handle),
    })?;
    let value = query.as_bytes();
    if output.is_null() || output_len < value.len() {
        return Err(SyscallError::Common(CommonErr::BufferTooSmall, value.len() as u32));
    }
    let program = caller.read();
    let mut memory = program.user_memory.lock();
    if output_len > value.len() {
        memory.validate_user_range(output as u64, output_len, true).map_err(|_| INVALID_POINTER)?;
    }
    memory.write_user(output as u64, value).map_err(|_| INVALID_POINTER)?;
    Ok(0)
}

pub(crate) fn sys_completion_queue_create(
    executor_domain_handle: UserHandle,
    request_capacity: usize,
    completion_capacity: usize,
    flags: u64,
) -> Result<u64, SyscallError> {
    let (caller_pid, caller) = current_process()?;
    let domain = resolve_executor_domain(executor_domain_handle, caller_pid, &caller, ObjectOperation::Submit)?;
    if domain.is_draining() {
        return Err(SyscallError::Common(CommonErr::DomainUnavailable, 0));
    }
    let queue = CompletionQueue::new(caller_pid, domain, request_capacity, completion_capacity, flags)?;
    Ok(caller.read().publish_resource(
        "CompletionQueues",
        guid_to_string(&generate_guid()),
        ObjectPayload::CompletionQueue(queue),
    )?)
}

pub(crate) fn sys_io_enqueue(
    handle: UserHandle,
    op_ptr: *const UserIoOp,
) -> Result<u64, SyscallError> {
    let (pid, caller) = current_process()?;
    let input = read_wire(&caller.read().user_memory, op_ptr)?;
    let queue = resolve_completion_queue(handle, pid, &caller.read().handle_table.read(), ObjectOperation::Submit)?;
    let op = build_kernel_io_op(pid, &caller, input)?;
    let cancellation = queue.submit(op, input.user_token).map_err(|error| error.cause)?;
    Ok(cancellation.into_wire())
}

pub(crate) fn sys_io_enqueue_many(
    handle: UserHandle,
    ops_ptr: *const UserIoOp,
    count: usize,
    out_cancellations: *mut RequestId,
) -> Result<u64, SyscallError> {
    if count == 0 {
        return Ok(0);
    }
    let (pid, caller) = current_process()?;
    let memory = caller.read().user_memory.clone();
    let queue = resolve_completion_queue(handle, pid, &caller.read().handle_table.read(), ObjectOperation::Submit)?;
    let input_size = user_array_size(ops_ptr, count)?;
    let output = {
        let mut guard = memory.lock();
        guard.validate_user_range(ops_ptr as u64, input_size, false).map_err(|_| INVALID_POINTER)?;
        pin_user_buffer(&mut guard, out_cancellations, count, true)?
    };
    for index in 0..count {
        let result = read_wire(&memory, ops_ptr.wrapping_add(index)).and_then(|input| {
            let op = build_kernel_io_op(pid, &caller, input)?;
            let cancellation = queue.submit(op, input.user_token).map_err(|error| error.cause)?;
            Ok(cancellation.into_wire())
        });
        match result {
            Ok(token) => output.write(index * size_of::<RequestId>(), &token.to_ne_bytes())
                .map_err(|_| INVALID_POINTER)?,
            Err(error) if index == 0 => return Err(error),
            Err(_) => return Ok(index as u64),
        }
    }
    Ok(count as u64)
}

pub(crate) fn sys_completion_poll(
    handle: UserHandle,
    out_completions: *mut UserIoCompletion,
    max: usize,
) -> Result<u64, SyscallError> {
    sys_completion_wait(handle, out_completions, max, 0)
}

pub(crate) fn sys_completion_wait(
    handle: UserHandle,
    out_completions: *mut UserIoCompletion,
    max: usize,
    timeout_ns: u64,
) -> Result<u64, SyscallError> {
    if max == 0 {
        return Ok(0);
    }
    let (pid, caller) = current_process()?;
    let queue = {
        let program = caller.read();
        let handles = program.handle_table.read();
        let queue = resolve_completion_queue(handle, pid, &handles, ObjectOperation::Consume)?;
        if timeout_ns != 0 {
            handles.resolve_for(handle, ObjectOperation::Wait).map_err(|error| handle_lookup_error(error, handle))?;
        }
        queue
    };
    let stride = size_of::<UserIoCompletion>();
    let output = pin_user_buffer(&mut caller.read().user_memory.lock(), out_completions, max, true)?;
    let task = scheduler().get_local_current_task().ok_or(SyscallError::TaskClass(TaskErr::NotFound, 0))?;
    let mut batch = [UserIoCompletion::default(); 16];
    let mut total = 0;
    while total < max {
        let limit = (max - total).min(batch.len());
        let timeout = if total == 0 { timeout_ns } else { 0 };
        let count = queue.wait_completions(&mut batch[..limit], timeout, &task, || {
            task.syscall_state.load(Ordering::Acquire) & SYSCALL_EXIT_PENDING != 0
        });
        if count != 0 {
            const { assert!(size_of::<UserIoCompletion>() == 48) };
            let bytes = unsafe { from_raw_parts(batch.as_ptr().cast::<u8>(), count * stride) };
            output.write(total * stride, bytes).map_err(|_| INVALID_POINTER)?;
            total += count;
        }
        if count < limit {
            break;
        }
    }
    Ok(total as u64)
}

pub(crate) fn sys_io_cancel(handle: UserHandle, cancellation: RequestId) -> Result<u64, SyscallError> {
    let (pid, caller) = current_process()?;
    let queue = resolve_completion_queue(handle, pid, &caller.read().handle_table.read(), ObjectOperation::Submit)?;
    queue.cancel_wire(cancellation)?;
    Ok(0)
}

pub(crate) fn sys_get_thread() -> Result<u64, SyscallError> {
    let (pid, caller) = current_process()?;
    let task = scheduler().get_local_current_task().ok_or(SyscallError::TaskClass(TaskErr::NotFound, 0))?;
    let object = OBJECT_MANAGER.process_resource(
        &format!("\\Process\\{}\\Resources\\Threads\\{}", pid, task.task_id()),
        ObjectPayload::Thread(task),
    )?;
    checked_handle(caller.read().create_user_handle_for_object(object))
}

pub(crate) fn sys_mq_request(target: UserHandle, message_ptr: *const UserMessage) -> Result<u64, SyscallError> {
    let (sender_pid, sender_prog) = current_process()?;
    let msg = read_wire(&sender_prog.read().user_memory, message_ptr)?
        .decode().ok_or(SyscallError::Common(CommonErr::InvalidPtr, 1))?;
    let entry = sender_prog.read().resolve_handle_entry(target)
        .ok_or(SyscallError::Message(MsgErr::TargetHandleInvalid, 0))?;
    let operation = if matches!(entry.object.payload, ObjectPayload::Queue(_)) {
        ObjectOperation::Submit
    } else {
        ObjectOperation::Message
    };
    if !entry.object.behavior().matches(entry.interface, operation) {
        return Err(SyscallError::Common(CommonErr::AccessDenied, target as u32));
    }
    match &entry.object.payload {
        ObjectPayload::Program(ph) => {
            let sender = process_object(sender_pid, &sender_prog)?;
            ph.read().receive_message(msg, sender_pid, sender, None)
        }
        ObjectPayload::Queue(queue) => queue.push_message(QueuedMessage {
            message: msg,
            sender: None,
            recipient: None,
            receipt: None,
        }),
        _ => return Err(SyscallError::Message(MsgErr::UnsupportedTargetType, 0)),
    }.map_err(|reason| SyscallError::Message(MsgErr::DeliveryFailed, reason as u32))?;
    Ok(0)
}

pub(crate) fn sys_rule_add(rule_ptr: *const UserRoutingRule) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let rule_u = read_wire(&caller.read().user_memory, rule_ptr)?;
    let Some(msg_id) = MessageId::from_wire(rule_u.msg_kind, rule_u.msg_value) else {
        return Err(SyscallError::Route(RouteErr::InvalidPtr, 1));
    };


    let action = match rule_u.action_type {
        0 => RoutingAction::Block,
        1 => RoutingAction::Allow,
        2 => {
            let entry = caller.read().resolve_handle_for(rule_u.queue_handle, ObjectOperation::Submit)
                .map_err(|error| handle_lookup_error(error, rule_u.queue_handle))?;
            let qh = match &entry.object.payload {
                ObjectPayload::Queue(q) => q.clone(),
                _ => return Err(SyscallError::Route(RouteErr::UnsupportedTargetType, 0)),
            };
            RoutingAction::Reroute(qh)
        }
        3 => return Err(SyscallError::Route(RouteErr::UnsupportedTargetType, 3)),
        _ => return Err(SyscallError::Route(RouteErr::InvalidPtr, 1)),
    };

    let krule = RoutingRule {
        msg_id,
        from_pid: (rule_u.from_pid != 0).then_some(rule_u.from_pid),
        action,
    };

    if !caller.read().add_routing_rule(krule) {
        return Err(SyscallError::Route(RouteErr::DuplicateReroute, 0));
    }
    Ok(0)
}

pub(crate) fn sys_rule_clear(rule_ptr: *const UserRoutingRule) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let rule_u = read_wire(&caller.read().user_memory, rule_ptr)?;
    let Some(msg_id) = MessageId::from_wire(rule_u.msg_kind, rule_u.msg_value) else {
        return Err(SyscallError::Route(RouteErr::InvalidPtr, 1));
    };


    caller.write().clear_routing_rule(
        msg_id,
        if rule_u.from_pid == 0 {
            None
        } else {
            Some(rule_u.from_pid)
        },
    );
    Ok(0)
}

pub(crate) fn sys_get_default_mq_handle() -> Result<u64, SyscallError> {
    let (pid, caller) = current_process()?;
    let (object, _) = default_queue_object(pid, &caller)?;
    checked_handle(caller.read().create_user_handle_for_object(object))
}

pub(crate) fn sys_create_mq() -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    Ok(caller.read().publish_resource(
        "Queues",
        guid_to_string(&generate_guid()),
        ObjectPayload::Queue(Arc::new(MessageQueue::new())),
    )?)
}

pub(crate) fn sys_get_working_dir(target_prog: UserHandle) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;

    let target_arc = if target_prog == 0 {
        caller.clone()
    } else {
        let entry = caller.read().resolve_handle_for(target_prog, ObjectOperation::Observe)
            .map_err(|error| handle_lookup_error(error, target_prog))?;
        let ObjectPayload::Program(program) = &entry.object.payload else {
            return Err(invalid_handle(target_prog));
        };
        program.clone()
    };

    let mut bytes = target_arc.read().working_dir.to_string().into_bytes();
    bytes.push(0);
    let program = caller.read();
    let task = scheduler().get_local_current_task().ok_or(SyscallError::TaskClass(TaskErr::NotFound, 0))?;
    let tls = task.user_tls().ok_or(INVALID_POINTER)?;
    let mut storage = tls.storage.lock();
    let storage = storage.as_mut().ok_or(INVALID_POINTER)?;
    let len = bytes.len() as u64;
    let address = match storage.working_dir.as_ref().and_then(|image| image.range.as_ref()) {
        Some(range) if range.size() >= len => range.start().as_u64(),
        _ => {
            let (base, mapping) = program.allocate_user_data(len, 1)?;
            storage.working_dir = Some(mapping);
            base
        }
    };
    program.user_memory.lock().write_user(address, &bytes).map_err(|_| INVALID_POINTER)?;
    Ok(address)
}

pub(crate) fn sys_object_acquire(
    path_ptr: u64,
    path_len: usize,
    expected_tag: u32,
    interface_bits: u64,
) -> Result<u64, SyscallError> {
    let (caller_pid, caller) = current_process()?;
    let path = copy_user_string(&caller, path_ptr, path_len)?;
    let normalized = path.replace('/', "\\").to_ascii_lowercase();
    if !(normalized == "\\process"
        || normalized.starts_with("\\process\\")
        || normalized == "\\links"
        || normalized.starts_with("\\links\\"))
    {
        return Err(SyscallError::Common(CommonErr::AccessDenied, 0));
    }

    let (object, available) = if normalized.starts_with("\\links\\") {
        match OBJECT_MANAGER.namespace_entry(&path) {
            Ok(entry) => match &entry.payload {
                ObjectPayload::Symlink(link) => (link.target.clone(), link.exposed),
                _ => {
                    return Err(SyscallError::Common(CommonErr::InvalidHandle, 0));
                }
            },
            Err(_) => {
                return Err(SyscallError::Common(CommonErr::InvalidHandle, 0));
            }
        }
    } else {
        match OBJECT_MANAGER.open(&path) {
            Ok(object) => {
                let available = object.behavior().supported_interfaces();
                (object, available)
            }
            Err(_) => {
                return Err(SyscallError::Common(CommonErr::InvalidHandle, 0));
            }
        }
    };
    let Ok(tag) = ObjectTag::try_from(expected_tag) else {
        return Err(SyscallError::Common(CommonErr::InvalidHandle, expected_tag));
    };
    if object.tag() != tag || !object.is_alive() {
        return Err(SyscallError::Common(CommonErr::InvalidHandle, expected_tag));
    }
    if normalized.starts_with("\\process\\") {
        let owner_prefix = format!("\\process\\{}\\", caller_pid);
        if !normalized.starts_with(&owner_prefix) && object.tag() != ObjectTag::Program {
            return Err(SyscallError::Common(CommonErr::AccessDenied, 0));
        }
    }

    let requested = InterfaceMask::new(tag, interface_bits);
    if interface_bits == 0 || !available.contains(requested) {
        return Err(SyscallError::Common(CommonErr::AccessDenied, 0));
    }
    if OBJECT_MANAGER
        .policy()
        .authorize(AccessContext { caller_pid }, object.behavior(), requested)
        .is_err()
    {
        return Err(SyscallError::Common(CommonErr::AccessDenied, 0));
    }

    checked_handle(caller.read().create_user_handle_with_interface(object, requested))
}

pub(crate) fn sys_object_close(handle: UserHandle) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    caller.read().close_user_handle(handle).ok_or_else(|| invalid_handle(handle))?;
    Ok(0)
}

pub(crate) fn sys_object_duplicate(handle: UserHandle, interface_bits: u64) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let mut table = program.handle_table.write();
    let entry = table.resolve_entry(handle).ok_or_else(|| invalid_handle(handle))?;
    let interface = InterfaceMask::new(entry.object.tag(), interface_bits);
    if interface_bits == 0 || !entry.interface.contains(interface) {
        return Err(SyscallError::Common(CommonErr::AccessDenied, handle as u32));
    }
    let object = entry.object.clone();
    table.insert(object, interface).map_err(|_| NO_MEMORY)
}

pub(crate) fn sys_symlink_create(
    name_ptr: u64,
    name_len: usize,
    target_handle: UserHandle,
    exposed_bits: u64,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let relative = copy_user_string(&caller, name_ptr, name_len)?;
    if relative.is_empty()
        || relative.starts_with(['\\', '/'])
        || relative
            .split(['\\', '/'])
            .any(|component| component == "..")
    {
        return Err(SyscallError::Common(CommonErr::AccessDenied, 0));
    }

    let entry = match caller.read().resolve_handle_entry(target_handle) {
        Some(entry) => entry,
        None => {
            return Err(SyscallError::Common(CommonErr::InvalidHandle, target_handle as u32));
        }
    };
    let exposed = InterfaceMask::new(entry.object.tag(), exposed_bits);
    if exposed_bits == 0 || !entry.interface.contains(exposed) {
        return Err(SyscallError::Common(CommonErr::AccessDenied, 0));
    }

    let path = format!("\\Links\\Applications\\{}", relative);
    let control = OBJECT_MANAGER.symlink_object(&path, entry.object, exposed, true)?;
    let interface = InterfaceMask::new(ObjectTag::Symlink, DESTROY_BIT);
    let handle = caller.read().create_user_handle_with_interface(control.clone(), interface);
    if handle == 0 {
        OBJECT_MANAGER.unlink_object(&control)?;
        return Err(NO_MEMORY);
    }
    Ok(handle)
}

pub(crate) fn sys_symlink_withdraw(control_handle: UserHandle) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let entry = caller.read().resolve_handle_entry(control_handle)
        .ok_or_else(|| invalid_handle(control_handle))?;
    if entry.object.tag() != ObjectTag::Symlink
        || !entry.interface.contains(InterfaceMask::new(ObjectTag::Symlink, DESTROY_BIT))
    {
        return Err(invalid_handle(control_handle));
    }
    OBJECT_MANAGER.unlink_object(&entry.object)?;
    Ok(0)
}

pub(crate) fn sys_message_complete(delivery_handle: UserHandle, status: u64, result: u64) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let entry = caller.read().resolve_handle_for(delivery_handle, ObjectOperation::Configure)
        .map_err(|err| handle_lookup_error(err, delivery_handle))?;
    let delivery = entry.object.downcast_arc::<MessageReceipt>()
        .ok_or(SyscallError::Message(MsgErr::UnsupportedTargetType, 0))?;
    if !delivery.0.complete(IoRequestOutput { status, result, extra: 0 }) {
        return Err(invalid_handle(delivery_handle));
    }
    caller.read().close_user_handle(delivery_handle);
    Ok(0)
}
