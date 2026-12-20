use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::str;
use core::sync::atomic::Ordering;
use core::slice::from_raw_parts;
use core::mem::{MaybeUninit, size_of};
use core::ptr::copy_nonoverlapping;
use crate::{format, print};
use crate::executable::security::Security;
use crate::executable::program::{
    HandleTable, HandleLookupError, HandleEntry, PROGRAM_MANAGER, ProgramHandle, UserHandle,
};
use crate::memory::io_buffer::{MappedIoBufferBacking, UserBufferAccess};
use crate::memory::user_pins::{UserMemoryLock, UserMemoryPins, UserRangePin, UserView};
use crate::memory::section::MemorySection;
use crate::memory::paging::layout::align_up_to_base_page;
use crate::memory::paging::stack::StackSize;
use crate::object_manager::behavior::{CONFIGURE_BIT, MAP_BIT, CONSUME_BIT, DESTROY_BIT, OBSERVE_BIT, SUBMIT_BIT, WAIT_BIT};
use crate::object_manager::manager::{
    AccessContext, InterfaceMask, OBJECT_MANAGER, Object, ObjectOperation, ObjectPayload,
    ObjectQueryBuffer, ObjectQueryContext, ObjectQueryError,
};
use crate::platform::{ActivePlatform, PagingPlatform, resolve_mapping_in_root};
use crate::scheduling::runtime::KernelExecutorPlatform;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::{SYSCALL_EXIT_PENDING, Task, TaskHandle};
use crate::structs::completion_queue::{CompletionQueue, CompletionQueueError};
use crate::structs::executor_domain::{DEFAULT_PROCESS_IO_WEIGHT, UserExecutorDomain};
use crate::structs::io_request::message::{Attachment, MessageDelivery, MessageQueue, MessageReceipt, MessageSend, Packet, QueueLayout};
use crate::structs::io_request::request::{
    FileObject, IoOpcode, IoRequestOutput, KernelIoOp, RequestId, UserIoCompletion, UserIoOp,
    UserPathDescriptor,
};
use crate::util::generate_guid;
use kernel_executor::global_async::{ExecutorDomainConfig, GlobalAsyncExecutor};
use kernel_abi::arch::INSTRUCTION_ALIGNMENT;
use kernel_types::guid_to_string;
use kernel_types::arch::VirtAddr;
use kernel_types::dma::IoBufferError;
use kernel_types::executor::{
    USER_EXECUTOR_UPDATE_WEIGHT, UserExecutorDomainCreate, UserExecutorDomainUpdate,
};
use kernel_types::fs::{OpenFlags, OpenFlagsMask, Path};
use kernel_types::io::{IoRoute, IoTarget};
use kernel_types::device::{DeviceAccess, DeviceObject};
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
pub(crate) enum SyscallError {
    Common(CommonErr, u32),
    TaskClass(TaskErr, u32),
    File(FileErr, u32),
    Message(MsgErr, u32),
    Program(ProgErr, u32),
    Memory(MemErr, u32),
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

unsafe impl UserWire for Attachment {}
unsafe impl UserWire for UserExecutorDomainCreate {}
unsafe impl UserWire for UserExecutorDomainUpdate {}
unsafe impl UserWire for MessageSend {}
unsafe impl UserWire for QueueLayout {}
unsafe impl UserWire for UserIoOp {}
unsafe impl UserWire for UserPathDescriptor {}
unsafe impl UserWire for usize {}
unsafe impl UserWire for u64 {}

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

fn checked_handle(handle: UserHandle) -> Result<UserHandle, SyscallError> {
    if handle == 0 { Err(NO_MEMORY) } else { Ok(handle) }
}

#[inline]
fn resolve_with_working_dir(caller: &ProgramHandle, raw: &str) -> Result<Path, SyscallError> {
    let base = caller.read().working_dir.clone();
    let mut path = Path::parse(raw, Some(&base)).map_err(|_| SyscallError::File(FileErr::PathInvalid, 0))?;
    path.normalize();
    Ok(path)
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
        ObjectPayload::File(file) if file.flags.contains(OpenFlags::ReadWrite) || file.flags.contains(OpenFlags::WriteOnly) => Ok(file.clone()),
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
    caller: &ProgramHandle,
    operation: ObjectOperation,
) -> Result<Arc<MessageQueue>, SyscallError> {
    let entry = caller
        .read()
        .resolve_handle_for(handle, operation)
        .map_err(|error| handle_lookup_error(error, handle))?;
    match &entry.object.payload {
        ObjectPayload::Queue(queue) if !queue.system || operation == ObjectOperation::Consume => {
            Ok(queue.clone())
        }
        _ => Err(invalid_handle(handle)),
    }
}

fn prepare_packet(
    pid: u64,
    caller: &ProgramHandle,
    ptr: *const MessageSend,
    wait: bool,
) -> Result<Packet, SyscallError> {
    let program = caller.read();
    let wire = read_wire(&program.user_memory, ptr)?;
    if wire.length > 1048576 || wire.count > 16 || wire.reserved != 0 {
        return Err(SyscallError::Common(CommonErr::ResourceExhausted, 0));
    }
    let data = if wire.length == 0 {
        Vec::new()
    } else {
        read_bytes(&program.user_memory, wire.data, wire.length as usize)?
    };
    let mut handles = Vec::new();
    handles
        .try_reserve_exact(wire.count as usize + usize::from(wait))
        .map_err(|_| NO_MEMORY)?;
    for index in 0..wire.count {
        let address = wire
            .handles
            .checked_add(index as u64 * size_of::<Attachment>() as u64)
            .ok_or(INVALID_POINTER)?;
        let spec = read_wire(&program.user_memory, address as *const Attachment)?;
        let entry = program
            .resolve_handle_for(spec.handle, ObjectOperation::Transfer)
            .map_err(|error| handle_lookup_error(error, spec.handle))?;
        let interface = InterfaceMask::new(entry.object.tag(), spec.rights);
        let allowed = match &entry.object.payload {
            ObjectPayload::Queue(queue) => !queue.system && spec.rights == SUBMIT_BIT,
            ObjectPayload::MappingTarget(view) => view.is_live() && spec.rights == MAP_BIT,
            _ => false,
        };
        if !allowed || !entry.interface.contains(interface) || !entry.object.is_alive() {
            return Err(SyscallError::Common(CommonErr::AccessDenied, index));
        }
        handles.push(HandleEntry {
            object: entry.object,
            interface,
        });
    }
    let delivery = wait.then(MessageDelivery::new);
    if let Some(delivery) = &delivery {
        handles.push(HandleEntry {
            object: Object::new(ObjectPayload::Generic(Arc::new(MessageReceipt(delivery.clone())))),
            interface: InterfaceMask::new(ObjectTag::Generic, CONFIGURE_BIT),
        });
    }
    Ok(Packet {
        sender: pid,
        kind: wire.kind,
        data,
        handles,
        delivery,
    })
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
        if !file.flags.contains(OpenFlags::ReadWrite)
            && !file.flags.contains(if opcode == IoOpcode::FileRead { OpenFlags::ReadOnly } else { OpenFlags::WriteOnly }) {
            return Err(SyscallError::Common(CommonErr::AccessDenied, 0));
        }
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

fn check_file_change(path: &Path) -> Result<(), SyscallError> {
    let raw = path.as_str();
    let root = raw
        .split('/')
        .find(|component| !component.is_empty() && !component.ends_with(':'))
        .unwrap_or("");
    if raw
        .split('/')
        .any(|part| !part.is_empty() && part.trim_end_matches([' ', '.']).is_empty())
        || root.is_empty()
        || root.trim_end_matches([' ', '.']).eq_ignore_ascii_case("bin")
        || root.trim_end_matches([' ', '.']).eq_ignore_ascii_case("system")
    {
        return Err(SyscallError::Common(CommonErr::AccessDenied, 0));
    }
    Ok(())
}

fn build_kernel_io_op(
    caller_pid: u64,
    caller: &ProgramHandle,
    op: UserIoOp,
) -> Result<KernelIoOp, SyscallError> {
    let opcode = IoOpcode::from_raw(op.opcode)
        .ok_or_else(|| SyscallError::Common(CommonErr::NotImplemented, op.opcode))?;

    match opcode {
        IoOpcode::FileOpen => {
            let path = copy_user_string(caller, op.buffer, op.length as usize)?;

            let path = resolve_with_working_dir(caller, &path)?;
            let flags = OpenFlagsMask::from_bits(op.flags);
            if !flags.contains(OpenFlags::ReadOnly)
                || flags.contains(OpenFlags::Create)
                || flags.contains(OpenFlags::CreateNew)
            {
                check_file_change(&path)?;
            }
            Ok(KernelIoOp::FileOpen {
                owner_pid: caller_pid,
                owner: caller.clone(),
                path,
                flags,
            })
        }
        IoOpcode::Launch => {
            let raw = copy_user_string(caller, op.buffer, op.length as usize)?;
            let program = caller.read();
            let (path, service) = match op.flags {
                0 => (
                    Path::parse(&raw, Some(&program.working_dir)).map_err(|_| INVALID_POINTER)?,
                    None,
                ),
                1 => {
                    let (image, service) = program
                        .security
                        .begin_service(&raw.to_ascii_lowercase())
                        .ok_or(SyscallError::Common(CommonErr::AccessDenied, 0))?;
                    (image, Some(service))
                }
                _ => return Err(INVALID_POINTER),
            };
            let security = Security {
                session: program.security.session.clone(),
                supervisor: false,
                service,
                elevated: false,
                parent: program
                    .system_queue
                    .lock()
                    .as_ref()
                    .map(Arc::downgrade)
                    .unwrap_or_default(),
            };
            Ok(KernelIoOp::Launch {
                owner: caller.clone(),
                path,
                security,
            })
        }
        IoOpcode::SignalReady => {
            let program = caller.read();
            let ready = if program.security.supervisor {
                program.security.session.ready.clone()
            } else {
                program
                    .security
                    .service
                    .as_ref()
                    .ok_or(SyscallError::Common(CommonErr::AccessDenied, 0))?
                    .ready
                    .clone()
            };
            Ok(KernelIoOp::SignalReady { ready })
        }
        IoOpcode::WaitReady => {
            let ready = if op.target_handle == 0 {
                caller.read().security.session.ready.clone()
            } else {
                let entry = caller
                    .read()
                    .resolve_handle_for(op.target_handle, ObjectOperation::Wait)
                    .map_err(|error| handle_lookup_error(error, op.target_handle))?;
                let ObjectPayload::Program(child) = &entry.object.payload else {
                    return Err(invalid_handle(op.target_handle));
                };
                child
                    .read()
                    .security
                    .service
                    .as_ref()
                    .ok_or_else(|| invalid_handle(op.target_handle))?
                    .ready
                    .clone()
            };
            Ok(KernelIoOp::WaitReady { ready })
        }
        IoOpcode::ModuleLoad => {
            if op.flags != 0 || op.target_handle != 0 {
                return Err(INVALID_POINTER);
            }
            let path = copy_user_string(caller, op.buffer, op.length as usize)?;
            let count = usize::try_from(op.extra1).map_err(|_| INVALID_POINTER)?;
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

            let path = resolve_with_working_dir(caller, &path)?;
            check_file_change(&path)?;
            Ok(KernelIoOp::FileDeletePath { path })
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
        IoOpcode::MqWait => Ok(KernelIoOp::MqWait {
            queue: resolve_message_queue(op.target_handle, caller, ObjectOperation::Consume)?,
            observed: op.offset,
        }),
        IoOpcode::ObjectDestroy => {
            let entry = caller
                .read()
                .resolve_handle_for(op.target_handle, ObjectOperation::Destroy)
                .map_err(|error| handle_lookup_error(error, op.target_handle))?;
            Ok(KernelIoOp::ObjectDestroy { object: entry.object })
        }
        IoOpcode::MessageSendAwait | IoOpcode::MessageSend => Ok(KernelIoOp::MessageSend {
            queue: resolve_message_queue(op.target_handle, caller, ObjectOperation::Submit)?,
            packet: prepare_packet(
                caller_pid,
                caller,
                op.buffer as *const MessageSend,
                op.opcode == IoOpcode::MessageSendAwait as u32,
            )?,
        }),
        IoOpcode::TimerWait => Ok(KernelIoOp::TimerWait {
            timeout_ns: op.offset,
        }),
        IoOpcode::ProcessWait => {
            let entry = caller
                .read()
                .resolve_handle_for(op.target_handle, ObjectOperation::Wait)
                .map_err(|error| handle_lookup_error(error, op.target_handle))?;
            let ObjectPayload::Program(program) = &entry.object.payload else {
                return Err(invalid_handle(op.target_handle));
            };
            Ok(KernelIoOp::ProcessWait {
                exited: program.read().exited.clone(),
            })
        }
        IoOpcode::Ioctl => {
            let code = op.flags;
            let entry = caller
                .read()
                .resolve_handle_entry(op.target_handle)
                .ok_or_else(|| invalid_handle(op.target_handle))?;
            let ObjectPayload::Device(target) = &entry.object.payload else {
                return Err(invalid_handle(op.target_handle));
            };
            let declared = |device: &Arc<DeviceObject>| {
                device
                    .user_ioctls
                    .iter()
                    .find(|(id, _)| *id == code)
                    .map(|(_, access)| (IoTarget::exact(device), *access))
            };
            let (target, access) = match target
                .resolve_stack()
                .map_err(|_| invalid_handle(op.target_handle))?
            {
                IoRoute::Single(device) => declared(&device),
                IoRoute::Stack { layers, index } => layers[..=index]
                    .iter()
                    .rev()
                    .find_map(|layer| declared(&layer.device)),
            }
            .ok_or(SyscallError::Common(CommonErr::NotImplemented, code))?;
            let operation = match access {
                DeviceAccess::Observe => ObjectOperation::Observe,
                DeviceAccess::Submit => ObjectOperation::Submit,
                DeviceAccess::Consume => ObjectOperation::Consume,
                DeviceAccess::Configure => ObjectOperation::Configure,
                DeviceAccess::AcquireMemory => ObjectOperation::AcquireMemory,
            };
            if !entry.object.is_alive() || !entry.object.behavior().matches(entry.interface, operation) {
                return Err(SyscallError::Common(CommonErr::AccessDenied, code));
            }
            if op.extra1 > 65536 {
                return Err(INVALID_POINTER);
            }
            let input = if op.extra1 == 0 {
                Vec::new()
            } else {
                read_bytes(&caller.read().user_memory, op.offset, op.extra1 as usize)?
            };
            let buffer = if op.length == 0 {
                None
            } else {
                let backing = resolve_io_buffer_backing(caller, op.buffer)?;
                Some(
                    backing
                        .create_from_device(op.extra0 as usize, op.length as usize)
                        .map_err(map_io_buffer_error)?,
                )
            };
            Ok(KernelIoOp::Ioctl {
                target,
                code,
                input,
                buffer,
                owner: caller.clone(),
                access,
            })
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
    if !(entry as u64).is_multiple_of(INSTRUCTION_ALIGNMENT) {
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

fn write_wire<T: UserWire>(pin: &UserRangePin, value: &T) -> Result<(), SyscallError> {
    let bytes = unsafe { from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) };
    pin.write(0, bytes).map_err(|_| INVALID_POINTER)
}

pub(crate) fn sys_mq_request(target: UserHandle, ptr: *const MessageSend) -> Result<u64, SyscallError> {
    let (pid, caller) = current_process()?;
    let queue = resolve_message_queue(target, &caller, ObjectOperation::Submit)?;
    let packet = prepare_packet(pid, &caller, ptr, false)?;
    queue.post(packet).map_err(|error| match error {
        PageMapError::NoMemory => NO_MEMORY,
        _ => SyscallError::Message(MsgErr::DeliveryFailed, 0),
    })?;
    Ok(0)
}

pub(crate) fn sys_mq_claim(
    target: UserHandle,
    sequence: u64,
    output: *mut u64,
    count: usize,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let queue = resolve_message_queue(target, &caller, ObjectOperation::Consume)?;
    if !(1..=17).contains(&count) {
        return Err(INVALID_POINTER);
    }
    let program = caller.read();
    let pin = pin_user_buffer(&mut program.user_memory.lock(), output, count, true)?;
    let mut table = program.handle_table.write();
    queue
        .claim(sequence, |entries| {
            if count != entries.len() {
                return Err(());
            }
            let mut handles = [0u64; 17];
            for (index, entry) in entries.iter().enumerate() {
                let Ok(handle) = table.insert(entry.object.clone(), entry.interface) else {
                    for &handle in &handles[..index] {
                        table.close(handle);
                    }
                    return Err(());
                };
                handles[index] = handle;
            }
            let bytes = unsafe { from_raw_parts(handles.as_ptr().cast(), count * size_of::<u64>()) };
            if pin.write(0, bytes).is_err() {
                for &handle in &handles[..count] {
                    table.close(handle);
                }
                return Err(());
            }
            Ok(count as u64)
        })
        .map_err(|_| SyscallError::Message(MsgErr::NoMessageInQueue, 0))
}

pub(crate) fn sys_mq_notify(target: UserHandle, output: *mut QueueLayout) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let queue = resolve_message_queue(target, &caller, ObjectOperation::Consume)?;
    let program = caller.read();
    let pin = if output.is_null() {
        None
    } else {
        Some(pin_user_buffer(&mut program.user_memory.lock(), output, 1, true)?)
    };
    let layout = queue
        .notify(&program.tracker, pin.is_some())
        .map_err(|_| invalid_handle(target))?;
    if let Some(pin) = pin {
        write_wire(&pin, &layout)?;
    }
    Ok(0)
}

pub(crate) fn sys_system_mq(output: *mut QueueLayout) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let pin = pin_user_buffer(&mut program.user_memory.lock(), output, 1, true)?;
    let system = program.system_queue.lock();
    let queue = system
        .as_ref()
        .ok_or(SyscallError::Common(CommonErr::Closed, 0))?;
    write_wire(&pin, &queue.layout().ok_or(INVALID_POINTER)?)?;
    checked_handle(program.create_user_handle_with_interface(
        Object::new(ObjectPayload::Queue(queue.clone())),
        InterfaceMask::new(ObjectTag::Queue, OBSERVE_BIT | CONSUME_BIT),
    ))
}

pub(crate) fn sys_create_mq(slots: u32, bytes: u32, output: *mut QueueLayout) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let pin = pin_user_buffer(&mut program.user_memory.lock(), output, 1, true)?;
    let mut queues = program.queues.lock();
    queues.retain(|q| q.strong_count() != 0);
    queues.try_reserve(1).map_err(|_| NO_MEMORY)?;
    let queue = MessageQueue::create(&program.user_memory, &program.tracker, slots, bytes, false)?;
    write_wire(&pin, &queue.layout().ok_or(INVALID_POINTER)?)?;
    queues.push(Arc::downgrade(&queue));
    checked_handle(program.create_user_handle_for_object(Object::new(ObjectPayload::Queue(queue))))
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
        if !normalized.starts_with(&owner_prefix) && (object.tag() != ObjectTag::Program || interface_bits & !(OBSERVE_BIT | WAIT_BIT) != 0) {
            return Err(SyscallError::Common(CommonErr::AccessDenied, 0));
        }
    }

    if tag == ObjectTag::Device {
        let program = caller.read();
        let allowed = program.security.device_access(&normalized);
        if interface_bits & !allowed != 0 {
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
    if interface_bits == 0 || !entry.object.is_alive() || !entry.interface.contains(interface) {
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
    if !entry.object.behavior().matches(entry.interface, ObjectOperation::Transfer)
        || exposed_bits != SUBMIT_BIT || !matches!(&entry.object.payload, ObjectPayload::Queue(queue) if !queue.system)
        || !entry.interface.contains(exposed) {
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

pub(crate) fn sys_section_create(bytes: u64) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let section = MemorySection::allocate(bytes)?;
    checked_handle(
        caller
            .read()
            .create_user_handle_for_object(Object::new(ObjectPayload::MemorySection(section))),
    )
}

pub(crate) fn sys_view_reserve(bytes: u64, address: *mut u64) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let pin = pin_user_buffer(&mut program.user_memory.lock(), address, 1, true)?;
    let view = UserView::reserve(
        &program.user_memory,
        &program.tracker,
        align_up_to_base_page(bytes).ok_or(NO_MEMORY)?,
    )?;
    write_wire(&pin, &view.address.as_u64())?;
    checked_handle(
        program.create_user_handle_for_object(Object::new(ObjectPayload::MappingTarget(Arc::new(view)))),
    )
}

pub(crate) fn sys_section_map(section: UserHandle, view: UserHandle, mode: u32) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let source = program
        .resolve_handle_for(section, ObjectOperation::Map)
        .map_err(|error| handle_lookup_error(error, section))?;
    let target = program
        .resolve_handle_for(view, ObjectOperation::Map)
        .map_err(|error| handle_lookup_error(error, view))?;
    let ObjectPayload::MemorySection(section) = &source.object.payload else {
        return Err(invalid_handle(section));
    };
    let ObjectPayload::MappingTarget(view) = &target.object.payload else {
        return Err(invalid_handle(view));
    };
    match mode {
        0 => {
            section.unmap(view)?;
            Ok(0)
        }
        1 | 2 => Ok(section.map(view.clone(), mode == 2)?),
        _ => Err(INVALID_POINTER),
    }
}

pub(crate) fn sys_service_list(output: *mut u8, capacity: usize) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    if !program.security.supervisor {
        return Err(SyscallError::Common(CommonErr::AccessDenied, 0));
    }
    let mut bytes = Vec::new();
    for (name, config) in &program.security.session.services {
        bytes.push(if config.boot { b'0' } else { b'1' });
        bytes.push(b' ');
        bytes.extend_from_slice(name.as_bytes());
        for dep in &config.dependencies {
            bytes.push(b' ');
            bytes.extend_from_slice(dep.as_bytes());
        }
        bytes.push(b'\n');
    }
    if capacity >= bytes.len() && !bytes.is_empty() {
        let pin = pin_user_buffer(&mut program.user_memory.lock(), output, bytes.len(), true)?;
        pin.write(0, &bytes).map_err(|_| INVALID_POINTER)?;
    }
    Ok(bytes.len() as u64)
}

pub(crate) fn sys_service_publish(
    name: u64,
    length: usize,
    queue: UserHandle,
    private: u32,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    if length == 0 || length > 128 || private > 1 {
        return Err(INVALID_POINTER);
    }
    let endpoint = copy_user_string(&caller, name, length)?.to_ascii_lowercase();
    if !endpoint
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(INVALID_POINTER);
    }
    let program = caller.read();
    let service = program
        .security
        .service
        .as_ref()
        .ok_or(SyscallError::Common(CommonErr::AccessDenied, 0))?;
    let mut endpoints = service.endpoints.lock();
    if queue == 0 {
        endpoints.remove(&endpoint);
        return Ok(0);
    }
    let entry = program
        .resolve_handle_for(queue, ObjectOperation::Consume)
        .map_err(|error| handle_lookup_error(error, queue))?;
    if !entry
        .interface
        .contains(InterfaceMask::new(ObjectTag::Queue, SUBMIT_BIT))
        || !matches!(&entry.object.payload, ObjectPayload::Queue(q) if !q.system && !q.is_closed())
    {
        return Err(invalid_handle(queue));
    }
    endpoints.insert(endpoint, (Arc::downgrade(&entry.object), private == 1));
    Ok(0)
}

pub(crate) fn sys_service_connect(name: u64, length: usize) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    if length > 257 {
        return Err(INVALID_POINTER);
    }
    let path = copy_user_string(&caller, name, length)?.to_ascii_lowercase();
    let (service, endpoint) = path.split_once('/').ok_or(INVALID_POINTER)?;
    let program = caller.read();
    let service = program
        .security
        .session
        .running
        .lock()
        .get(service)
        .and_then(|weak| weak.upgrade())
        .ok_or(SyscallError::Common(CommonErr::Closed, 0))?;
    if service.ready.get() != Some(&true) {
        return Err(SyscallError::Common(CommonErr::Closed, 0));
    }
    let endpoints = service.endpoints.lock();
    let (weak, private) = endpoints
        .get(endpoint)
        .ok_or(SyscallError::Common(CommonErr::Closed, 0))?;
    if *private && !program.security.supervisor {
        return Err(SyscallError::Common(CommonErr::AccessDenied, 0));
    }
    let object = weak
        .upgrade()
        .filter(|object| {
            object.is_alive() && matches!(&object.payload, ObjectPayload::Queue(queue) if !queue.is_closed())
        })
        .ok_or(SyscallError::Common(CommonErr::Closed, 0))?;
    checked_handle(
        program.create_user_handle_with_interface(object, InterfaceMask::new(ObjectTag::Queue, SUBMIT_BIT)),
    )
}
