use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::ready;
use core::str;
use core::sync::atomic::{AtomicU32, Ordering};
use core::slice::from_raw_parts;
use core::mem::{MaybeUninit, size_of};
use core::task::Poll;
use crate::{format, print, vec};
use crate::drivers::pnp::{install, manager::PNP_MANAGER};
use crate::error::error;
use crate::file_system::{access, acl};
use user_acl::{FileRights, QUERY_SECURITY, SET_SECURITY, EFFECTIVE_ACCESS, SET_OWNER, SecurityDescriptor};
use crate::registry::{Edit, WATCHES, reg};
use crate::security::{SYSTEM_GROUP, SYSTEM_USER, Launch, Principal, Security, SecurityContext};
use crate::executable::program::{
    BoundIo, HandleRead, HandleLookupError, HandleEntry, IoBinding, PROGRAM_MANAGER, Program, ProgramHandle,
};
use crate::memory::io_buffer::MappedIoBufferBacking;
use crate::memory::user_pins::{PrivateMemory, UserMemoryLock, UserMemoryPins, UserRangePin, UserView};
use crate::memory::section::MemorySection;
use crate::memory::paging::layout::align_up_to_base_page;
use crate::memory::paging::stack::StackSize;
use crate::object_manager::manager::{
    OBJECT_MANAGER, Object, ObjectBehavior, ObjectPayload,
    ObjectQueryBuffer, ObjectQueryContext, ObjectQueryError,
};
use crate::object_manager::namespace::resource_path;
use crate::platform::{ActivePlatform, PagingPlatform, resolve_mapping_in_root};
use crate::scheduling::runtime::{KernelExecutorPlatform, yield_now};
use crate::scheduling::scheduler::{Timer, TimerWake, scheduler};
use crate::scheduling::reclaim::ReclaimNode;
use crate::scheduling::rcu::ReadGuard;
use crate::scheduling::task::{Task, TaskHandle, UserStack, UserThread};
use crate::structs::completion_queue::{
    CompletionQueue, CompletionQueueError, CompletionTarget, SubmissionQueue,
};
use crate::structs::executor_domain::{DEFAULT_PROCESS_IO_WEIGHT, UserExecutorDomain};
use crate::structs::io_request::message::{MessageDelivery, MessageQueue, MessageReceipt, Packet, PostError};
use crate::structs::io_request::request::{
    FileAction, IoRequestOutput, KernelIoOp,
    run_file_flush, run_file_read, run_file_write,
};
use crate::sync_platform::bounded_mpmc_channel;
use crate::static_handlers::kernel_monotonic_ns;
use crate::util::{boot_info, nul_position};
use kernel_executor::runtime::{CallerFrame, PORT_BATCH_SIZE, spawn_detached};
use kernel_abi::Optional;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use registry_format::{Key, Message, SetValue};
use spin::{Mutex, Once};
use kernel_executor::global_async::{ExecutorDomainConfig, GlobalAsyncExecutor};
use kernel_abi::arch::INSTRUCTION_ALIGNMENT;
use kernel_types::arch::VirtAddr;
use kernel_types::dma::{FromDevice, IoBufferError, OwnedIoBufferBacking, ToDevice};
use kernel_types::error::{FileErrorKind, DriverErrorKind, ErrorKind, KernelError, RegistryErrorKind};
use kernel_types::fs::Path;
use kernel_types::object_manager::OmError;
use kernel_types::status::PageMapError;
use user_types::executor::{
    EXECUTOR_UPDATE_WEIGHT as USER_EXECUTOR_UPDATE_WEIGHT,
    ExecutorDomainCreate as UserExecutorDomainCreate, ExecutorDomainUpdate as UserExecutorDomainUpdate,
};
use user_types::fs::OpenFlagsMask;
use user_types::io::{
    IO_BATCH_DESCRIPTOR, IO_BATCH_INDIRECT, IoOpcode, MAX_IOCTL_INPUT, RequestId,
    BufferAccess as UserBufferAccess, IoBatch as UserIoBatch, IoCompletion as UserIoCompletion,
    IoOp as UserIoOp, PathDescriptor as UserPathDescriptor,
};
use user_types::memory::{SECTION_READ_ONLY, SECTION_READ_WRITE, SECTION_UNMAP};
use user_types::message::{
    Attachment, MAX_ATTACHMENTS, MAX_CLAIM_HANDLES, MAX_MESSAGE_BYTES, MQ_DIRECT, MessageSend, NO_OVERFLOW, QueueConfig, QueueLayout,
};
use user_types::object::{
    DEVICE_RIGHTS, DIRECTORY_RIGHTS, MAX_EXPORT_NAME, MAX_OBJECT_NAME, DeviceInterfaceId,
    ObjectInformationClass, ObjectRights, ObjectTag,
    PRINCIPAL_EVERYONE, PRINCIPAL_GROUP, PRINCIPAL_IDENTITY, PRINCIPAL_IDENTITY_ID, PRINCIPAL_PROCESS, PRINCIPAL_USER,
    RawHandle as UserHandle, ObjectBasicInfo as UserObjectBasicInfo, PrincipalDescriptor as UserPrincipal,
};
use user_types::device::display::ADAPTER_INTERFACE;
use user_types::security::{DeviceGrant, MAX_DEVICE_GRANTS, MAX_IMAGE_BYTES, Privileges, SecurityContextCreate};
use user_types::startup::{
    ExitReason, ImageIntegrity, MAX_STARTUP_BYTES, ProcessExitStatus, ProcessLaunch, STDIN, SystemInfo, WallTime,
};
use user_types::status::{WAIT_CHANGED, WAIT_TIMEOUT, WAIT_WOKEN};
use user_types::status::{CommonErr, FileErr, FileStatus, MemErr, MsgErr, ProgErr, RegistryErr, SyscallError, TaskErr};
use user_types::syscall::{
    IO_ARGUMENT_COUNT, IO_SUBMIT_DESCRIPTOR, IO_SUBMIT_QUEUE, MAX_DRIVER_MANIFEST_BYTES,
    MAX_REGISTRY_EDITS, MAX_REGISTRY_KEY_BYTES,
};

mod exception;
mod image;

pub(crate) use exception::{sys_exception_continue, sys_exception_raise, sys_exception_read, sys_exception_unhandled};
pub(crate) use image::{sys_image_acquire, sys_image_context_create};

impl From<CompletionQueueError> for SyscallError {
    fn from(error: CompletionQueueError) -> Self {
        Self::Common(match error {
            CompletionQueueError::InvalidCapacity => CommonErr::InvalidPtr,
            CompletionQueueError::CompletionQueueFull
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
const ACCESS_DENIED: SyscallError = SyscallError::Common(CommonErr::AccessDenied, 0);
const NO_MEMORY: SyscallError = SyscallError::Memory(MemErr::AllocFailed, 0);

unsafe trait UserWire {}

unsafe impl UserWire for Attachment {}
unsafe impl UserWire for SecurityContextCreate {}
unsafe impl UserWire for DeviceGrant {}
unsafe impl UserWire for ImageIntegrity {}
unsafe impl UserWire for ProcessLaunch {}
unsafe impl UserWire for UserExecutorDomainCreate {}
unsafe impl UserWire for UserExecutorDomainUpdate {}
unsafe impl UserWire for MessageSend {}
unsafe impl UserWire for QueueConfig {}
unsafe impl UserWire for QueueLayout {}
unsafe impl UserWire for UserIoBatch {}
unsafe impl UserWire for UserIoOp {}
unsafe impl UserWire for UserPrincipal {}
unsafe impl UserWire for UserPathDescriptor {}
unsafe impl UserWire for SystemInfo {}
unsafe impl UserWire for WallTime {}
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
        memory.lock().copy_from_user(ptr as u64, value.as_mut_ptr().cast(), size)
            .map_err(|_| INVALID_POINTER)?;
        Ok(value.assume_init())
    }
}

fn read_bytes(memory: &Arc<UserMemoryPins>, addr: u64, len: usize) -> Result<Vec<u8>, SyscallError> {
    let mut memory = memory.lock();
    if len as u64 > ActivePlatform::BASE_PAGE_SIZE {
        memory.validate_user_range(addr, len, false).map_err(|_| INVALID_POINTER)?;
    }
    let mut bytes = Vec::<u8>::new();
    bytes.try_reserve_exact(len).map_err(|_| NO_MEMORY)?;
    unsafe {
        memory.copy_from_user(addr, bytes.as_mut_ptr(), len).map_err(|_| INVALID_POINTER)?;
        bytes.set_len(len);
    }
    Ok(bytes)
}

fn copy_user_string(caller: &ProgramHandle, addr: u64, len: usize) -> Result<String, SyscallError> {
    let mut bytes = read_bytes(&caller.read().user_memory, addr, len)?;
    if let Some(end) = nul_position(&bytes) {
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

fn syscall_context(task: &TaskHandle) -> Result<(&UserStack, u64, HandleRead<'_>), SyscallError> {
    let stack = task.user_stack().ok_or(SyscallError::TaskClass(TaskErr::NotFound, 0))?;
    let handles = stack.handles.read();
    let pid = stack.handles.owner_pid.load(Ordering::Acquire);
    if pid == u64::MAX {
        return Err(SyscallError::Common(CommonErr::Closed, 0));
    }
    Ok((stack, pid, handles))
}

fn resolve_completion_queue(
    handle: UserHandle,
    caller_pid: u64,
    handles: &HandleRead<'_>,
    required: ObjectRights,
) -> Result<Arc<CompletionQueue>, SyscallError> {
    let guard = ReadGuard::new();
    let entry = handles
        .borrow_for(handle, required, &guard)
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

fn resolve_file_object(handle: UserHandle, caller: &ProgramHandle, write: bool) -> Result<Arc<Object>, SyscallError> {
    let program = caller.read();
    let handles = program.handle_table.read();
    let required = if write {
        ObjectRights::SUBMIT | ObjectRights::CONFIGURE | ObjectRights::WRITE_DATA
    } else {
        ObjectRights::SUBMIT
    };
    let entry = handles.resolve_for(handle, required)
        .map_err(|error| handle_lookup_error(error, handle))?;
    match &entry.object.payload {
        ObjectPayload::File(_) => Ok(entry.object),
        _ => Err(invalid_handle(handle)),
    }
}

fn resolve_io_buffer_backing(
    caller: &ProgramHandle,
    handle: UserHandle,
) -> Result<Arc<Object>, SyscallError> {
    let program = caller.read();
    let handles = program.handle_table.read();
    let entry = handles.resolve_for(handle, ObjectRights::SUBMIT)
        .map_err(|error| handle_lookup_error(error, handle))?;
    match &entry.object.payload {
        ObjectPayload::IoBufferBacking(_) => Ok(entry.object),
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
    if program.terminating {
        return Err(SyscallError::Common(CommonErr::Closed, 0));
    }
    checked_handle(program.create_private_handle(ObjectPayload::IoBufferBacking(backing)))
}

fn resolve_executor_domain(
    handle: UserHandle,
    caller_pid: u64,
    caller: &ProgramHandle,
    required: ObjectRights,
) -> Result<Arc<UserExecutorDomain>, SyscallError> {
    let entry = caller.read().resolve_handle_for(handle, required)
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
    handles: &HandleRead<'_>,
    required: ObjectRights,
) -> Result<Arc<MessageQueue>, SyscallError> {
    let guard = ReadGuard::new();
    let entry = handles
        .borrow_for(handle, required, &guard)
        .map_err(|error| handle_lookup_error(error, handle))?;
    match &entry.object.payload {
        ObjectPayload::Queue(queue) if queue.owner_pid.is_some() || required == ObjectRights::CONSUME => {
            Ok(queue.clone())
        }
        _ => Err(invalid_handle(handle)),
    }
}

fn prepare_packet(
    pid: u64,
    handles: &HandleRead<'_>,
    memory: &Arc<UserMemoryPins>,
    wire: MessageSend,
    wait: bool,
) -> Result<Packet, SyscallError> {
    if wire.length > MAX_MESSAGE_BYTES || wire.count > MAX_ATTACHMENTS || wire.reserved & !NO_OVERFLOW != 0 {
        return Err(SyscallError::Common(CommonErr::ResourceExhausted, 0));
    }
    let mut attachments = Vec::new();
    attachments
        .try_reserve_exact(wire.count as usize + usize::from(wait))
        .map_err(|_| NO_MEMORY)?;
    for index in 0..wire.count {
        let address = wire
            .handles
            .checked_add(index as u64 * size_of::<Attachment>() as u64)
            .ok_or(INVALID_POINTER)?;
        let spec = read_wire(memory, address as *const Attachment)?;
        let entry = handles
            .resolve_for(spec.handle, ObjectRights::TRANSFER)
            .or_else(|error| {
                let Ok(entry) = handles.resolve_for(spec.handle, ObjectRights::CONFIGURE | ObjectRights::SUBMIT) else {
                    return Err(error);
                };
                if matches!(&entry.object.payload, ObjectPayload::Device(_)) { Ok(entry) } else { Err(error) }
            })
            .map_err(|error| handle_lookup_error(error, spec.handle))?;
        let rights = ObjectRights::from_bits(spec.rights)
            .ok_or(SyscallError::Common(CommonErr::AccessDenied, index))?;
        let allowed = match &entry.object.payload {
            ObjectPayload::Queue(queue) => queue.owner_pid.is_some() && rights == ObjectRights::SUBMIT,
            ObjectPayload::MemorySection(section) => section.is_ram() && rights == ObjectRights::MAP,
            ObjectPayload::MappingTarget(view) => view.is_live() && rights == ObjectRights::MAP,
            ObjectPayload::Device(binding) => rights == ObjectRights::SUBMIT
                && entry.rights.contains(ObjectRights::CONFIGURE)
                && binding.user.as_ref().and_then(|target| target.resolve().ok())
                    .is_some_and(|device| device.user_interface.as_ref()
                        .is_some_and(|interface| interface.id.as_str() == ADAPTER_INTERFACE)),
            _ => false,
        };
        if !allowed || !entry.rights.contains(rights) {
            return Err(SyscallError::Common(CommonErr::AccessDenied, index));
        }
        attachments.push(HandleEntry { object: entry.object, rights });
    }
    let delivery = wait.then(MessageDelivery::new);
    if let Some(delivery) = &delivery {
        attachments.push(HandleEntry {
            object: Object::new(ObjectPayload::Generic(Arc::new(MessageReceipt(delivery.clone())))),
            rights: ObjectRights::CONFIGURE,
        });
    }
    Ok(Packet {
        sender: pid,
        kind: wire.kind,
        no_overflow: wire.reserved & NO_OVERFLOW != 0,
        data: Vec::new(),
        handles: attachments,
        delivery,
    })
}

fn resolve_file_transfer(
    handles: &HandleRead<'_>,
    opcode: IoOpcode,
    op: UserIoOp,
) -> Result<(Arc<Object>, Arc<Object>), SyscallError> {
    let (file, backing) = {
        let backing_entry = handles.resolve_for(op.buffer, ObjectRights::SUBMIT)
            .map_err(|error| handle_lookup_error(error, op.buffer))?;
        let backing = match &backing_entry.object.payload {
            ObjectPayload::IoBufferBacking(_) => backing_entry.object,
            _ => return Err(invalid_handle(op.buffer)),
        };
        let direction = if opcode == IoOpcode::FileRead {
            ObjectRights::READ_DATA
        } else if opcode == IoOpcode::FileAppend {
            ObjectRights::APPEND_DATA
        } else {
            ObjectRights::WRITE_DATA
        };
        let file_entry = handles
            .resolve_for(op.target_handle, ObjectRights::SUBMIT | direction)
            .map_err(|error| handle_lookup_error(error, op.target_handle))?;
        let file = match &file_entry.object.payload {
            ObjectPayload::File(_) => file_entry.object,
            _ => return Err(invalid_handle(op.target_handle)),
        };
        (file, backing)
    };
    if op.flags != 0 {
        return Err(INVALID_POINTER);
    }
    Ok((file, backing))
}

fn transfer_error(error: IoBufferError, buffer: UserHandle) -> SyscallError {
    match error {
        IoBufferError::InvalidLease => invalid_handle(buffer),
        _ => map_io_buffer_error(error),
    }
}

fn build_file_transfer(
    file: Arc<Object>,
    backing: &OwnedIoBufferBacking,
    opcode: IoOpcode,
    op: UserIoOp,
) -> Result<KernelIoOp, SyscallError> {
    let offset = op.offset;
    let start = op.extra0 as usize;
    let length = op.length as usize;
    if opcode == IoOpcode::FileRead {
        let buffer = backing.lease_from_device(start, length)
            .map_err(|error| transfer_error(error, op.buffer))?;
        Ok(KernelIoOp::FileRead { file, buffer, offset })
    } else {
        let buffer = backing.lease_to_device(start, length)
            .map_err(|error| transfer_error(error, op.buffer))?;
        if opcode == IoOpcode::FileAppend {
            Ok(KernelIoOp::FileControl { file, action: FileAction::Append(buffer) })
        } else {
            Ok(KernelIoOp::FileWrite { file, buffer, offset })
        }
    }
}

fn launch_image(program: &Program, descriptor: UserPathDescriptor) -> Result<Path, SyscallError> {
    if !(1..=4096).contains(&descriptor.length) {
        return Err(INVALID_POINTER);
    }
    let bytes = read_bytes(&program.user_memory, descriptor.address, descriptor.length as usize)?;
    let raw = str::from_utf8(&bytes).map_err(|_| INVALID_POINTER)?;
    let mut path = Path::parse(raw, Some(&program.working_dir)).map_err(|_| INVALID_POINTER)?;
    path.normalize();
    if path.symlink().is_none() || path.file_name().is_none()
        || path.as_str().split('/').any(|part| part.ends_with([' ', '.']))
    {
        return Err(INVALID_POINTER);
    }
    Ok(path)
}

fn build_kernel_io_op(
    caller_pid: u64,
    caller: &ProgramHandle,
    op: UserIoOp,
) -> Result<KernelIoOp, SyscallError> {
    let opcode = IoOpcode::from_raw(op.opcode)
        .ok_or_else(|| SyscallError::Common(CommonErr::NotImplemented, op.opcode))?;

    match opcode {
        IoOpcode::DebugNop => Ok(KernelIoOp::DebugNop),
        IoOpcode::FileOpen => {
            let path = copy_user_string(caller, op.buffer, op.length as usize)?;

            let path = resolve_with_working_dir(caller, &path)?;
            let flags = OpenFlagsMask::from_bits(op.flags);
            if flags.validate().is_err() {
                return Err(INVALID_POINTER);
            }
            Ok(KernelIoOp::FileOpen {
                owner_pid: caller_pid,
                owner: caller.clone(),
                path,
                flags,
            })
        }
        IoOpcode::Launch => {
            if op.flags != 0 || op.target_handle != 0 || op.length != size_of::<ProcessLaunch>() as u64
                || op.offset != 0 || op.extra1 != 0
            {
                return Err(INVALID_POINTER);
            }
            let program = caller.read();
            let token = program.security.token.as_ref().ok_or(ACCESS_DENIED)?;
            if !token.privileges.contains(Privileges::LAUNCH) {
                return Err(ACCESS_DENIED);
            }
            let memory = &program.user_memory;
            let request = read_wire(memory, op.buffer as *const ProcessLaunch)?;
            let image_integrity = if op.extra0 == 0 {
                None
            } else {
                Some(read_wire(memory, op.extra0 as *const ImageIntegrity)?)
            };
            if request.arguments_length.checked_add(request.environment_length)
                .is_none_or(|n| n > MAX_STARTUP_BYTES as u64)
            {
                return Err(INVALID_POINTER);
            }
            let (image, security) = if request.security_context == 0 {
                let image = launch_image(&program, request.image)?;
                let devices = token.devices.iter().filter_map(|(&id, rights)| {
                    rights.contains(ObjectRights::OBSERVE).then_some((id, ObjectRights::OBSERVE))
                }).collect();
                let security = program.security.child(&image, Privileges::LAUNCH, devices, None)?;
                (image, security)
            } else {
                if request.image.address != 0 || request.image.length != 0 {
                    return Err(ACCESS_DENIED);
                }
                let handle = request.security_context;
                let entry = program.resolve_handle_for(handle, ObjectRights::LAUNCH)
                    .map_err(|error| handle_lookup_error(error, handle))?;
                let ObjectPayload::SecurityContext(context) = &entry.object.payload else {
                    return Err(invalid_handle(handle));
                };
                (context.image.clone(), context.security.clone())
            };
            let security = if request.user_id == 0 {
                security
            } else {
                if !token.privileges.contains(Privileges::ASSIGN_USER)
                    || request.user_id == SYSTEM_USER || request.group_count == 0
                    || request.group_count.saturating_add(request.deny_count) > (MAX_STARTUP_BYTES / 8) as u64
                {
                    return Err(ACCESS_DENIED);
                }
                let read_groups = |address, count: u64| -> Result<Vec<u64>, SyscallError> {
                    if count == 0 {
                        return Ok(Vec::new());
                    }
                    let bytes = read_bytes(memory, address, count as usize * 8)?;
                    let mut groups = Vec::new();
                    groups.try_reserve_exact(count as usize).map_err(|_| NO_MEMORY)?;
                    for chunk in bytes.chunks_exact(8) {
                        let group = u64::from_le_bytes(chunk.try_into().unwrap());
                        if group == SYSTEM_GROUP || group == 0 {
                            return Err(ACCESS_DENIED);
                        }
                        groups.push(group);
                    }
                    groups.sort_unstable();
                    groups.dedup();
                    Ok(groups)
                };
                let mut groups = read_groups(request.account_groups, request.group_count)?;
                let mut deny_only = read_groups(request.deny_groups, request.deny_count)?;
                deny_only.retain(|id| groups.binary_search(id).is_ok());
                groups.retain(|id| deny_only.binary_search(id).is_err());
                let mut scoped = (*security).clone();
                let assigned = scoped.token.as_mut().ok_or(ACCESS_DENIED)?;
                assigned.user_id = request.user_id;
                assigned.groups = groups.into();
                assigned.deny_only = deny_only.into();
                Arc::new(scoped)
            };
            let bootstrap_queue = if request.bootstrap_queue == 0 {
                None
            } else {
                Some(export_queue(&program, request.bootstrap_queue)?)
            };
            let working_directory = if request.working_directory.length == 0 {
                program.working_dir.clone()
            } else {
                let descriptor = request.working_directory;
                if descriptor.length > 4096 {
                    return Err(INVALID_POINTER);
                }
                let bytes = read_bytes(memory, descriptor.address, descriptor.length as usize)?;
                let raw = str::from_utf8(&bytes).map_err(|_| INVALID_POINTER)?;
                let mut path = Path::parse(raw, Some(&program.working_dir)).map_err(|_| INVALID_POINTER)?;
                path.normalize();
                path
            };
            let mut stdio = [None, None, None];
            for (index, handle) in request.stdio.into_iter().enumerate() {
                if handle == 0 {
                    continue;
                }
                let mut rights = ObjectRights::SUBMIT | ObjectRights::TRANSFER | ObjectRights::OBSERVE;
                let entry = program.resolve_handle_for(handle, rights)
                    .map_err(|error| handle_lookup_error(error, handle))?;
                match &entry.object.payload {
                    ObjectPayload::File(_) => {
                        rights |= if index == STDIN { ObjectRights::READ_DATA } else { ObjectRights::WRITE_DATA };
                    }
                    ObjectPayload::Queue(queue) if queue.owner_pid.is_some() && !queue.is_closed() => {}
                    _ => return Err(invalid_handle(handle)),
                }
                if !entry.rights.contains(rights) {
                    return Err(ACCESS_DENIED);
                }
                stdio[index] = Some(HandleEntry { object: entry.object, rights });
            }
            let arguments = if request.arguments_length == 0 { Vec::new() } else {
                read_bytes(memory, request.arguments, request.arguments_length as usize)?
            };
            let environment = if request.environment_length == 0 { Vec::new() } else {
                read_bytes(memory, request.environment, request.environment_length as usize)?
            };
            Ok(KernelIoOp::Launch {
                owner: caller.clone(),
                launch: Launch {
                    image,
                    image_integrity,
                    boot_image: None,
                    security,
                    bootstrap_queue,
                    working_directory: Some(working_directory),
                    stdio,
                    arguments,
                    environment,
                },
            })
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
        IoOpcode::FileRead | IoOpcode::FileWrite | IoOpcode::FileAppend => {
            let program = caller.read();
            let handles = program.handle_table.read();
            let (file, backing) = resolve_file_transfer(&handles, opcode, op)?;
            build_file_transfer(file, &backing.io_buffer().backing, opcode, op)
        }
        IoOpcode::FileDelete => {
            if op.target_handle != 0 {
                return Ok(KernelIoOp::FileControl {
                    file: resolve_file_object(op.target_handle, caller, false)?,
                    action: FileAction::Delete(caller.read().security.clone()),
                });
            }

            let path = copy_user_string(caller, op.buffer, op.length as usize)?;

            let path = resolve_with_working_dir(caller, &path)?;
            Ok(KernelIoOp::FileDeletePath { path, security: caller.read().security.clone() })
        }
        IoOpcode::ListDir => {
            let path = copy_user_string(caller, op.buffer, op.length as usize)?;
            let output = if op.extra1 == 0 && op.target_handle == 0 {
                None
            } else {
                let backing = resolve_io_buffer_backing(caller, op.target_handle)?;
                Some(backing.io_buffer().backing.lease::<FromDevice>(op.extra0 as usize, op.extra1 as usize)
                    .map_err(|error| transfer_error(error, op.target_handle))?)
            };
            Ok(KernelIoOp::ListDir { path: resolve_with_working_dir(caller, &path)?, output, security: caller.read().security.clone() })
        }
        IoOpcode::CreateDir | IoOpcode::RemoveDir | IoOpcode::FileRename => {
            let raw = copy_user_string(caller, op.buffer, op.length as usize)?;
            let path = resolve_with_working_dir(caller, &raw)?;
            match opcode {
                IoOpcode::CreateDir => Ok(KernelIoOp::CreateDir { path, security: caller.read().security.clone() }),
                IoOpcode::RemoveDir => Ok(KernelIoOp::RemoveDir { path, security: caller.read().security.clone() }),
                _ => Ok(KernelIoOp::FileControl {
                    file: resolve_file_object(op.target_handle, caller, false)?,
                    action: FileAction::Rename(path, caller.read().security.clone()),
                }),
            }
        }
        IoOpcode::FileFlush => Ok(KernelIoOp::FileFlush {
            file: resolve_file_object(op.target_handle, caller, false)?,
        }),
        IoOpcode::FileMetadata | IoOpcode::FileSetLen | IoOpcode::FileZeroRange => {
            let write = matches!(opcode, IoOpcode::FileZeroRange | IoOpcode::FileSetLen);
            let file = resolve_file_object(op.target_handle, caller, write)?;
            let action = match opcode {
                IoOpcode::FileMetadata => FileAction::Metadata,
                IoOpcode::FileSetLen => FileAction::SetLen(op.length),
                IoOpcode::FileZeroRange => {
                    op.offset.checked_add(op.length).ok_or(INVALID_POINTER)?;
                    FileAction::ZeroRange { offset: op.offset, length: op.length }
                }
                _ => return Err(INVALID_POINTER),
            };
            Ok(KernelIoOp::FileControl { file, action })
        }
        IoOpcode::ChangeDirectory => {
            let path = copy_user_string(caller, op.buffer, op.length as usize)?;

            Ok(KernelIoOp::ChangeDirectory {
                owner: caller.clone(),
                path: resolve_with_working_dir(caller, &path)?,
            })
        }
        IoOpcode::MqWait => Ok(KernelIoOp::MqWait {
            queue: resolve_message_queue(op.target_handle, &caller.read().handle_table.read(), ObjectRights::CONSUME)?,
            observed: op.offset,
        }),
        IoOpcode::ObjectDestroy => {
            let entry = caller
                .read()
                .resolve_handle_for(op.target_handle, ObjectRights::DESTROY)
                .map_err(|error| handle_lookup_error(error, op.target_handle))?;
            Ok(KernelIoOp::ObjectDestroy { object: entry.object })
        }
        IoOpcode::MessageSendAwait | IoOpcode::MessageSend => {
            let program = caller.read();
            let handles = program.handle_table.read();
            let queue = resolve_message_queue(op.target_handle, &handles, ObjectRights::SUBMIT)?;
            let wire = read_wire(&program.user_memory, op.buffer as *const MessageSend)?;
            let mut packet = prepare_packet(
                caller_pid,
                &handles,
                &program.user_memory,
                wire,
                op.opcode == IoOpcode::MessageSendAwait as u32,
            )?;
            if wire.length != 0 {
                packet.data = read_bytes(&program.user_memory, wire.data, wire.length as usize)?;
            }
            Ok(KernelIoOp::MessageSend { queue, packet })
        }
        IoOpcode::TimerWait => Ok(KernelIoOp::TimerWait {
            timeout_ns: op.offset,
        }),
        IoOpcode::ThreadWait => {
            let entry = caller.read().resolve_handle_for(op.target_handle, ObjectRights::WAIT)
                .map_err(|error| handle_lookup_error(error, op.target_handle))?;
            let ObjectPayload::Thread(thread) = &entry.object.payload else {
                return Err(invalid_handle(op.target_handle));
            };
            Ok(KernelIoOp::ThreadWait { thread: thread.clone() })
        }
        IoOpcode::ProcessWait => {
            let entry = caller
                .read()
                .resolve_handle_for(op.target_handle, ObjectRights::WAIT)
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
            let ObjectPayload::Device(binding) = &entry.object.payload else {
                return Err(invalid_handle(op.target_handle));
            };
            let target = binding.user.clone().ok_or_else(|| invalid_handle(op.target_handle))?;
            let device = target.resolve().map_err(|_| invalid_handle(op.target_handle))?;
            let interface = device.user_interface.as_ref().ok_or_else(|| invalid_handle(op.target_handle))?;
            let required = interface.ioctls.iter()
                .find_map(|&(id, rights)| (id == code).then_some(rights))
                .ok_or(SyscallError::Common(CommonErr::NotImplemented, code))?;
            if !entry.rights.contains(required) {
                return Err(SyscallError::Common(CommonErr::AccessDenied, code));
            }
            if op.extra1 > MAX_IOCTL_INPUT {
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
                    backing.io_buffer().backing
                        .lease::<FromDevice>(op.extra0 as usize, op.length as usize)
                        .map_err(|error| transfer_error(error, op.buffer))?,
                )
            };
            Ok(KernelIoOp::Ioctl {
                target,
                code,
                input,
                buffer,
                owner: caller.clone(),
                requestor_pid: caller_pid,
                required,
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

    let obj = caller.read().resolve_handle_for(task_handle, ObjectRights::DESTROY)
        .map_err(|error| handle_lookup_error(error, task_handle))?.object;
    let ObjectPayload::Thread(thread) = &obj.payload else {
        return Err(invalid_handle(task_handle));
    };
    let tid = thread.id.load(Ordering::Acquire);
    let task = scheduler().get_task_by_id(tid)
        .ok_or(SyscallError::TaskClass(TaskErr::NotFound, tid as u32))?;
    if task.inner.read().parent_pid != caller_pid {
        return Err(ACCESS_DENIED);
    }
    if scheduler().get_local_current_task().is_some_and(|current| TaskHandle::ptr_eq(&current, &task)) {
        thread.exit_code.call_once(|| 0);
    }
    task.terminate();
    Ok(0)
}

pub(crate) fn sys_process_exit(code: u32) -> Result<u64, SyscallError> {
    let (pid, caller) = current_process()?;
    let current = scheduler().get_local_current_task().ok_or(SyscallError::TaskClass(TaskErr::NotFound, 0))?;
    if !caller.read().exited.requested.swap(true, Ordering::AcqRel) {
        drop(PROGRAM_MANAGER.kill_program(pid, ProcessExitStatus { code, reason: ExitReason::Exited }));
    }
    current.terminate();
    Ok(0)
}

pub(crate) fn sys_thread_exit() -> Result<u64, SyscallError> {
    sys_thread_exit_code(0)
}

pub(crate) fn sys_thread_exit_code(code: u32) -> Result<u64, SyscallError> {
    let current = scheduler().get_local_current_task().ok_or(SyscallError::TaskClass(TaskErr::NotFound, 0))?;
    current.user_thread().ok_or(INVALID_POINTER)?.exit_code.call_once(|| code);
    current.terminate();
    Ok(0)
}

pub(crate) fn sys_create_task(
    entry: usize,
    context: usize,
    stack_reserve: u64,
    stack_commit: u64,
) -> Result<u64, SyscallError> {
    let (caller_pid, caller) = current_process()?;
    let program = caller.read();
    if program.exited.requested.load(Ordering::Acquire) {
        return Err(SyscallError::Common(CommonErr::Closed, 0));
    }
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
    let commit = if stack_commit == 0 {
        let default = StackSize::Medium.as_bytes();
        if stack_reserve == 0 { default } else { default.min(stack_reserve) }
    } else {
        stack_commit
    };
    let reserve = if stack_reserve == 0 {
        program.pe_info.as_ref().map_or(commit, |pe| pe.stack_reserve.max(commit))
    } else {
        stack_reserve
    };
    if commit > reserve {
        return Err(SyscallError::Memory(MemErr::InvalidRange, 0));
    }
    let task = Task::new_user_mode(
        entry,
        context,
        reserve,
        commit,
        &program,
        format!("{} Worker", program.title),
        caller_pid,
    )?;
    scheduler().try_add_task_on(task.clone(), None, || NO_MEMORY, |id| {
        let mut threads = program.threads.lock();
        threads.try_reserve(1).map_err(|_| NO_MEMORY)?;
        let thread = task.user_thread().ok_or(INVALID_POINTER)?.clone();
        let handle = program.publish_resource("Threads", id.to_string(), ObjectPayload::Thread(thread))?;
        threads.push(task);
        program.exited.running.fetch_add(1, Ordering::Release);
        Ok(handle)
    })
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
            config.weight as usize
        },
    });
    let user_domain = UserExecutorDomain::new(caller_pid, domain);
    checked_handle(caller.read().create_private_handle(ObjectPayload::ExecutorDomain(user_domain)))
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
    let domain = resolve_executor_domain(handle, caller_pid, &caller, ObjectRights::CONFIGURE)?;
    if domain.is_draining() {
        return Err(SyscallError::Common(CommonErr::DomainUnavailable, 0));
    }
    domain.update_config(if update.weight == 0 { DEFAULT_PROCESS_IO_WEIGHT } else { update.weight as usize });
    Ok(0)
}

pub(crate) fn sys_module_resolve(
    handle: UserHandle,
    name: *const u8,
    length: usize,
) -> Result<u64, SyscallError> {
    if !(1..=MAX_EXPORT_NAME).contains(&length) {
        return Err(INVALID_POINTER);
    }
    let (_, caller) = current_process()?;
    let program = caller.read();
    let entry = program.resolve_handle_for(handle, ObjectRights::OBSERVE)
        .map_err(|error| handle_lookup_error(error, handle))?;
    let ObjectPayload::Module(module) = &entry.object.payload else {
        return Err(invalid_handle(handle));
    };
    if program.terminating || !program.modules.read().iter().any(|live| Arc::ptr_eq(live, module)) {
        return Err(invalid_handle(handle));
    }
    let name = read_bytes(&program.user_memory, name as u64, length)?;
    module.read().exports.iter()
        .find(|export| export.name.as_bytes() == name)
        .map(|export| export.vaddr as u64)
        .ok_or(SyscallError::Program(ProgErr::NotFound, 0))
}

pub(crate) fn sys_object_query(
    handle: UserHandle,
    information_class: u32,
    output: *mut u8,
    output_len: usize,
) -> Result<u64, SyscallError> {
    let (caller_pid, caller) = current_process()?;
    let entry = caller.read().resolve_handle_entry(handle).ok_or_else(|| invalid_handle(handle))?;
    if !entry.rights.contains(ObjectRights::OBSERVE)
        && !(information_class == ObjectInformationClass::QueueOwner as u32
            && entry.rights.contains(ObjectRights::SUBMIT))
    {
        return Err(ACCESS_DENIED);
    }

    let mut query = ObjectQueryBuffer::new();
    let result = if information_class == ObjectInformationClass::Basic as u32 {
        query.write(&UserObjectBasicInfo {
            object_type: entry.object.tag() as u32,
            reserved: 0,
            granted_rights: entry.rights.bits(),
            supported_rights: entry.object.behavior().supported_rights().bits(),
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
    memory.copy_to_user(output as u64, value).map_err(|_| INVALID_POINTER)?;
    Ok(0)
}

pub(crate) fn sys_completion_queue_create(
    executor_domain_handle: UserHandle,
    request_capacity: usize,
    completion_capacity: usize,
    flags: u64,
) -> Result<u64, SyscallError> {
    let (caller_pid, caller) = current_process()?;
    let domain = resolve_executor_domain(executor_domain_handle, caller_pid, &caller, ObjectRights::SUBMIT)?;
    if domain.is_draining() {
        return Err(SyscallError::Common(CommonErr::DomainUnavailable, 0));
    }
    let queue = CompletionQueue::new(caller_pid, domain, request_capacity, completion_capacity, flags)?;
    let program = caller.read();
    if program.terminating {
        return Err(SyscallError::Common(CommonErr::Closed, 0));
    }
    checked_handle(program.create_private_handle(ObjectPayload::CompletionQueue(queue)))
}

impl BoundIo {
    #[inline(always)]
    fn submit(
        &mut self,
        queue: &SubmissionQueue,
        domain: &UserExecutorDomain,
        target: CompletionTarget<'_>,
        input: UserIoOp,
    ) -> Result<(RequestId, Poll<IoRequestOutput>), SyscallError> {
        let BoundIo::File { backing, file } = self else {
            let (id, result) = domain.submit_future(queue, target, IoOpcode::DebugNop, || {
                ready(IoRequestOutput::success(0, 0))
            }).map_err(|(cause, _)| cause)?;
            return Ok((id, result.map(|value| value.output)));
        };
        let length = usize::try_from(input.length).map_err(|_| INVALID_POINTER)?;
        let offset = input.offset;
        let start = input.extra0 as usize;
        let backing = &backing.io_buffer().backing;
        let result = if input.opcode == IoOpcode::FileRead as u32 {
            let data = backing.lease::<FromDevice>(start, length)
                .map_err(|error| transfer_error(error, input.buffer))?;
            domain.submit_future(queue, target, IoOpcode::FileRead, || {
                run_file_read(file.take().unwrap(), data, offset)
            })
        } else {
            let data = backing.lease::<ToDevice>(start, length)
                .map_err(|error| transfer_error(error, input.buffer))?;
            domain.submit_future(queue, target, IoOpcode::FileWrite, || {
                run_file_write(file.take().unwrap(), data, offset)
            })
        };
        let (id, result) = result.map_err(|(cause, _)| cause)?;
        Ok((id, result.map(|value| {
            *file = value.file;
            value.output
        })))
    }
}

#[inline(always)]
pub(super) fn sys_io_submit(
    stack: &UserStack,
    args: &mut [u64; IO_ARGUMENT_COUNT],
) -> Result<u64, SyscallError> {
    let thread = &stack.thread;
    let cache = unsafe { &mut *stack.syscall.transfer.get() };
    let registers = || UserIoOp {
        opcode: args[1] as u32,
        flags: ((args[1] & !IO_SUBMIT_QUEUE) >> 32) as u32,
        target_handle: args[2],
        buffer: args[3],
        length: args[4],
        offset: args[5],
        extra0: args[6],
        ..UserIoOp::default()
    };
    let cached = if let Some(binding) = cache.as_deref_mut()
        && binding.key[0] == args[0]
        && binding.key[1] == args[1]
        && binding.key[2] == args[2]
        && binding.key[3] == args[3]
        && binding.version == stack.syscall.version.load(Ordering::Acquire)
        && match &binding.operation {
            BoundIo::File { file, .. } => file.as_ref().is_some_and(|file| !file.file().closed.load(Ordering::Acquire)),
            BoundIo::DebugNop => true,
        }
    {
        let target = CompletionTarget::Caller(thread, Some(&mut binding.frame));
        let submission = binding.operation.submit(
            &binding.queue, &binding.queue.default_domain, target, registers(),
        )?;
        Some(Ok((submission, args[1] as u32)))
    } else {
        None
    };
    let ((id, result), submitted_opcode) = cached.unwrap_or_else(
        #[inline(never)]
        || {
            let [handle, kind, target_handle, buffer, ..] = *args;
            let key = [handle, kind, target_handle, buffer];
            *cache = None;
            let queued = kind & IO_SUBMIT_QUEUE != 0;
            let required = if queued {
                ObjectRights::SUBMIT
            } else {
                ObjectRights::SUBMIT | ObjectRights::CONSUME | ObjectRights::WAIT
            };
            let descriptor = kind & IO_SUBMIT_DESCRIPTOR != 0;
            let (input, process, selected) = if descriptor {
                if kind & !(IO_SUBMIT_QUEUE | IO_SUBMIT_DESCRIPTOR) != 0 {
                    return Err(INVALID_POINTER);
                }
                let (pid, caller) = current_process()?;
                let input = read_wire(&caller.read().user_memory, target_handle as *const UserIoOp)?;
                let domain = if buffer == 0 {
                    None
                } else {
                    Some(resolve_executor_domain(buffer, pid, &caller, ObjectRights::SUBMIT)?)
                };
                (input, Some((pid, caller)), domain)
            } else {
                (registers(), None, None)
            };
            let opcode = IoOpcode::from_raw(input.opcode)
                .ok_or(SyscallError::Common(CommonErr::NotImplemented, input.opcode))?;
            let version = stack.handles.version.load(Ordering::Acquire);
            let table = stack.handles.read();
            let owner = stack.handles.owner_pid.load(Ordering::Acquire);
            if owner == u64::MAX {
                return Err(SyscallError::Common(CommonErr::Closed, 0));
            }
            let queue = resolve_completion_queue(handle, owner, &table, required)?;
            let user_token = input.token;
            let submission = if matches!(opcode, IoOpcode::FileRead | IoOpcode::FileWrite | IoOpcode::DebugNop) {
                let mut operation = if opcode == IoOpcode::DebugNop {
                    BoundIo::DebugNop
                } else {
                    let (file, backing) = resolve_file_transfer(&table, opcode, input)?;
                    BoundIo::File {
                        backing,
                        file: Some(file),
                    }
                };
                let domain = selected.as_deref().unwrap_or(&queue.default_domain);
                let mut frame = CallerFrame::new();
                let target = if queued {
                    CompletionTarget::Queue(&queue, user_token)
                } else {
                    CompletionTarget::Caller(thread, Some(&mut frame))
                };
                let submission = operation.submit(&queue, domain, target, input)?;
                if !queued && !descriptor && version != 0 && submission.1.is_ready() {
                    *cache = Box::try_new(IoBinding {
                        reclaim: ReclaimNode::new(|node| unsafe { drop(Box::from_raw(node.cast::<IoBinding>())) }),
                        key,
                        version,
                        queue: queue.submission.clone(),
                        operation,
                        frame,
                    }).ok();
                }
                submission
            } else if queued && opcode == IoOpcode::MqWait && selected.is_none() {
                let source = resolve_message_queue(input.target_handle, &table, ObjectRights::CONSUME)?;
                drop(table);
                let token = if descriptor { user_token } else { input.extra0 };
                let id = source.submit_wait(&queue, input.offset, token)?;
                (id, Poll::Pending)
            } else {
                let (pid, caller) = match process {
                    Some(process) => process,
                    None if opcode == IoOpcode::FileFlush => current_process()?,
                    None => return Err(INVALID_POINTER),
                };
                let domain = selected.as_deref().unwrap_or(&queue.default_domain);
                let op = build_kernel_io_op(pid, &caller, input)?;
                let mut frame = CallerFrame::new();
                let target = if queued {
                    CompletionTarget::Queue(&queue, user_token)
                } else {
                    CompletionTarget::Caller(thread, (opcode == IoOpcode::FileFlush).then_some(&mut frame))
                };
                let (id, result) = match op {
                    KernelIoOp::FileFlush { file } => domain.submit_future(&queue, target, opcode, || run_file_flush(file)),
                    op => domain.submit_future(&queue, target, opcode, || op.execute()),
                }.map_err(|(cause, _)| cause)?;
                (id, result.map(|value| value.output))
            };
            Ok::<_, SyscallError>((submission, input.opcode))
        },
    )?;
    if args[1] & IO_SUBMIT_QUEUE != 0 {
        return Ok(id);
    }
    let value = if let Poll::Ready(value) = result {
        value
    } else {
        *cache = None;
        let Some(mut output) = thread.wait_for_io(&stack.syscall.exit) else {
            return Ok(id);
        };
        if submitted_opcode == IoOpcode::DebugNop as u32 {
            output.extra = 1;
        }
        output
    };
    args[1] = value.status;
    args[2] = value.result;
    args[3] = value.extra;
    Ok(id)
}

fn read_batch_elements<T: UserWire + Copy>(
    memory: &mut UserMemoryLock<'_>,
    base: u64,
    stride: u64,
    out: &mut [T],
) -> usize {
    let width = size_of::<T>();
    if stride == width as u64 {
        let size = out.len() * width;
        if unsafe { memory.copy_from_user(base, out.as_mut_ptr().cast(), size) }.is_ok() {
            return out.len();
        }
    }
    for (i, item) in out.iter_mut().enumerate() {
        let address = base + i as u64 * stride;
        let result = unsafe { memory.copy_from_user(address, (item as *mut T).cast(), width) };
        if result.is_err() {
            return i;
        }
    }
    out.len()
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
    let (memory, handles) = {
        let program = caller.read();
        (program.user_memory.clone(), program.handle_table.clone())
    };
    let queue = resolve_completion_queue(handle, pid, &handles.read(), ObjectRights::SUBMIT)?;
    let batch = if count == IO_BATCH_DESCRIPTOR as usize {
        if !out_cancellations.is_null() {
            return Err(INVALID_POINTER);
        }
        read_wire::<UserIoBatch>(&memory, ops_ptr.cast())?
    } else {
        UserIoBatch {
            base: ops_ptr as u64,
            count: count as u64,
            stride: size_of::<UserIoOp>() as u64,
            flags: 0,
            request_ids: out_cancellations as u64,
        }
    };
    let width = match batch.flags {
        0 => size_of::<UserIoOp>(),
        IO_BATCH_INDIRECT => size_of::<u64>(),
        _ => return Err(INVALID_POINTER),
    };
    if batch.count == 0 {
        return Ok(0);
    }
    let layout = ActivePlatform::user_virtual_layout();
    let end = (batch.count - 1).checked_mul(batch.stride)
        .and_then(|offset| batch.base.checked_add(offset))
        .and_then(|last| last.checked_add(width as u64)).ok_or(INVALID_POINTER)?;
    if batch.stride < width as u64 || (batch.base | batch.stride) & 7 != 0
        || batch.base < layout.start || end > layout.end
    {
        return Err(INVALID_POINTER);
    }
    let count = batch.count as usize;
    let output = if batch.request_ids == 0 {
        None
    } else {
        Some(pin_user_buffer(&mut memory.lock(), batch.request_ids as *mut RequestId, count, true)?)
    };
    let mut inputs = [UserIoOp::default(); PORT_BATCH_SIZE];
    let mut ids = [0u64; PORT_BATCH_SIZE];
    let mut accepted = 0;
    while accepted < count {
        let start = accepted;
        let limit = (count - start).min(PORT_BATCH_SIZE);
        let base = batch.base + start as u64 * batch.stride;
        let valid = {
            let mut guard = memory.lock();
            if batch.flags == IO_BATCH_INDIRECT {
                let pointers = read_batch_elements(&mut guard, base, batch.stride, &mut ids[..limit]);
                let mut n = 0;
                for &address in &ids[..pointers] {
                    if address & 7 != 0 || read_batch_elements(
                        &mut guard, address, size_of::<UserIoOp>() as u64, &mut inputs[n..n + 1],
                    ) == 0 {
                        break;
                    }
                    n += 1;
                }
                n
            } else {
                read_batch_elements(&mut guard, base, batch.stride, &mut inputs[..limit])
            }
        };
        if valid == 0 {
            if start == 0 {
                return Err(INVALID_POINTER);
            }
            break;
        }
        let result = queue.default_domain.with_batch(&queue, valid, |tasks| -> Result<(), SyscallError> {
            let mut binding: Option<([u64; 3], Arc<Object>, Arc<Object>)> = None;
            for (index, &input) in inputs[..valid].iter().enumerate() {
                let op = match IoOpcode::from_raw(input.opcode) {
                    Some(opcode @ (IoOpcode::FileRead | IoOpcode::FileWrite | IoOpcode::FileAppend)) => {
                        let key = [input.target_handle, input.buffer, (input.flags as u64) << 32 | input.opcode as u64];
                        if binding.as_ref().is_none_or(|(previous, ..)| *previous != key) {
                            let table = handles.read();
                            let (file, backing) = resolve_file_transfer(&table, opcode, input)?;
                            binding = Some((key, file, backing));
                        }
                        let (_, file, backing) = binding.as_ref().unwrap();
                        build_file_transfer(file.clone(), &backing.io_buffer().backing, opcode, input)?
                    }
                    _ => {
                        binding = None;
                        build_kernel_io_op(pid, &caller, input)?
                    }
                };
                let user_token = input.token;
                let id = tasks.submit(op, user_token).map_err(|error| error.cause)?;
                if output.is_some() {
                    ids[index] = id;
                }
                accepted += 1;
            }
            Ok(())
        }).map_err(SyscallError::from).and_then(|result| result);
        if let Some(output) = &output && accepted != start {
            let width = size_of::<RequestId>();
            let bytes = unsafe { from_raw_parts(ids.as_ptr().cast::<u8>(), (accepted - start) * width) };
            output.write(start * width, bytes).map_err(|_| INVALID_POINTER)?;
        }
        if accepted == 0 {
            result?;
        }
        if accepted - start < limit {
            break;
        }
    }
    Ok(accepted as u64)
}

pub(crate) fn sys_completion_poll(
    handle: UserHandle,
    out_completions: *mut UserIoCompletion,
    max: usize,
) -> Result<u64, SyscallError> {
    sys_completion_wait(handle, 0, CompletionOutput::Batch(out_completions, max))
}

pub(super) enum CompletionOutput<'a> {
    Batch(*mut UserIoCompletion, usize),
    Registers(&'a mut [u64; IO_ARGUMENT_COUNT]),
}

pub(super) fn sys_completion_wait(
    handle: UserHandle,
    timeout_ns: u64,
    destination: CompletionOutput<'_>,
) -> Result<u64, SyscallError> {
    if matches!(destination, CompletionOutput::Batch(_, 0)) {
        return Ok(0);
    }
    let task = scheduler().get_local_current_task().ok_or(SyscallError::TaskClass(TaskErr::NotFound, 0))?;
    let (stack, pid, handles) = syscall_context(&task)?;
    let required = if timeout_ns == 0 {
        ObjectRights::CONSUME
    } else {
        ObjectRights::CONSUME | ObjectRights::WAIT
    };
    let queue = resolve_completion_queue(handle, pid, &handles, required)?;
    let stop = || stack.syscall.exit.load(Ordering::Acquire);
    let (out_completions, max) = match destination {
        CompletionOutput::Registers(args) => {
            let mut item = [UserIoCompletion::default()];
            let count = queue.wait_completions(&mut item, timeout_ns, &task, stop);
            if count != 0 {
                let [completion] = item;
                args[1] = completion.request_id;
                args[2] = completion.token;
                args[3] = u64::from(completion.opcode);
                args[4] = completion.status;
                args[5] = completion.result;
                args[6] = completion.extra;
            }
            return Ok(count as u64);
        }
        CompletionOutput::Batch(out, max) => (out, max),
    };
    let stride = size_of::<UserIoCompletion>();
    let output = pin_user_buffer(&mut stack.memory.lock(), out_completions, max, true)?;
    let mut batch = [UserIoCompletion::default(); 16];
    let mut total = 0;
    while total < max {
        let limit = (max - total).min(batch.len());
        let timeout = if total == 0 { timeout_ns } else { 0 };
        let count = queue.wait_completions(&mut batch[..limit], timeout, &task, stop);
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
    let queue = resolve_completion_queue(handle, pid, &caller.read().handle_table.read(), ObjectRights::SUBMIT)?;
    queue.cancel(cancellation)?;
    Ok(0)
}

pub(crate) fn sys_get_thread() -> Result<u64, SyscallError> {
    let (pid, caller) = current_process()?;
    let task = scheduler().get_local_current_task().ok_or(SyscallError::TaskClass(TaskErr::NotFound, 0))?;
    let path = resource_path(pid, "Threads", task.task_id());
    Ok(OBJECT_MANAGER.open_for(&caller.read(), &path, ObjectTag::Thread, task.user_thread().ok_or(INVALID_POINTER)?.supported_rights())?)
}

fn write_wire<T: UserWire>(pin: &UserRangePin, value: &T) -> Result<(), SyscallError> {
    let bytes = unsafe { from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) };
    pin.write(0, bytes).map_err(|_| INVALID_POINTER)
}

fn copy_wire_to_user<T: UserWire>(
    memory: &Arc<UserMemoryPins>,
    ptr: *mut T,
    value: &T,
) -> Result<(), SyscallError> {
    let size = user_array_size(ptr, 1)?;
    let bytes = unsafe { from_raw_parts((value as *const T).cast::<u8>(), size) };
    memory.lock().copy_to_user(ptr as u64, bytes).map_err(|_| INVALID_POINTER)
}

pub(crate) fn sys_mq_request(
    stack: &UserStack,
    target: UserHandle,
    ptr: *const u8,
    metadata: u64,
    flags: u64,
) -> Result<u64, SyscallError> {
    let handles = stack.handles.read();
    let pid = stack.handles.owner_pid.load(Ordering::Acquire);
    if pid == u64::MAX {
        return Err(SyscallError::Common(CommonErr::Closed, 0));
    }
    let queue = resolve_message_queue(target, &handles, ObjectRights::SUBMIT)?;
    let wire = if flags & !u64::from(u32::MAX) == MQ_DIRECT {
        MessageSend {
            data: ptr as u64,
            handles: 0,
            kind: (metadata >> 32) as u32,
            length: metadata as u32,
            count: 0,
            reserved: flags as u32,
        }
    } else if flags == 0 && metadata == 0 {
        read_wire(&stack.memory, ptr.cast::<MessageSend>())?
    } else {
        return Err(INVALID_POINTER);
    };
    let packet = prepare_packet(pid, &handles, &stack.memory, wire, false)?;
    queue.post_user(packet, &stack.memory, wire.data, wire.length as usize).map_err(|error| match error {
        PostError::InvalidPointer => INVALID_POINTER,
        PostError::Full => SyscallError::Message(MsgErr::QueueFull, 0),
        PostError::Queue(PageMapError::NoMemory) => NO_MEMORY,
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
    let program = caller.read();
    let queue = resolve_message_queue(target, &program.handle_table.read(), ObjectRights::CONSUME)?;
    if !(1..=MAX_CLAIM_HANDLES).contains(&count) {
        return Err(INVALID_POINTER);
    }
    let pin = pin_user_buffer(&mut program.user_memory.lock(), output, count, true)?;
    let mut table = program.handle_table.write();
    queue
        .claim(sequence, |entries| {
            if count != entries.len() {
                return Err(());
            }
            let mut handles = [0u64; MAX_CLAIM_HANDLES];
            for (index, entry) in entries.iter().enumerate() {
                let Ok(handle) = table.insert(entry.object.clone(), entry.rights) else {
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
    let program = caller.read();
    let queue = resolve_message_queue(target, &program.handle_table.read(), ObjectRights::CONSUME)?;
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
    let queue = program.system_queue.lock().clone()
        .ok_or(SyscallError::Common(CommonErr::Closed, 0))?;
    copy_wire_to_user(&program.user_memory, output, &queue.layout().ok_or(INVALID_POINTER)?)?;
    checked_handle(program.create_user_handle(
        Object::new(ObjectPayload::Queue(queue)),
        ObjectRights::OBSERVE | ObjectRights::CONSUME,
    ))
}

pub(crate) fn sys_create_mq(config: *const QueueConfig, output: *mut QueueLayout) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let config = read_wire(&program.user_memory, config)?;
    if !config.valid() {
        return Err(SyscallError::Common(CommonErr::ResourceExhausted, 0));
    }
    let pin = pin_user_buffer(&mut program.user_memory.lock(), output, 1, true)?;
    let mut queues = program.queues.lock();
    queues.retain(|q| q.strong_count() != 0);
    queues.try_reserve(1).map_err(|_| NO_MEMORY)?;
    let queue = MessageQueue::create(&program.user_memory, &program.tracker, config, Some(program.pid))?;
    write_wire(&pin, &queue.layout().ok_or(INVALID_POINTER)?)?;
    queues.push(Arc::downgrade(&queue));
    checked_handle(program.create_private_handle(ObjectPayload::Queue(queue)))
}

pub(crate) fn sys_get_working_dir(target_prog: UserHandle) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;

    let target_arc = if target_prog == 0 {
        caller.clone()
    } else {
        let entry = caller.read().resolve_handle_for(target_prog, ObjectRights::OBSERVE)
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
    program.user_memory.lock().copy_to_user(address, &bytes).map_err(|_| INVALID_POINTER)?;
    Ok(address)
}

pub(crate) fn sys_object_acquire(
    path_ptr: u64,
    path_len: usize,
    expected_tag: u32,
    rights_bits: u64,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let path = copy_user_string(&caller, path_ptr, path_len)?;
    let tag = ObjectTag::try_from(expected_tag)
        .map_err(|_| SyscallError::Common(CommonErr::InvalidHandle, expected_tag))?;
    let requested = ObjectRights::from_bits(rights_bits)
        .ok_or(SyscallError::Common(CommonErr::AccessDenied, 0))?;
    Ok(OBJECT_MANAGER.open_for(&caller.read(), &path, tag, requested)?)
}

pub(crate) fn sys_object_close(handle: UserHandle) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    caller.read().close_user_handle(handle).ok_or_else(|| invalid_handle(handle))?;
    Ok(0)
}

pub(crate) fn sys_object_duplicate(handle: UserHandle, rights_bits: u64) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let mut table = program.handle_table.write();
    let rights = ObjectRights::from_bits(rights_bits)
        .ok_or(SyscallError::Common(CommonErr::AccessDenied, handle as u32))?;
    let object = program.handle_table.read().resolve_for(handle, rights)
        .map_err(|error| handle_lookup_error(error, handle))?.object;
    Ok(table.insert(object, rights)?)
}

pub(crate) fn sys_message_complete(delivery_handle: UserHandle, status: u64, result: u64) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let entry = caller.read().resolve_handle_for(delivery_handle, ObjectRights::CONFIGURE)
        .map_err(|err| handle_lookup_error(err, delivery_handle))?;
    let delivery = entry.object.downcast_arc::<MessageReceipt>()
        .ok_or(SyscallError::Message(MsgErr::UnsupportedTargetType, 0))?;
    if !delivery.0.complete(IoRequestOutput { status, result, extra: 0 }) {
        return Err(invalid_handle(delivery_handle));
    }
    caller.read().close_user_handle(delivery_handle);
    Ok(0)
}

pub(crate) fn sys_private_memory(operation: PrivateMemory) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    program.user_memory.lock().private_memory(&program.tracker, operation).map_err(|error| match error {
        PageMapError::TranslationFailed => SyscallError::Memory(MemErr::InvalidRange, 0),
        PageMapError::RangePinned => SyscallError::Memory(MemErr::RangePinned, 0),
        other => other.into(),
    })
}

pub(crate) fn sys_section_create(bytes: u64) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let section = MemorySection::allocate(bytes)?;
    checked_handle(
        caller
            .read()
            .create_private_handle(ObjectPayload::MemorySection(section)),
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
        program.create_private_handle(ObjectPayload::MappingTarget(Arc::new(view))),
    )
}

pub(crate) fn sys_section_map(section: UserHandle, view: UserHandle, mode: u32) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let source = program
        .resolve_handle_for(section, ObjectRights::MAP)
        .map_err(|error| handle_lookup_error(error, section))?;
    let target = program
        .resolve_handle_for(view, ObjectRights::MAP)
        .map_err(|error| handle_lookup_error(error, view))?;
    let ObjectPayload::MemorySection(section) = &source.object.payload else {
        return Err(invalid_handle(section));
    };
    let ObjectPayload::MappingTarget(view) = &target.object.payload else {
        return Err(invalid_handle(view));
    };
    match mode {
        SECTION_UNMAP => {
            section.unmap(view)?;
            Ok(0)
        }
        SECTION_READ_ONLY | SECTION_READ_WRITE => Ok(section.map(view.clone(), mode == SECTION_READ_WRITE)?),
        _ => Err(INVALID_POINTER),
    }
}

fn export_queue(program: &Program, handle: UserHandle) -> Result<Arc<Object>, SyscallError> {
    let rights = ObjectRights::CONSUME | ObjectRights::TRANSFER | ObjectRights::SUBMIT;
    let entry = program.resolve_handle_for(handle, rights)
        .map_err(|error| handle_lookup_error(error, handle))?;
    let ObjectPayload::Queue(queue) = &entry.object.payload else {
        return Err(invalid_handle(handle));
    };
    if queue.owner_pid != Some(program.pid) {
        return Err(ACCESS_DENIED);
    }
    if queue.is_closed() {
        return Err(invalid_handle(handle));
    }
    Ok(entry.object)
}

fn directory_child(
    caller: &Program,
    parent: UserHandle,
    required: ObjectRights,
    name: *const UserPathDescriptor,
) -> Result<(Arc<Object>, String), SyscallError> {
    let entry = caller.resolve_handle_for(parent, required)
        .map_err(|error| handle_lookup_error(error, parent))?;
    if entry.object.tag() != ObjectTag::Directory {
        return Err(invalid_handle(parent));
    }
    let descriptor = read_wire(&caller.user_memory, name)?;
    if !(1..=MAX_OBJECT_NAME as u64).contains(&descriptor.length) {
        return Err(INVALID_POINTER);
    }
    let bytes = read_bytes(&caller.user_memory, descriptor.address, descriptor.length as usize)?;
    if bytes == b"." || bytes == b".." || !bytes.iter().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b)) {
        return Err(INVALID_POINTER);
    }
    Ok((entry.object, String::from_utf8(bytes).map_err(|_| INVALID_POINTER)?))
}

fn resolve_principal(program: &Program, ptr: *const UserPrincipal) -> Result<Principal, SyscallError> {
    let UserPrincipal { kind, reserved, handle } = read_wire(&program.user_memory, ptr)?;
    if reserved != 0 {
        return Err(INVALID_POINTER);
    }
    if handle == 0 {
        return match kind {
            PRINCIPAL_EVERYONE => Ok(Principal::Everyone),
            PRINCIPAL_PROCESS => Ok(Principal::Process(program.pid)),
            PRINCIPAL_IDENTITY => Ok(Principal::Identity(program.security.identity)),
            _ => Err(INVALID_POINTER),
        };
    }
    match kind {
        PRINCIPAL_IDENTITY_ID => return Ok(Principal::Identity(handle)),
        PRINCIPAL_USER => return Ok(Principal::User(handle)),
        PRINCIPAL_GROUP => return Ok(Principal::Group(handle)),
        PRINCIPAL_PROCESS | PRINCIPAL_IDENTITY => {}
        _ => return Err(INVALID_POINTER),
    }
    let entry = program.resolve_handle_for(handle, ObjectRights::OBSERVE)
        .map_err(|error| handle_lookup_error(error, handle))?;
    match (kind, &entry.object.payload) {
        (PRINCIPAL_PROCESS, ObjectPayload::Program(target)) => Ok(Principal::Process(target.read().pid)),
        (PRINCIPAL_IDENTITY, ObjectPayload::SecurityContext(context)) => {
            Ok(Principal::Identity(context.security.identity))
        }
        _ => Err(invalid_handle(handle)),
    }
}

pub(crate) fn sys_directory_create(
    parent: UserHandle,
    name: *const UserPathDescriptor,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let (parent, name) = directory_child(&program, parent, ObjectRights::CREATE_CHILD, name)?;
    let directory = Object::user_directory(Principal::Identity(program.security.identity));
    let mut handles = program.handle_table.write();
    let handle = handles.insert(directory.clone(), DIRECTORY_RIGHTS)?;
    if let Err(error) = OBJECT_MANAGER.link_child(&parent, &name, directory) {
        handles.close(handle);
        return Err(error.into());
    }
    Ok(handle)
}

pub(crate) fn sys_object_set_access(
    handle: UserHandle,
    principal: *const UserPrincipal,
    rights: u64,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let rights = ObjectRights::from_bits(rights).ok_or(ACCESS_DENIED)?;
    let entry = program.resolve_handle_for(handle, ObjectRights::CONFIGURE | rights)
        .map_err(|error| handle_lookup_error(error, handle))?;
    match &entry.object.payload {
        ObjectPayload::Directory(_) => {}
        ObjectPayload::Queue(queue) => {
            if queue.owner_pid != Some(program.pid) || queue.is_closed()
                || !(ObjectRights::SUBMIT | ObjectRights::OBSERVE).contains(rights)
            {
                return Err(ACCESS_DENIED);
            }
        }
        _ => return Err(invalid_handle(handle)),
    }
    let principal = resolve_principal(&program, principal)?;
    entry.object.set_access(principal, rights)?;
    Ok(0)
}

pub(crate) fn sys_directory_publish(
    parent: UserHandle,
    name: *const UserPathDescriptor,
    queue: UserHandle,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let (parent, name) = directory_child(&program, parent, ObjectRights::CREATE_CHILD, name)?;
    let target = export_queue(&program, queue)?;
    let link = Object::symlink_to(target, ObjectRights::SUBMIT | ObjectRights::OBSERVE);
    OBJECT_MANAGER.link_child(&parent, &name, link)?;
    Ok(0)
}

pub(crate) fn sys_directory_remove(
    parent: UserHandle,
    name: *const UserPathDescriptor,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let (parent, name) = directory_child(&caller.read(), parent, ObjectRights::REMOVE_CHILD, name)?;
    let path = parent.canonical_path().ok_or(OmError::NotFound)?;
    OBJECT_MANAGER.remove_entry(&format!("{path}\\{name}"), None, Some(parent.id))?;
    Ok(0)
}

pub(crate) fn sys_directory_list(
    directory: UserHandle,
    output: *mut u8,
    capacity: usize,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let entry = program.resolve_handle_for(directory, ObjectRights::ENUMERATE)
        .map_err(|error| handle_lookup_error(error, directory))?;
    let ObjectPayload::Directory(body) = &entry.object.payload else {
        return Err(invalid_handle(directory));
    };
    let names = body.names();
    let size: usize = names.iter().map(|name| name.len() + 1).sum();
    if size != 0 && capacity >= size {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(|_| NO_MEMORY)?;
        for name in names {
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(0);
        }
        program.user_memory.lock().copy_to_user(output as u64, &bytes).map_err(|_| INVALID_POINTER)?;
    }
    Ok(size as u64)
}

pub(crate) fn sys_security_context_create(
    request: *const SecurityContextCreate,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let memory = &program.user_memory;
    let request = read_wire(memory, request)?;
    if request.device_count as usize > MAX_DEVICE_GRANTS {
        return Err(INVALID_POINTER);
    }
    let image = launch_image(&program, request.image)?;
    let privileges = Privileges::from_bits(request.privileges).ok_or(ACCESS_DENIED)?;
    let mut devices = BTreeMap::new();
    for i in 0..request.device_count as u64 {
        let addr = request.devices.checked_add(i * size_of::<DeviceGrant>() as u64).ok_or(INVALID_POINTER)?;
        let grant = read_wire(memory, addr as *const DeviceGrant)?;
        let interface = DeviceInterfaceId::new(grant.interface_id.as_str()).ok_or(INVALID_POINTER)?;
        let rights = ObjectRights::from_bits(grant.rights).ok_or(ACCESS_DENIED)?;
        if rights.is_empty() || !DEVICE_RIGHTS.contains(rights)
            || devices.insert(interface, rights).is_some()
        {
            return Err(INVALID_POINTER);
        }
    }
    let security = program.security.child(&image, privileges, devices, None)?;
    let context = SecurityContext { image, security };
    checked_handle(program.create_private_handle(ObjectPayload::SecurityContext(context)))
}

pub(crate) fn sys_clock_monotonic() -> Result<u64, SyscallError> {
    Ok(kernel_monotonic_ns())
}

pub(crate) fn sys_system_info(output: *mut SystemInfo) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    copy_wire_to_user(&caller.read().user_memory, output, &SystemInfo {
        page_size: ActivePlatform::user_virtual_layout().base_page_size,
        processor_count: scheduler().num_cores() as u64,
    })?;
    Ok(0)
}

pub(crate) fn sys_process_id() -> Result<u64, SyscallError> {
    Ok(current_process()?.0)
}

pub(crate) fn sys_image_path(output: *mut u8, capacity: usize) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    let bytes = program.image_path.as_str().as_bytes();
    if capacity >= bytes.len() {
        program.user_memory.lock().copy_to_user(output as u64, bytes).map_err(|_| INVALID_POINTER)?;
    }
    Ok(bytes.len() as u64)
}

pub(crate) fn sys_file_security(
    path: *const u8,
    length: usize,
    data: *mut u8,
    control: u64,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let (memory, security) = {
        let program = caller.read();
        (program.user_memory.clone(), program.security.clone())
    };
    if !(1..=4096).contains(&length) {
        return Err(INVALID_POINTER);
    }
    let raw = read_bytes(&memory, path as u64, length)?;
    let path = resolve_with_working_dir(&caller, str::from_utf8(&raw).map_err(|_| INVALID_POINTER)?)?;
    let operation = (control >> 32) as u32;
    let size = control as u32 as usize;
    let (descriptor, owner) = match operation {
        QUERY_SECURITY | EFFECTIVE_ACCESS => (None, None),
        SET_OWNER if size == 8 => {
            let bytes = read_bytes(&memory, data as u64, 8)?;
            let owner = u64::from_le_bytes(bytes.try_into().unwrap());
            if owner == 0 {
                return Err(INVALID_POINTER);
            }
            (None, Some(owner))
        }
        SET_SECURITY => {
            let bytes = read_bytes(&memory, data as u64, size)?;
            (Some(SecurityDescriptor::decode(&bytes).ok_or(INVALID_POINTER)?), None)
        }
        _ => return Err(INVALID_POINTER),
    };
    let (result, bytes) = run_kernel_request(async move {
        let write = matches!(operation, SET_OWNER | SET_SECURITY);
        let _exclusive = if write { Some(access::NAMESPACE.write().await) } else { None };
        let _shared = if !write { Some(access::NAMESPACE.read().await) } else { None };
        let is_dir = acl::kind(&path).await?.ok_or_else(|| error(FileErrorKind::PathNotFound))?;
        let granted = access::rights(&path, &security, is_dir).await?;
        let denied = || error(FileErrorKind::AccessDenied);
        match operation {
            EFFECTIVE_ACCESS => Ok((granted.bits() as u64, None)),
            QUERY_SECURITY if granted.contains(FileRights::READ_PERMISSIONS) => {
                let bytes = acl::descriptor(&path).await?.encode();
                Ok((bytes.len() as u64, Some(bytes)))
            }
            SET_SECURITY if granted.contains(FileRights::CHANGE_PERMISSIONS) => {
                let next = descriptor.ok_or_else(denied)?;
                if !granted.contains(FileRights::CHANGE_OWNER) && acl::descriptor(&path).await?.owner != next.owner {
                    return Err(denied());
                }
                acl::set(&path, next).await?;
                Ok((0, None))
            }
            SET_OWNER if granted.contains(FileRights::CHANGE_OWNER) => {
                let mut next = acl::descriptor(&path).await?;
                next.owner = owner.ok_or_else(denied)?;
                acl::set(&path, next).await?;
                Ok((0, None))
            }
            _ => Err(denied()),
        }
    })?;
    if let Some(bytes) = bytes && bytes.len() <= size {
        memory.lock().copy_to_user(data as u64, &bytes).map_err(|_| INVALID_POINTER)?;
    }
    Ok(result)
}

fn resolve_hive(path: &str, security: &Security, write: bool) -> Result<String, SyscallError> {
    let mut parts = path.split(['/', '\\']);
    if path.len() > 4096 || parts.clone().count() > 32
        || parts.clone().any(|part| matches!(part, "" | "." | "..") || part.contains('\0'))
    {
        return Err(SyscallError::File(FileErr::PathInvalid, 0));
    }
    let path = if parts.next() == Some("USER") {
        let token = security.token.as_ref().ok_or(ACCESS_DENIED)?;
        format!("USERS/{}{}", token.user_id, &path[4..]).replace('\\', "/")
    } else {
        path.replace('\\', "/")
    };
    let storage = reg::hive_path(&path).ok_or(ACCESS_DENIED)?;
    let storage = Path::from_string(&storage).map_err(|_| ACCESS_DENIED)?;
    let user = path.strip_prefix("USERS/").and_then(|rest| {
        let mut parts = rest.split('/');
        Some((parts.next()?.parse::<u64>().ok()?, write && parts.next().is_none()))
    });
    let security = security.clone();
    run_kernel_request(async move {
        let _guard = access::NAMESPACE.read().await;
        let requested = if write { FileRights::WRITE_DATA } else { FileRights::READ_DATA };
        access::require(&storage, &security, requested, true).await?;
        if let Some((id, create)) = user && !reg::mounted(id) {
            if create && acl::kind(&storage).await?.is_none() {
                let parent = storage.parent().ok_or_else(|| error(FileErrorKind::BadPath))?;
                access::require(&parent, &security, FileRights::CREATE_DIRECTORY, true).await?;
            }
            reg::mount_user(id, create).await?;
        }
        Ok(())
    })?;
    Ok(path)
}

fn registry_path(path: *const u8, length: usize, write: bool) -> Result<(Arc<UserMemoryPins>, String), SyscallError> {
    let (_, caller) = current_process()?;
    let (memory, security) = {
        let program = caller.read();
        (program.user_memory.clone(), program.security.clone())
    };
    let invalid_path = SyscallError::File(FileErr::PathInvalid, 0);
    if !(1..=4096).contains(&length) {
        return Err(invalid_path);
    }
    let path = String::from_utf8(read_bytes(&memory, path as u64, length)?).map_err(|_| invalid_path)?;
    let path = resolve_hive(&path, &security, write)?;
    Ok((memory, path))
}

pub(crate) fn sys_registry_watch(path: *const u8, length: usize, target: UserHandle) -> Result<u64, SyscallError> {
    let (_, path) = registry_path(path, length, false)?;
    let (pid, caller) = current_process()?;
    let queue = resolve_message_queue(target, &caller.read().handle_table.read(), ObjectRights::SUBMIT)?;
    if queue.owner_pid != Some(pid) {
        return Err(ACCESS_DENIED);
    }
    let mut watches = WATCHES.lock();
    watches.retain(|(_, _, q)| q.upgrade().is_some_and(|q| !q.is_closed()));
    if let Some((_, current, _)) = watches.iter_mut().find(|(_, _, q)| q.as_ptr() == Arc::as_ptr(&queue)) {
        *current = path;
    } else {
        if watches.iter().filter(|(owner, _, _)| *owner == pid).count() >= 32 {
            return Err(NO_MEMORY);
        }
        watches.try_reserve(1).map_err(|_| NO_MEMORY)?;
        watches.push((pid, path, Arc::downgrade(&queue)));
    }
    Ok(0)
}

pub(crate) fn sys_registry_set_value(encoded: *const u8, size: usize) -> Result<u64, SyscallError> {
    let invalid = SyscallError::Registry(RegistryErr::InvalidData, 0);
    if !(1..=MAX_REGISTRY_KEY_BYTES).contains(&size) {
        return Err(invalid);
    }
    let (_, caller) = current_process()?;
    let (memory, security) = {
        let program = caller.read();
        (program.user_memory.clone(), program.security.clone())
    };
    let bytes = read_bytes(&memory, encoded as u64, size)?;
    let mut value = SetValue::decode(bytes.as_slice()).map_err(|_| invalid)?;
    value.key_path = resolve_hive(&value.key_path, &security, true)?;
    if matches!(value.name.as_str(), "" | "." | "..") || value.name.contains(['/', '\\', '\0'])
        || value.data.as_ref().is_some_and(|data| data.value.is_none())
    {
        return Err(invalid);
    }
    if !reg::contains_key(&value.key_path) {
        return Err(SyscallError::File(FileErr::NotFound, 0));
    }
    run_kernel_request(reg::commit_batch(vec![Edit::SetPersistent(value)]))?;
    Ok(0)
}

pub(crate) fn sys_registry_read_key(
    path: *const u8,
    length: usize,
    output: *mut u8,
    capacity: usize,
) -> Result<u64, SyscallError> {
    let (memory, path) = registry_path(path, length, false)?;
    let key = reg::get_key(&path).ok_or(SyscallError::File(FileErr::NotFound, 0))?;
    let size = key.encoded_len();
    if size != 0 && capacity >= size {
        let mut encoded = Vec::new();
        encoded.try_reserve_exact(size).map_err(|_| NO_MEMORY)?;
        key.encode(&mut encoded).map_err(|_| NO_MEMORY)?;
        memory.lock().copy_to_user(output as u64, &encoded).map_err(|_| INVALID_POINTER)?;
    }
    Ok(size as u64)
}

pub(crate) fn sys_registry_create_key(
    path: *const u8,
    length: usize,
    encoded: *const u8,
    size: usize,
) -> Result<u64, SyscallError> {
    let (memory, path) = registry_path(path, length, true)?;
    let invalid = SyscallError::Registry(RegistryErr::InvalidData, 0);
    let valid_name = |name: &str| !matches!(name, "" | "." | "..") && !name.contains(['/', '\\', '\0']);
    if size > MAX_REGISTRY_KEY_BYTES {
        return Err(invalid);
    }
    let key = if size == 0 {
        Key::default()
    } else {
        let bytes = read_bytes(&memory, encoded as u64, size)?;
        Key::decode(bytes.as_slice()).map_err(|_| invalid)?
    };
    let mut pending = vec![(path, key)];
    let mut edits = Vec::new();
    while let Some((path, key)) = pending.pop() {
        if path.len() > 4096 || path.split(['/', '\\']).count() > 32
            || edits.len() + pending.len() + 1 + key.values.len() + key.sub_keys.len() > MAX_REGISTRY_EDITS
        {
            return Err(invalid);
        }
        edits.push(Edit::CreateNew(path.clone()));
        for (name, value) in key.values {
            if !valid_name(&name) || value.value.is_none() {
                return Err(invalid);
            }
            edits.push(Edit::Set(SetValue {
                key_path: path.clone(),
                name,
                data: Some(value),
            }));
        }
        for (name, child) in key.sub_keys {
            if !valid_name(&name) {
                return Err(invalid);
            }
            pending.push((format!("{path}/{name}"), child));
        }
    }

    run_kernel_request(reg::commit_batch(edits))?;
    Ok(0)
}

pub(crate) fn sys_driver_validate(
    manifest: *const u8,
    manifest_len: usize,
    image: *const u8,
    image_len: usize,
) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let memory = caller.read().user_memory.clone();
    if !(1..=MAX_DRIVER_MANIFEST_BYTES).contains(&manifest_len) || !(1..=MAX_IMAGE_BYTES).contains(&image_len) {
        return Err(SyscallError::File(FileErr::InvalidImage, 0));
    }
    let manifest = read_bytes(&memory, manifest as u64, manifest_len)?;
    let image = read_bytes(&memory, image as u64, image_len)?;
    run_kernel_request(async move { install::validate(manifest, image) })?;
    Ok(0)
}

pub(crate) fn sys_pnp_rebuild_index() -> Result<u64, SyscallError> {
    run_kernel_request(PNP_MANAGER.rebuild_index())?;
    Ok(0)
}

pub(crate) fn sys_registry_update(
    expected: *const u8,
    expected_size: usize,
    updated: *const u8,
    size: usize,
) -> Result<u64, SyscallError> {
    let invalid = SyscallError::Registry(RegistryErr::InvalidData, 0);
    if expected_size > MAX_IMAGE_BYTES || size > MAX_IMAGE_BYTES {
        return Err(invalid);
    }
    let (_, caller) = current_process()?;
    let (memory, security) = {
        let program = caller.read();
        (program.user_memory.clone(), program.security.clone())
    };
    resolve_hive("SYSTEM", &security, true)?;
    let expected = read_bytes(&memory, expected as u64, expected_size)?;
    let updated = read_bytes(&memory, updated as u64, size)?;
    let expected = Key::decode(expected.as_slice()).map_err(|_| invalid)?;
    let updated = Key::decode(updated.as_slice()).map_err(|_| invalid)?;
    let valid_name = |name: &str| !matches!(name, "" | "." | "..") && !name.contains(['/', '\\', '\0']);
    let mut pending = vec![(&updated, 1, 6)];
    while let Some((key, depth, length)) = pending.pop() {
        if depth > 32 || length > 4096 || key.values.iter().any(|(name, data)| !valid_name(name) || data.value.is_none()) {
            return Err(invalid);
        }
        for (name, child) in &key.sub_keys {
            if !valid_name(name) {
                return Err(invalid);
            }
            pending.push((child, depth + 1, length + name.len() + 1));
        }
    }
    run_kernel_request(reg::commit_batch(vec![Edit::MergePersistent(Box::new(move |registry| {
        let current = registry.root.get_mut("SYSTEM").ok_or_else(|| error(RegistryErrorKind::KeyNotFound))?;
        if current != &expected {
            return Err(error(RegistryErrorKind::KeyAlreadyExists));
        }
        *current = updated;
        Ok(())
    }))]))?;
    Ok(0)
}

fn run_kernel_request<T: Send + 'static>(
    work: impl Future<Output = Result<T, KernelError>> + Send + 'static,
) -> Result<T, SyscallError> {
    let (sender, receiver) = bounded_mpmc_channel(1, 1);
    spawn_detached::<KernelExecutorPlatform, _>(async move {
        let result = work.await.map_err(|error| match error.kind() {
            ErrorKind::Registry(RegistryErrorKind::KeyAlreadyExists) => SyscallError::Registry(RegistryErr::KeyAlreadyExists, 0),
            ErrorKind::Registry(_) => SyscallError::Registry(RegistryErr::PersistenceFailed, 0),
            ErrorKind::File(kind) => SyscallError::File(FileErr::Io, FileStatus::from(kind) as u32),
            ErrorKind::Driver(DriverErrorKind::InvalidParameter) => SyscallError::File(FileErr::InvalidImage, 0),
            ErrorKind::Driver(DriverErrorKind::InsufficientResources) => NO_MEMORY,
            ErrorKind::Driver(_) => SyscallError::Common(CommonErr::Unavailable, 0),
        });
        let _ = sender.send(result);
    });
    receiver.recv().unwrap_or(Err(SyscallError::Common(CommonErr::Unavailable, 0)))
}

pub(crate) fn sys_yield() -> Result<u64, SyscallError> {
    yield_now();
    Ok(0)
}

pub(crate) fn sys_wait_on_address(address: *const u32, expected: u32, timeout_ns: u64) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let task = scheduler().get_local_current_task().ok_or(SyscallError::TaskClass(TaskErr::NotFound, 0))?;
    let (memory, waiters) = {
        let program = caller.read();
        (program.user_memory.clone(), program.address_waiters.clone())
    };
    let _pin = pin_user_buffer(&mut memory.lock(), address, 1, false)?;
    let mut timer = (timeout_ns != u64::MAX).then(|| Timer::new(timeout_ns));
    {
        let mut queue = waiters.lock();
        let mut value = None;
        unsafe {
            memory.lock().access_bytes(VirtAddr::from_ptr(address), size_of::<u32>(), false, true, |ptr, _, len| {
                if len == size_of::<u32>() {
                    value = Some(AtomicU32::from_ptr(ptr.cast()).load(Ordering::SeqCst));
                }
            }).map_err(|_| INVALID_POINTER)?;
        }
        if value.ok_or(INVALID_POINTER)? != expected {
            return Ok(WAIT_CHANGED);
        }
        if timeout_ns == 0 {
            return Ok(WAIT_TIMEOUT);
        }
        queue.try_reserve(1).map_err(|_| NO_MEMORY)?;
        queue.push((address as u64, task.clone()));
    }
    if let Some(timer) = &mut timer {
        timer.register(TimerWake::Task(task.clone()));
    }
    loop {
        {
            let mut queue = waiters.lock();
            let Some(index) = queue.iter().position(|(_, waiter)| TaskHandle::ptr_eq(waiter, &task)) else {
                return Ok(WAIT_WOKEN);
            };
            if task.user_stack().is_some_and(|stack| {
                stack.syscall.exit.load(Ordering::Acquire)
            })
                || timer.as_ref().is_some_and(Timer::expired)
            {
                queue.remove(index);
                return Ok(WAIT_TIMEOUT);
            }
        }
        scheduler().park_current();
    }
}

pub(crate) fn sys_wake_by_address(address: *const u32, count: u32) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    if !address.is_aligned() || address.is_null() {
        return Err(INVALID_POINTER);
    }
    let waiters = caller.read().address_waiters.clone();
    let mut queue = waiters.lock();
    let mut woken = 0;
    queue.retain(|(key, task)| {
        if *key != address as u64 || woken == count {
            return true;
        }
        woken += 1;
        scheduler().unpark(task);
        false
    });
    Ok(u64::from(woken))
}

pub(crate) fn sys_clock_realtime(output: *mut WallTime) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let info = boot_info();
    let Optional::Some(seconds) = info.unix_seconds else {
        return Err(SyscallError::Common(CommonErr::Unavailable, 0));
    };
    let elapsed = sys_clock_monotonic()? + u64::from(info.nanoseconds);
    copy_wire_to_user(&caller.read().user_memory, output, &WallTime {
        seconds: seconds + (elapsed / 1_000_000_000) as i64,
        nanoseconds: (elapsed % 1_000_000_000) as u32,
        reserved: 0,
    })?;
    Ok(0)
}

pub(crate) fn sys_random(output: *mut u8, length: usize) -> Result<u64, SyscallError> {
    static RNG: Once<Mutex<ChaCha20Rng>> = Once::new();
    if length == 0 {
        return Ok(0);
    }
    let (_, caller) = current_process()?;
    let Optional::Some(seed) = boot_info().random_seed else {
        return Err(SyscallError::Common(CommonErr::Unavailable, 0));
    };
    let rng = RNG.call_once(|| Mutex::new(ChaCha20Rng::from_seed(seed)));
    let pin = pin_user_buffer(&mut caller.read().user_memory.lock(), output, length, true)?;
    let mut bytes = [0u8; 256];
    let mut offset = 0;
    while offset < length {
        let count = (length - offset).min(bytes.len());
        rng.lock().fill_bytes(&mut bytes[..count]);
        pin.write(offset, &bytes[..count]).map_err(|_| INVALID_POINTER)?;
        offset += count;
    }
    Ok(length as u64)
}
