use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};
use crate::executable::program::{PROGRAM_MANAGER, ProcessExit, Program, ProgramHandle};
use crate::executable::pe_loadable::PELoader;
use crate::security::{Launch, Security};
use crate::error::error_without_backtrace;
use crate::file_system::{access, acl};
use user_acl::FileRights;
use crate::file_system::file::{File, FileTransferError};
use crate::object_manager::manager::{OBJECT_MANAGER, Object, ObjectPayload};
use crate::scheduling::scheduler::Timer;
use crate::scheduling::task::UserThread;
use user_types::startup::{ExitReason, ProcessExitStatus};
use kernel_routing::io::send_to_device;
use kernel_types::dma::{FromDevice, IoBuffer, ToDevice};
use kernel_types::error::{FileErrorKind, DriverErrorKind, ErrorKind, KernelError};
use kernel_types::fs::{FsCreateParams, Path};
use crate::drivers::drive::vfs::VFS;
use user_types::fs::{FILE_DIRECTORY, OpenFlags, OpenFlagsMask};
use user_types::io::IoOpcode;
use user_types::device::display::{IOCTL_DISPLAY_ALLOCATE, IOCTL_DISPLAY_CAPTURE};
use user_types::object::{ObjectRights, RawHandle as UserHandle};
use user_types::status::{
    FileStatus, IO_STATUS_BUFFER_TOO_SMALL, IO_STATUS_CANCELLED, IO_STATUS_DEVICE_ERROR,
    IO_STATUS_FILE_ERROR_BASE, IO_STATUS_INVALID_HANDLE, IO_STATUS_INVALID_PARAMETER,
    IO_STATUS_MESSAGE_ERROR_BASE, IO_STATUS_QUEUE_FULL, IO_STATUS_NOT_SUPPORTED, IO_STATUS_NO_MEMORY,
    IO_STATUS_SUCCESS, IO_STATUS_TIMEOUT,
};
use kernel_types::io::IoTarget;
use kernel_types::status::{LoadError, PageMapError};
use crate::memory::section::MemorySection;
use kernel_types::request::DeviceControl;
use super::message::{MessageQueue, MessageReceipt, Packet, PostError};

#[derive(Debug, Clone, Copy)]
pub struct IoRequestOutput {
    pub status: u64,
    pub result: u64,
    pub extra: u64,
}

impl IoRequestOutput {
    #[inline]
    pub const fn success(result: u64, extra: u64) -> Self {
        Self {
            status: IO_STATUS_SUCCESS,
            result,
            extra,
        }
    }

    #[inline]
    pub const fn error(status: u64) -> Self {
        Self {
            status,
            result: 0,
            extra: 0,
        }
    }
}

#[derive(Debug)]
pub(crate) enum IoOperationError {
    Kernel { error: KernelError, transferred: usize },
    InvalidParameter,
    InvalidHandle,
    NoMemory,
}

impl From<KernelError> for IoOperationError {
    fn from(error: KernelError) -> Self {
        Self::Kernel { error, transferred: 0 }
    }
}

impl From<FileTransferError> for IoOperationError {
    fn from(failure: FileTransferError) -> Self {
        Self::Kernel { error: failure.error, transferred: failure.transferred }
    }
}

pub(crate) enum IoOperationValue {
    Complete,
    Handle(UserHandle),
    Values(u64, u64),
}

impl From<Result<usize, FileTransferError>> for IoRequestOutput {
    #[inline]
    fn from(result: Result<usize, FileTransferError>) -> Self {
        match result {
            Ok(count) => Self::success(count as u64, 0),
            Err(error) => Err(IoOperationError::from(error)).into(),
        }
    }
}

impl From<Result<IoOperationValue, IoOperationError>> for IoRequestOutput {
    fn from(result: Result<IoOperationValue, IoOperationError>) -> Self {
        match result {
            Ok(IoOperationValue::Complete) => Self::success(0, 0),
            Ok(IoOperationValue::Handle(handle)) => Self::success(handle, 0),
            Ok(IoOperationValue::Values(result, extra)) => Self::success(result, extra),
            Err(error) => {
                let (status, transferred) = match error {
                    IoOperationError::Kernel { error, transferred } => {
                        let status = match error.kind() {
                            ErrorKind::Driver(DriverErrorKind::InvalidParameter) => IO_STATUS_INVALID_PARAMETER,
                            ErrorKind::Driver(DriverErrorKind::InsufficientResources) => IO_STATUS_NO_MEMORY,
                            ErrorKind::File(kind) => IO_STATUS_FILE_ERROR_BASE | FileStatus::from(kind) as u64,
                            ErrorKind::Driver(_) | ErrorKind::Registry(_) => {
                                IO_STATUS_FILE_ERROR_BASE | FileStatus::UnknownFailure as u64
                            }
                        };
                        (status, transferred)
                    }
                    IoOperationError::InvalidParameter => (IO_STATUS_INVALID_PARAMETER, 0),
                    IoOperationError::InvalidHandle => (IO_STATUS_INVALID_HANDLE, 0),
                    IoOperationError::NoMemory => (IO_STATUS_NO_MEMORY, 0),
                };
                Self { status, result: transferred as u64, extra: 0 }
            }
        }
    }
}

pub struct FileObject {
    pub flags: OpenFlagsMask,
    pub(crate) file: File,
    pub(crate) writable: bool,
    pub(crate) appendable: bool,
    pub(crate) attributes: bool,
}

impl Debug for FileObject {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileObject").finish_non_exhaustive()
    }
}

pub enum FileAction {
    Delete(Arc<Security>),
    Rename(Path, Arc<Security>),
    SetLen(u64),
    ZeroRange { offset: u64, length: u64 },
    Metadata,
    Append(IoBuffer<'static, 'static, ToDevice>),
}

pub enum KernelIoOp {
    DebugNop,
    FileOpen {
        owner_pid: u64,
        owner: ProgramHandle,
        path: Path,
        flags: OpenFlagsMask,
    },
    FileRead {
        file: Arc<Object>,
        buffer: IoBuffer<'static, 'static, FromDevice>,
        offset: u64,
    },
    FileWrite {
        file: Arc<Object>,
        buffer: IoBuffer<'static, 'static, ToDevice>,
        offset: u64,
    },
    FileFlush { file: Arc<Object> },
    FileControl { file: Arc<Object>, action: FileAction },
    FileDeletePath {
        path: Path,
        security: Arc<Security>,
    },
    ListDir {
        path: Path,
        security: Arc<Security>,
        output: Option<IoBuffer<'static, 'static, FromDevice>>,
    },
    CreateDir { path: Path, security: Arc<Security> },
    RemoveDir { path: Path, security: Arc<Security> },
    ChangeDirectory {
        owner: ProgramHandle,
        path: Path,
    },
    Launch { owner: ProgramHandle, launch: Launch },
    MqWait { queue: Arc<MessageQueue>, observed: u64 },
    ObjectDestroy {
        object: Arc<Object>,
    },
    MessageSend { queue: Arc<MessageQueue>, packet: Packet },
    ModuleLoad {
        owner: ProgramHandle,
        path: Path,
        search_dirs: Vec<Path>,
    },
    TimerWait {
        timeout_ns: u64,
    },
    ThreadWait { thread: Arc<UserThread> },
    ProcessWait {
        exited: Arc<ProcessExit>,
    },
    Ioctl {
        target: IoTarget,
        code: u32,
        owner: ProgramHandle,
        requestor_pid: u64,
        required: ObjectRights,
        input: Vec<u8>,
        buffer: Option<IoBuffer<'static, 'static, FromDevice>>,
    },
}

impl KernelIoOp {
    #[inline]
    pub fn opcode(&self) -> IoOpcode {
        match self {
            Self::DebugNop => IoOpcode::DebugNop,
            Self::FileOpen { .. } => IoOpcode::FileOpen,
            Self::FileRead { .. } => IoOpcode::FileRead,
            Self::FileWrite { .. } => IoOpcode::FileWrite,
            Self::FileDeletePath { .. } => IoOpcode::FileDelete,
            Self::FileFlush { .. } => IoOpcode::FileFlush,
            Self::FileControl { action, .. } => match action {
                FileAction::Delete(_) => IoOpcode::FileDelete,
                FileAction::Rename(..) => IoOpcode::FileRename,
                FileAction::SetLen(_) => IoOpcode::FileSetLen,
                FileAction::ZeroRange { .. } => IoOpcode::FileZeroRange,
                FileAction::Metadata => IoOpcode::FileMetadata,
                FileAction::Append(_) => IoOpcode::FileAppend,
            },
            Self::ListDir { .. } => IoOpcode::ListDir,
            Self::CreateDir { .. } => IoOpcode::CreateDir,
            Self::RemoveDir { .. } => IoOpcode::RemoveDir,
            Self::ChangeDirectory { .. } => IoOpcode::ChangeDirectory,
            Self::Launch { .. } => IoOpcode::Launch,
            Self::MqWait { .. } => IoOpcode::MqWait,
            Self::ObjectDestroy { .. } => IoOpcode::ObjectDestroy,
            Self::MessageSend { packet, .. } => if packet.delivery.is_some() { IoOpcode::MessageSendAwait } else { IoOpcode::MessageSend },
            Self::ModuleLoad { .. } => IoOpcode::ModuleLoad,
            Self::TimerWait { .. } => IoOpcode::TimerWait,
            Self::ThreadWait { .. } => IoOpcode::ThreadWait,
            Self::ProcessWait { .. } => IoOpcode::ProcessWait,
            Self::Ioctl { .. } => IoOpcode::Ioctl,
        }
    }

    pub async fn execute(self) -> IoRequestOutput {
        match self {
            Self::DebugNop => IoRequestOutput::success(0, 0),
            Self::FileOpen {
                owner_pid,
                owner,
                path,
                flags,
            } => run_file_open(owner_pid, owner, path, flags).await.into(),
            Self::FileRead {
                file,
                buffer,
                offset,
            } => run_file_read(file, buffer, offset).await.0,
            Self::FileWrite {
                file,
                buffer,
                offset,
            } => run_file_write(file, buffer, offset).await.0,
            Self::FileDeletePath { path, security } => {
                let _guard = access::NAMESPACE.write().await;
                remove(&path, &security, None, false).await
                    .map(|_| IoOperationValue::Complete).map_err(IoOperationError::from).into()
            }
            Self::ListDir { path, mut output, security } => {
                let _guard = access::NAMESPACE.read().await;
                if let Err(error) = access::require(&path, &security, FileRights::LIST_DIRECTORY, true).await {
                    return Err(IoOperationError::from(error)).into();
                }
                let mut entries = match File::list_dir(&path).await {
                    Ok(entries) => entries,
                    Err(error) => return Err(IoOperationError::from(error)).into(),
                };
                if path.components().is_empty() {
                    entries.retain(|name| !name.eq_ignore_ascii_case("$VFS"));
                }
                let Some(required) = entries.iter().try_fold(0usize, |n, name| n.checked_add(name.len() + 1)) else {
                    return IoRequestOutput::error(IO_STATUS_NO_MEMORY);
                };
                if output.as_ref().map_or(0, |buf| buf.len()) < required {
                    return IoRequestOutput { status: IO_STATUS_BUFFER_TOO_SMALL, result: required as u64, extra: 0 };
                }
                if let Some(buffer) = &mut output {
                    let mut pos = 0;
                    for name in &entries {
                        if buffer.copy_from_slice(pos, name.as_bytes()).is_err()
                            || buffer.copy_from_slice(pos + name.len(), &[0]).is_err()
                        {
                            return IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER);
                        }
                        pos += name.len() + 1;
                    }
                }
                IoRequestOutput::success(required as u64, entries.len() as u64)
            }
            Self::CreateDir { path, security } => {
                let _guard = access::NAMESPACE.write().await;
                if let Err(error) = access::create(&path, &security, true).await {
                    return Err(IoOperationError::from(error)).into();
                }
                let result = VFS.create(FsCreateParams { path, dir: true, flags: OpenFlags::CreateNew }).await;
                acl::finish().await.and(result).map(|_| IoOperationValue::Complete).map_err(IoOperationError::from).into()
            }
            Self::RemoveDir { path, security } => {
                let _guard = access::NAMESPACE.write().await;
                remove(&path, &security, None, true).await
                    .map(|_| IoOperationValue::Complete).map_err(IoOperationError::from).into()
            }
            Self::FileFlush { file } => run_file_flush(file).await,
            Self::FileControl { file, action } => {
                let handle = file.file();
                let result = match action {
                    FileAction::Delete(security) => {
                        let _guard = access::NAMESPACE.write().await;
                        let path = handle.path.lock().await.clone();
                        remove(&path, &security, Some(handle), false).await
                    }
                    FileAction::Rename(path, security) => {
                        let _guard = access::NAMESPACE.write().await;
                        let src = handle.path.lock().await.clone();
                        async {
                            let directory = acl::kind(&src).await?.ok_or_else(|| error_without_backtrace(FileErrorKind::PathNotFound))?;
                            access::require(&src, &security, FileRights::RENAME, directory).await?;
                            let parent = path.parent().ok_or_else(|| error_without_backtrace(FileErrorKind::BadPath))?;
                            let right = if directory { FileRights::CREATE_DIRECTORY } else { FileRights::CREATE_FILE };
                            access::require(&parent, &security, right, true).await?;
                            acl::begin_rename(&src, &path).await?;
                            let result = handle.rename(&path).await;
                            acl::finish().await.and(result)
                        }.await
                    }
                    FileAction::SetLen(length) => handle.set_len(length).await,
                    FileAction::ZeroRange { offset, length } => handle.zero_range(offset, length).await,
                    FileAction::Metadata => {
                        if !matches!(&file.payload, ObjectPayload::File(f) if f.attributes) {
                            return Err(IoOperationError::from(error_without_backtrace(FileErrorKind::AccessDenied))).into();
                        }
                        return handle.metadata().await.map(|info| {
                            let flags = u64::from(info.attrs) | if info.is_dir { FILE_DIRECTORY } else { 0 };
                            IoOperationValue::Values(info.size, flags)
                        }).map_err(IoOperationError::from).into();
                    }
                    FileAction::Append(buffer) => {
                        let outcome = match handle.append_iobuffer(buffer).await {
                            Ok(outcome) => outcome,
                            Err(error) => return Err(IoOperationError::from(error)).into(),
                        };
                        let transferred = outcome.transfer.bytes_transferred;
                        let mut output = match outcome.transfer.error {
                            Some(error) => IoRequestOutput::from(Err(IoOperationError::Kernel { error, transferred })),
                            None => IoRequestOutput::success(transferred as u64, 0),
                        };
                        output.extra = outcome.new_size;
                        return output;
                    }
                };
                result.map(|_| IoOperationValue::Complete).map_err(IoOperationError::from).into()
            }
            Self::ChangeDirectory { owner, path } => run_change_directory(owner, path).await.into(),
            Self::Launch { owner, launch } => {
                if let Some(path) = &launch.working_directory {
                    let _guard = access::NAMESPACE.read().await;
                    if let Err(error) = access::require(path, &launch.security, FileRights::TRAVERSE, true).await {
                        return Err(IoOperationError::from(error)).into();
                    }
                    if let Err(error) = File::list_dir(path).await {
                        return Err(IoOperationError::from(error)).into();
                    }
                }
                let parent = owner.read().system_queue.lock().as_ref().map(Arc::downgrade).unwrap_or_default();
                let child = match PELoader::load(launch, parent).await {
                    Ok(child) => child,
                    Err(LoadError::Io(error)) => return Err(IoOperationError::from(error)).into(),
                    Err(_) => return IoRequestOutput::error(IO_STATUS_DEVICE_ERROR),
                };
                let pid = child.read().pid;
                let program = owner.read();
                let handle = if program.terminating { 0 } else {
                    program.create_user_handle(
                        Object::new(ObjectPayload::Program(child)),
                        ObjectRights::OBSERVE | ObjectRights::WAIT | ObjectRights::DESTROY,
                    )
                };
                if handle == 0 {
                    drop(PROGRAM_MANAGER.kill_program(pid, ProcessExitStatus { code: 0, reason: ExitReason::Terminated }));
                    return IoRequestOutput::error(IO_STATUS_NO_MEMORY);
                }
                IoRequestOutput::success(handle, pid)
            }
            Self::MqWait { queue, observed } => match queue.wait(observed).await {
                Ok(head) => IoRequestOutput::success(head, 0),
                Err(()) => IoRequestOutput::error(IO_STATUS_INVALID_HANDLE),
            },
            Self::ObjectDestroy { object } => {
                let output = object.destroy().await;
                if output.status == IO_STATUS_SUCCESS
                    && !matches!(object.payload, ObjectPayload::Thread(_) | ObjectPayload::Program(_))
                {
                    let _path = match &object.payload {
                        ObjectPayload::File(file) => Some(file.file.path.lock().await),
                        _ => None,
                    };
                    let _ = OBJECT_MANAGER.unlink_object(&object);
                    object.mark_dead();
                }
                output
            }
            Self::MessageSend { queue, packet } => {
                let delivery = packet.delivery.clone();
                if let Err(error) = queue.post(packet) {
                    return IoRequestOutput::error(match error {
                        PostError::Queue(PageMapError::NoMemory) => IO_STATUS_NO_MEMORY,
                        PostError::Full => IO_STATUS_QUEUE_FULL,
                        _ => IO_STATUS_MESSAGE_ERROR_BASE,
                    });
                }
                match delivery {
                    Some(delivery) => MessageReceipt(delivery).await,
                    None => IoRequestOutput::success(0, 0),
                }
            }
            Self::ModuleLoad {
                owner,
                path,
                search_dirs,
            } => run_module_load(owner, path, search_dirs).await.into(),
            Self::TimerWait { timeout_ns } => {
                Timer::new(timeout_ns).await;
                IoRequestOutput::success(0, 0)
            }
            Self::ProcessWait { exited } => {
                let status = exited.completed.wait().await;
                IoRequestOutput::success(u64::from(status.code), status.reason as u64)
            }
            Self::ThreadWait { thread } => {
                thread.wait().await;
                IoRequestOutput::success(0, 0)
            }
            Self::Ioctl { target, code, input, mut buffer, owner, requestor_pid, required } => {
                let mut request = DeviceControl::new_t(code, input);
                request.requestor_pid = Some(requestor_pid);
                if let Err(error) = send_to_device(target, &mut request).await {
                    return IoRequestOutput::error(match error.kind() {
                        ErrorKind::Driver(DriverErrorKind::Timeout) => IO_STATUS_TIMEOUT,
                        ErrorKind::Driver(DriverErrorKind::NotImplemented) => IO_STATUS_NOT_SUPPORTED,
                        ErrorKind::Driver(DriverErrorKind::InvalidParameter) => IO_STATUS_INVALID_PARAMETER,
                        ErrorKind::Driver(DriverErrorKind::InsufficientResources) => IO_STATUS_NO_MEMORY,
                        ErrorKind::Driver(DriverErrorKind::NoSuchDevice | DriverErrorKind::DeviceRemoving) => IO_STATUS_INVALID_HANDLE,
                        _ => IO_STATUS_DEVICE_ERROR,
                    });
                }
                let Some(bytes) = request.data.view::<Vec<u8>>() else {
                    return IoRequestOutput::error(IO_STATUS_DEVICE_ERROR);
                };
                if buffer.as_ref().map_or(0, |buf| buf.len()) < bytes.len() {
                    return IoRequestOutput {
                        status: IO_STATUS_BUFFER_TOO_SMALL,
                        result: bytes.len() as u64,
                        extra: 0,
                    };
                }
                if buffer.as_mut().is_some_and(|buf| buf.copy_from_slice(0, bytes).is_err()) {
                    return IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER);
                }
                let handle = if let Some(id) = request.memory_export {
                    if !required.contains(ObjectRights::ACQUIRE_MEMORY) {
                        return IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER);
                    }
                    let program = owner.read();
                    if program.terminating { return IoRequestOutput::error(IO_STATUS_CANCELLED); }
                    let Some(section) = MemorySection::acquire(id) else {
                        return IoRequestOutput::error(IO_STATUS_DEVICE_ERROR);
                    };
                    let mut rights = ObjectRights::MAP;
                    if matches!(code, IOCTL_DISPLAY_ALLOCATE | IOCTL_DISPLAY_CAPTURE)
                        && required.contains(ObjectRights::CONFIGURE) && section.is_ram() {
                        rights |= ObjectRights::TRANSFER;
                    }
                    let handle = program.create_user_handle(Object::new(ObjectPayload::MemorySection(section)), rights);
                    if handle == 0 { return IoRequestOutput::error(IO_STATUS_NO_MEMORY); }
                    handle
                } else { 0 };
                IoRequestOutput::success(bytes.len() as u64, handle)
            }
        }
    }
}

async fn run_file_open(
    owner_pid: u64,
    owner: ProgramHandle,
    path: Path,
    flags: OpenFlagsMask,
) -> Result<IoOperationValue, IoOperationError> {
    let security = owner.read().security.clone();
    let creating = flags.contains(OpenFlags::Create) || flags.contains(OpenFlags::CreateNew);
    let _write = if creating { Some(access::NAMESPACE.write().await) } else { None };
    let _read = if !creating { Some(access::NAMESPACE.read().await) } else { None };
    let kind = acl::kind(&path).await?;
    let missing = kind.is_none();
    if missing && !creating {
        return Err(error_without_backtrace(FileErrorKind::PathNotFound).into());
    }
    let rights = access::rights(&path, &security, kind.unwrap_or(false)).await?;
    let read = flags.contains(OpenFlags::ReadOnly) || flags.contains(OpenFlags::ReadWrite);
    let write = flags.contains(OpenFlags::WriteOnly) || flags.contains(OpenFlags::ReadWrite);
    let writable = rights.contains(FileRights::WRITE_DATA);
    let appendable = rights.contains(FileRights::APPEND_DATA);
    let attributes = rights.contains(FileRights::READ_ATTRIBUTES);
    if read && !rights.contains(FileRights::READ_DATA)
        || write && !writable && !appendable
        || !read && !write && !attributes
    {
        return Err(error_without_backtrace(FileErrorKind::AccessDenied).into());
    }
    if missing {
        access::create(&path, &security, false).await?;
    }
    let result = File::open_with_info(&path, flags).await;
    if missing {
        acl::finish().await?;
    }
    let (file, info) = result?;
    let program = owner.read();
    if owner_pid != program.pid || program.terminating {
        return Err(IoOperationError::InvalidHandle);
    }
    let handle = program.create_private_handle(ObjectPayload::File(Box::new(FileObject {
        file, flags, writable, appendable, attributes,
    })));
    if handle == 0 {
        return Err(IoOperationError::NoMemory);
    }
    Ok(IoOperationValue::Values(handle, info.size))
}

pub(crate) async fn run_file_flush(file: Arc<Object>) -> IoRequestOutput {
    file.file().flush().await.map(|_| IoOperationValue::Complete).map_err(IoOperationError::from).into()
}

pub(crate) async fn run_file_read(
    file: Arc<Object>,
    buffer: IoBuffer<'static, 'static, FromDevice>,
    offset: u64,
) -> (IoRequestOutput, Arc<Object>) {
    let result = file.file().read_iobuffer_at(offset, buffer).await;
    (result.into(), file)
}

pub(crate) async fn run_file_write(
    file: Arc<Object>,
    buffer: IoBuffer<'static, 'static, ToDevice>,
    offset: u64,
) -> (IoRequestOutput, Arc<Object>) {
    let result = file.file().write_iobuffer_at(offset, buffer).await;
    (result.into(), file)
}

async fn remove(path: &Path, security: &Security, handle: Option<&File>, directory: bool) -> Result<(), KernelError> {
    if acl::kind(path).await? != Some(directory) {
        return Err(error_without_backtrace(FileErrorKind::PathNotFound));
    }
    access::require(path, security, FileRights::DELETE, directory).await?;
    acl::begin_delete(path).await?;
    let result = if directory {
        File::remove_dir(path).await
    } else if let Some(file) = handle {
        file.delete().await
    } else {
        match File::open(path, OpenFlags::Open | OpenFlags::ReadWrite).await {
            Ok(file) => file.delete().await,
            Err(error) => Err(error),
        }
    };
    acl::finish().await.and(result)
}

async fn run_change_directory(owner: ProgramHandle, path: Path) -> Result<IoOperationValue, IoOperationError> {
    let _guard = access::NAMESPACE.read().await;
    let security = owner.read().security.clone();
    access::require(&path, &security, FileRights::TRAVERSE, true).await?;
    File::list_dir(&path).await?;
    owner.write().working_dir = path;
    Ok(IoOperationValue::Complete)
}

async fn run_module_load(
    owner: ProgramHandle,
    path: Path,
    search_dirs: Vec<Path>,
) -> Result<IoOperationValue, IoOperationError> {
    let module = Program::load_module_for(&owner, path, search_dirs)
        .await.map_err(|e| match e {
            LoadError::Io(error) => IoOperationError::from(error),
            _ => IoOperationError::InvalidParameter,
        })?;
    let handle = owner.read().create_private_handle(ObjectPayload::Module(module));
    if handle == 0 {
        Err(IoOperationError::NoMemory)
    } else {
        Ok(IoOperationValue::Handle(handle))
    }
}
