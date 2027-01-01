use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};
use crate::executable::program::{PROGRAM_MANAGER, ProcessExit, Program, ProgramHandle};
use crate::executable::pe_loadable::PELoader;
use crate::security::Launch;
use crate::file_system::file::{File, FileTransferError};
use crate::object_manager::manager::{OBJECT_MANAGER, Object, ObjectPayload};
use crate::scheduling::scheduler::Timer;
use crate::scheduling::task::UserThread;
use user_types::startup::{ExitReason, ProcessExitStatus};
use kernel_routing::io::send_to_device;
use kernel_types::dma::{FromDevice, IoBuffer, ToDevice};
use kernel_types::error::{DriverErrorKind, ErrorKind, KernelError};
use kernel_types::fs::{FsCreateParams, Path};
use crate::drivers::drive::vfs::VFS;
use user_types::fs::{FILE_DIRECTORY, OpenFlags, OpenFlagsMask};
use user_types::io::IoOpcode;
use user_types::object::{ObjectRights, RawHandle as UserHandle};
use user_types::status::{
    FileStatus, IO_STATUS_BUFFER_TOO_SMALL, IO_STATUS_CANCELLED, IO_STATUS_DEVICE_ERROR,
    IO_STATUS_FILE_ERROR_BASE, IO_STATUS_INVALID_HANDLE, IO_STATUS_INVALID_PARAMETER,
    IO_STATUS_MESSAGE_ERROR_BASE, IO_STATUS_QUEUE_FULL, IO_STATUS_NOT_SUPPORTED, IO_STATUS_NO_MEMORY,
    IO_STATUS_SUCCESS,
};
use kernel_types::io::IoTarget;
use kernel_types::status::PageMapError;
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
}

impl Debug for FileObject {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileObject").finish_non_exhaustive()
    }
}

impl FileObject {
    pub fn new(file: File, flags: OpenFlagsMask) -> Self {
        Self { flags, file }
    }
}

pub enum FileAction {
    Delete,
    Rename(Path),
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
    },
    ListDir {
        path: Path,
        output: Option<IoBuffer<'static, 'static, FromDevice>>,
    },
    CreateDir { path: Path },
    RemoveDir { path: Path },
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
                FileAction::Delete => IoOpcode::FileDelete,
                FileAction::Rename(_) => IoOpcode::FileRename,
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
            Self::FileDeletePath { path } => run_file_delete_path(path).await.into(),
            Self::ListDir { path, mut output } => {
                let entries = match File::list_dir(&path).await {
                    Ok(entries) => entries,
                    Err(error) => return Err(IoOperationError::from(error)).into(),
                };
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
            Self::CreateDir { path } => VFS.create(FsCreateParams {
                path, dir: true, flags: OpenFlags::CreateNew,
            }).await.map(|_| IoOperationValue::Complete).map_err(IoOperationError::from).into(),
            Self::RemoveDir { path } => File::remove_dir(&path).await
                .map(|_| IoOperationValue::Complete).map_err(IoOperationError::from).into(),
            Self::FileFlush { file } => run_file_flush(file).await,
            Self::FileControl { file, action } => {
                let handle = file.file();
                let result = match action {
                    FileAction::Delete => handle.delete().await,
                    FileAction::Rename(path) => handle.rename(&path).await,
                    FileAction::SetLen(length) => handle.set_len(length).await,
                    FileAction::ZeroRange { offset, length } => handle.zero_range(offset, length).await,
                    FileAction::Metadata => {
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
                if let Some(path) = &launch.working_directory
                    && let Err(error) = File::list_dir(path).await
                {
                    return Err(IoOperationError::from(error)).into();
                }
                let parent = owner.read().system_queue.lock().as_ref().map(Arc::downgrade).unwrap_or_default();
                let Ok(child) = PELoader::load(launch, parent).await else {
                    return IoRequestOutput::error(IO_STATUS_DEVICE_ERROR);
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
                    let handle = program.create_private_handle(ObjectPayload::MemorySection(section));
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
    let (file, info) = File::open_with_info(&path, flags).await?;
    let program = owner.read();
    if owner_pid != program.pid || program.terminating {
        return Err(IoOperationError::InvalidHandle);
    }
    let handle = program.create_private_handle(ObjectPayload::File(Box::new(FileObject::new(file, flags))));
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

async fn run_file_delete_path(path: Path) -> Result<IoOperationValue, IoOperationError> {
    let file = File::open(&path, OpenFlags::Open | OpenFlags::ReadWrite).await?;
    file.delete().await?;
    Ok(IoOperationValue::Complete)
}

async fn run_change_directory(owner: ProgramHandle, path: Path) -> Result<IoOperationValue, IoOperationError> {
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
        .await.map_err(|_| IoOperationError::InvalidParameter)?;
    let handle = owner.read().create_private_handle(ObjectPayload::Module(module));
    if handle == 0 {
        Err(IoOperationError::NoMemory)
    } else {
        Ok(IoOperationValue::Handle(handle))
    }
}
