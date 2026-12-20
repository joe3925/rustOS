use alloc::sync::Arc;
use alloc::vec::Vec;
use async_lock::OnceCell;
use core::{fmt, mem};
use core::fmt::{Debug, Formatter};
use core::future::Future;
use core::ops::Deref;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use crate::executable::program::{PROGRAM_MANAGER, Program, ProgramHandle, UserHandle};
use crate::executable::pe_loadable::PELoader;
use crate::executable::security::Security;
use crate::file_system::file::{File, FileTransferError};
use crate::object_manager::manager::{InterfaceMask, OBJECT_MANAGER, Object, ObjectPayload};
use crate::scheduling::runtime::KernelExecutorPlatform;
use crate::scheduling::scheduler::Timer;
use crate::util::generate_guid;
use kernel_executor::runtime::abort_task_if;
use kernel_routing::io::send_to_device;
use kernel_sync::completion::TaskToken;
use kernel_types::guid_to_string;
use kernel_types::object_manager::{ObjectTag, OmError};
use kernel_types::dma::{FromDevice, IoBuffer, ToDevice};
use kernel_types::error::{DriverErrorKind, ErrorKind, FileErrorKind, KernelError};
use kernel_types::fs::{OpenFlags, OpenFlagsMask, Path};
use kernel_types::io::IoTarget;
use kernel_types::device::DeviceAccess;
use kernel_types::status::PageMapError;
use crate::memory::section::MemorySection;
use crate::object_manager::behavior::{DESTROY_BIT, OBSERVE_BIT, WAIT_BIT};
use kernel_types::request::DeviceControl;
use spin::{Mutex, RwLock};
use super::message::{MessageQueue, MessageReceipt, Packet};

pub type RequestId = u64;

pub const IO_STATUS_SUCCESS: u64 = 0;
pub const IO_STATUS_CANCELLED: u64 = 0xC000_0120;
pub const IO_STATUS_INVALID_PARAMETER: u64 = 0xC000_000D;
pub const IO_STATUS_INVALID_HANDLE: u64 = 0xC000_0008;
pub const IO_STATUS_BUFFER_TOO_SMALL: u64 = 0xC000_0023;
pub const IO_STATUS_NO_MEMORY: u64 = 0xC000_0017;
pub const IO_STATUS_NOT_SUPPORTED: u64 = 0xC000_00BB;
pub const IO_STATUS_DEVICE_ERROR: u64 = 0xC000_0185;
pub const IO_STATUS_FILE_ERROR_BASE: u64 = 0x0003_0000;
pub const IO_STATUS_MESSAGE_ERROR_BASE: u64 = 0x0004_0000;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoOpcode {
    FileOpen = 1,
    FileRead = 2,
    FileWrite = 3,
    FileDelete = 4,
    ListDir = 5,
    ChangeDirectory = 6,
    MqWait = 7,
    ObjectDestroy = 8,
    MessageSendAwait = 9,
    ModuleLoad = 10,
    MessageSend = 11,
    Launch = 12,
    SignalReady = 13,
    WaitReady = 14,

    TimerWait = 66,
    ProcessWait = 67,
    Ioctl = 68,
}

impl IoOpcode {
    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::FileOpen),
            2 => Some(Self::FileRead),
            3 => Some(Self::FileWrite),
            4 => Some(Self::FileDelete),
            5 => Some(Self::ListDir),
            6 => Some(Self::ChangeDirectory),
            7 => Some(Self::MqWait),
            8 => Some(Self::ObjectDestroy),
            9 => Some(Self::MessageSendAwait),
            10 => Some(Self::ModuleLoad),
            11 => Some(Self::MessageSend),
            12 => Some(Self::Launch),
            13 => Some(Self::SignalReady),
            14 => Some(Self::WaitReady),
            66 => Some(Self::TimerWait),
            67 => Some(Self::ProcessWait),
            68 => Some(Self::Ioctl),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct UserIoOp {
    pub opcode: u32,
    pub flags: u32,
    pub target_handle: UserHandle,
    pub user_token: u64,
    pub buffer: u64,
    pub length: u64,
    pub offset: u64,
    pub extra0: u64,
    pub extra1: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct UserPathDescriptor {
    pub address: u64,
    pub length: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserIoCompletion {
    pub request_id: RequestId,
    pub user_token: u64,
    pub opcode: u32,
    pub reserved: u32,
    pub status: u64,
    pub result: u64,
    pub extra: u64,
}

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
    Bytes(usize),
    Handle(UserHandle),
    Buffer { address: u64, length: usize },
}

impl From<Result<IoOperationValue, IoOperationError>> for IoRequestOutput {
    fn from(result: Result<IoOperationValue, IoOperationError>) -> Self {
        match result {
            Ok(IoOperationValue::Complete) => Self::success(0, 0),
            Ok(IoOperationValue::Bytes(count)) => Self::success(count as u64, 0),
            Ok(IoOperationValue::Handle(handle)) => Self::success(handle, 0),
            Ok(IoOperationValue::Buffer { address, length }) => Self::success(address, length as u64),
            Err(error) => {
                let (status, transferred) = match error {
                    IoOperationError::Kernel { error, transferred } => {
                        let status = match error.kind() {
                            ErrorKind::Driver(DriverErrorKind::InvalidParameter) => IO_STATUS_INVALID_PARAMETER,
                            ErrorKind::Driver(DriverErrorKind::InsufficientResources) => IO_STATUS_NO_MEMORY,
                            ErrorKind::File(kind) => IO_STATUS_FILE_ERROR_BASE | kind.abi_code(),
                            ErrorKind::Driver(_) | ErrorKind::Registry(_) => {
                                IO_STATUS_FILE_ERROR_BASE | FileErrorKind::UnknownFailure.abi_code()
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

struct FileObjectState {
    file: Option<File>,
    closed: bool,
    next_waiter: u64,
    waiters: Vec<(u64, Waker)>,
}

pub struct FileObject {
    pub flags: OpenFlagsMask,
    state: Mutex<FileObjectState>,
}

impl Debug for FileObject {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileObject").finish_non_exhaustive()
    }
}

impl FileObject {
    pub fn new(file: File, flags: OpenFlagsMask) -> Self {
        Self {
            flags,
            state: Mutex::new(FileObjectState {
                file: Some(file),
                closed: false,
                next_waiter: 0,
                waiters: Vec::new(),
            }),
        }
    }

    pub fn take(self: &Arc<Self>) -> TakeFileFuture {
        TakeFileFuture {
            object: self.clone(),
            waiter: None,
        }
    }

    fn put(&self, file: File) {
        let waiters = {
            let mut state = self.state.lock();
            state.file = Some(file);
            mem::take(&mut state.waiters)
        };

        for (_, waiter) in waiters {
            waiter.wake();
        }
    }
}

pub struct FileLease {
    object: Arc<FileObject>,
    file: Option<File>,
}

impl FileLease {
    #[inline]
    pub fn file(&self) -> &File {
        self.file.as_ref().expect("file lease missing file")
    }

    #[inline]
    pub fn file_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("file lease missing file")
    }

    pub fn close(mut self) {
        let waiters = {
            let mut state = self.object.state.lock();
            state.closed = true;
            mem::take(&mut state.waiters)
        };
        for (_, waiter) in waiters {
            waiter.wake();
        }
        self.file.take();
    }
}

impl Drop for FileLease {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            self.object.put(file);
        }
    }
}

pub struct TakeFileFuture {
    object: Arc<FileObject>,
    waiter: Option<u64>,
}

#[derive(Debug)]
pub struct FileObjectClosed;

impl Future for TakeFileFuture {
    type Output = Result<FileLease, FileObjectClosed>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut state = this.object.state.lock();
        if state.closed || state.file.is_some() {
            if let Some(id) = this.waiter.take() {
                state.waiters.retain(|(waiter, _)| *waiter != id);
            }
        }
        if state.closed {
            return Poll::Ready(Err(FileObjectClosed));
        }
        if let Some(file) = state.file.take() {
            return Poll::Ready(Ok(FileLease {
                object: this.object.clone(),
                file: Some(file),
            }));
        }

        if let Some(waiter) = this.waiter.and_then(|id| {
            state.waiters.iter_mut().find(|(waiter, _)| *waiter == id)
        }) {
            waiter.1.clone_from(cx.waker());
        } else {
            let id = state.next_waiter;
            state.next_waiter = id.checked_add(1).expect("file waiter ID exhausted");
            state.waiters.push((id, cx.waker().clone()));
            this.waiter = Some(id);
        }

        Poll::Pending
    }
}

impl Drop for TakeFileFuture {
    fn drop(&mut self) {
        if let Some(id) = self.waiter.take() {
            self.object.state.lock().waiters.retain(|(waiter, _)| *waiter != id);
        }
    }
}

pub enum KernelIoOp {
    FileOpen {
        owner_pid: u64,
        owner: ProgramHandle,
        path: Path,
        flags: OpenFlagsMask,
    },
    FileRead {
        file: Arc<FileObject>,
        buffer: IoBuffer<'static, 'static, FromDevice>,
        offset: u64,
    },
    FileWrite {
        file: Arc<FileObject>,
        buffer: IoBuffer<'static, 'static, ToDevice>,
        offset: u64,
    },
    FileDeleteHandle {
        file: Arc<FileObject>,
    },
    FileDeletePath {
        path: Path,
    },
    ListDir {
        owner: ProgramHandle,
        path: Path,
    },
    ChangeDirectory {
        owner: ProgramHandle,
        path: Path,
    },
    Launch { owner: ProgramHandle, path: Path, security: Security },
    SignalReady { ready: Arc<OnceCell<bool>> },
    WaitReady { ready: Arc<OnceCell<bool>> },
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
    ProcessWait {
        exited: Arc<OnceCell<()>>,
    },
    Ioctl {
        target: IoTarget,
        code: u32,
        owner: ProgramHandle,
        access: DeviceAccess,
        input: Vec<u8>,
        buffer: Option<IoBuffer<'static, 'static, FromDevice>>,
    },
}

impl KernelIoOp {
    #[inline]
    pub fn opcode(&self) -> IoOpcode {
        match self {
            Self::FileOpen { .. } => IoOpcode::FileOpen,
            Self::FileRead { .. } => IoOpcode::FileRead,
            Self::FileWrite { .. } => IoOpcode::FileWrite,
            Self::FileDeleteHandle { .. } | Self::FileDeletePath { .. } => IoOpcode::FileDelete,
            Self::ListDir { .. } => IoOpcode::ListDir,
            Self::ChangeDirectory { .. } => IoOpcode::ChangeDirectory,
            Self::Launch { .. } => IoOpcode::Launch,
            Self::SignalReady { .. } => IoOpcode::SignalReady,
            Self::WaitReady { .. } => IoOpcode::WaitReady,
            Self::MqWait { .. } => IoOpcode::MqWait,
            Self::ObjectDestroy { .. } => IoOpcode::ObjectDestroy,
            Self::MessageSend { packet, .. } => if packet.delivery.is_some() { IoOpcode::MessageSendAwait } else { IoOpcode::MessageSend },
            Self::ModuleLoad { .. } => IoOpcode::ModuleLoad,
            Self::TimerWait { .. } => IoOpcode::TimerWait,
            Self::ProcessWait { .. } => IoOpcode::ProcessWait,
            Self::Ioctl { .. } => IoOpcode::Ioctl,
        }
    }

    pub async fn execute(self) -> IoRequestOutput {
        match self {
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
            } => run_file_read(file, buffer, offset).await.into(),
            Self::FileWrite {
                file,
                buffer,
                offset,
            } => run_file_write(file, buffer, offset).await.into(),
            Self::FileDeleteHandle { file } => run_file_delete_handle(file).await.into(),
            Self::FileDeletePath { path } => run_file_delete_path(path).await.into(),
            Self::ListDir { owner, path } => run_list_dir(owner, path).await.into(),
            Self::ChangeDirectory { owner, path } => run_change_directory(owner, path).await.into(),
            Self::Launch { owner, path, security } => {
                let Ok(mut loader) = PELoader::new(&path).await else {
                    return IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER);
                };
                let Ok(child) = loader.load(security).await else {
                    return IoRequestOutput::error(IO_STATUS_DEVICE_ERROR);
                };
                let pid = child.read().pid;
                let program = owner.read();
                let handle = if program.terminating { 0 } else {
                    program.create_user_handle_with_interface(Object::new(ObjectPayload::Program(child)),
                        InterfaceMask::new(ObjectTag::Program, OBSERVE_BIT | WAIT_BIT | DESTROY_BIT))
                };
                if handle == 0 {
                    drop(PROGRAM_MANAGER.kill_program(pid));
                    return IoRequestOutput::error(IO_STATUS_NO_MEMORY);
                }
                IoRequestOutput::success(handle, pid)
            }
            Self::SignalReady { ready } => match ready.set(true).await {
                Ok(_) => IoRequestOutput::success(0, 0),
                Err(_) => IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER),
            },
            Self::WaitReady { ready } => if *ready.wait().await {
                IoRequestOutput::success(0, 0)
            } else {
                IoRequestOutput::error(IO_STATUS_CANCELLED)
            },
            Self::MqWait { queue, observed } => match queue.wait(observed).await {
                Ok(head) => IoRequestOutput::success(head, 0),
                Err(()) => IoRequestOutput::error(IO_STATUS_INVALID_HANDLE),
            },
            Self::ObjectDestroy { object } => {
                let output = object.destroy().await;
                if output.status == IO_STATUS_SUCCESS {
                    let _ = OBJECT_MANAGER.unlink_object(&object);
                    object.mark_dead();
                }
                output
            }
            Self::MessageSend { queue, packet } => {
                let delivery = packet.delivery.clone();
                if let Err(error) = queue.post(packet) {
                    return IoRequestOutput::error(match error {
                        PageMapError::NoMemory => IO_STATUS_NO_MEMORY,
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
                exited.wait().await;
                IoRequestOutput::success(0, 0)
            }
            Self::Ioctl { target, code, input, mut buffer, owner, access } => {
                let mut request = DeviceControl::new_t(code, input);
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
                    if access != DeviceAccess::AcquireMemory { return IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER); }
                    let program = owner.read();
                    if program.terminating { return IoRequestOutput::error(IO_STATUS_CANCELLED); }
                    let Some(section) = MemorySection::acquire(id) else {
                        return IoRequestOutput::error(IO_STATUS_DEVICE_ERROR);
                    };
                    let handle = program.create_user_handle_for_object(Object::new(ObjectPayload::MemorySection(section)));
                    if handle == 0 { return IoRequestOutput::error(IO_STATUS_NO_MEMORY); }
                    handle
                } else { 0 };
                IoRequestOutput::success(bytes.len() as u64, handle)
            }
        }
    }
}

const SLOT_BITS: u32 = 20;
pub(crate) const SLOT_COUNT: usize = 1 << SLOT_BITS;
const INDEX_MASK: u64 = (SLOT_COUNT - 1) as u64;
const FREE: u64 = 0;
const RESERVED: u64 = 1;
const INSTALLING: u64 = 2;
const SUBMITTED: u64 = 3;
const CANCEL_REQUESTED: u64 = 4;
const COMPLETED: u64 = 5;
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

struct IoRequestSlot {
    lifecycle: AtomicU64,
    task: AtomicUsize,
}

impl IoRequestSlot {
    fn new() -> Self {
        Self {
            lifecycle: AtomicU64::new(FREE),
            task: AtomicUsize::new(0),
        }
    }

    fn cancel(&self, generation: u64) -> Result<(), RequestTableError> {
        let expected = generation | SUBMITTED;
        if self.lifecycle.load(Ordering::Acquire) == expected {
            let task = TaskToken::from_raw(self.task.load(Ordering::Relaxed))
                .expect("submitted request missing its task");
            let mut claimed = false;
            abort_task_if::<KernelExecutorPlatform>(task, || {
                claimed = self.lifecycle.compare_exchange(
                    expected, generation | CANCEL_REQUESTED, Ordering::AcqRel, Ordering::Acquire,
                ).is_ok();
                claimed
            });
            if claimed {
                return Ok(());
            }
        }
        let state = self.lifecycle.load(Ordering::Acquire);
        if state == (generation | CANCEL_REQUESTED) {
            Ok(())
        } else if state == (generation | COMPLETED) {
            Err(RequestTableError::AlreadyComplete)
        } else {
            Err(RequestTableError::NotFound)
        }
    }
}

pub(crate) struct IoRequestTable {
    initial: Vec<IoRequestSlot>,
    grown: RwLock<Vec<Arc<IoRequestSlot>>>,
    capacity: AtomicUsize,
    live: AtomicUsize,
    maintenance: AtomicBool,
}

enum IoRequestSlotRef<'a> {
    Initial(&'a IoRequestSlot),
    Grown(Arc<IoRequestSlot>),
}

impl Deref for IoRequestSlotRef<'_> {
    type Target = IoRequestSlot;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Initial(slot) => slot,
            Self::Grown(slot) => slot,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestTableError {
    Full,
    NotFound,
    AlreadyComplete,
}

pub(crate) enum ReapReason {
    Completed,
    Rejected,
}

impl IoRequestTable {
    pub fn try_new(capacity: usize) -> Result<Self, RequestTableError> {
        if !(1..=SLOT_COUNT).contains(&capacity) {
            return Err(RequestTableError::Full);
        }
        let mut initial = Vec::new();
        initial.try_reserve_exact(capacity).map_err(|_| RequestTableError::Full)?;
        initial.resize_with(capacity, IoRequestSlot::new);
        Ok(Self {
            initial,
            grown: RwLock::new(Vec::new()),
            capacity: AtomicUsize::new(capacity),
            live: AtomicUsize::new(0),
            maintenance: AtomicBool::new(false),
        })
    }

    fn allocate_from<'a>(
        &self,
        slots: impl Iterator<Item = &'a IoRequestSlot>,
        base: usize,
    ) -> Result<Option<RequestId>, RequestTableError> {
        for (index, slot) in slots.enumerate() {
            if slot.lifecycle.load(Ordering::Relaxed) != FREE {
                continue;
            }
            let generation = NEXT_GENERATION
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                    (next < (1 << (63 - SLOT_BITS))).then_some(next + 1)
                })
                .map_err(|_| RequestTableError::Full)? << SLOT_BITS;
            if slot.lifecycle.compare_exchange(
                FREE, generation | RESERVED, Ordering::AcqRel, Ordering::Relaxed,
            ).is_ok() {
                self.live.fetch_add(1, Ordering::Relaxed);
                return Ok(Some(generation | (base + index) as u64));
            }
        }
        Ok(None)
    }

    pub fn allocate(&self) -> Result<RequestId, RequestTableError> {
        loop {
            if let Some(id) = self.allocate_from(self.initial.iter(), 0)? {
                return Ok(id);
            }
            let grown = self.grown.read();
            if let Some(id) = self.allocate_from(grown.iter().map(Arc::as_ref), self.initial.len())? {
                return Ok(id);
            }
            let current = self.initial.len() + grown.len();
            drop(grown);
            let add = current.div_ceil(2).min(SLOT_COUNT - current);
            if add == 0 {
                return Err(RequestTableError::Full);
            }
            let mut grown = self.grown.write();
            if self.initial.len() + grown.len() != current {
                continue;
            }
            grown.try_reserve(add).map_err(|_| RequestTableError::Full)?;
            for _ in 0..add {
                match Arc::try_new(IoRequestSlot::new()) {
                    Ok(slot) => grown.push(slot),
                    Err(_) => {
                        grown.truncate(current - self.initial.len());
                        return Err(RequestTableError::Full);
                    }
                }
            }
            self.capacity.store(current + add, Ordering::SeqCst);
        }
    }

    pub fn install_task(&self, request_id: RequestId, task: TaskToken) {
        let generation = request_id & !INDEX_MASK;
        let slot = self.find_slot(request_id).expect("missing request reservation");
        slot.lifecycle.compare_exchange(
            generation | RESERVED, generation | INSTALLING, Ordering::AcqRel, Ordering::Acquire,
        ).expect("invalid request reservation");
        slot.task.store(task.raw(), Ordering::Relaxed);
        slot.lifecycle.store(generation | SUBMITTED, Ordering::SeqCst);
    }

    pub fn complete(&self, request_id: RequestId) -> Result<(), RequestTableError> {
        let slot = self.find_slot(request_id)?;
        let generation = request_id & !INDEX_MASK;
        match slot.lifecycle.try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
            (state == (generation | SUBMITTED) || state == (generation | CANCEL_REQUESTED))
                .then_some(generation | COMPLETED)
        }) {
            Ok(_) => Ok(()),
            Err(state) if state == (generation | COMPLETED) => Err(RequestTableError::AlreadyComplete),
            Err(_) => Err(RequestTableError::NotFound),
        }
    }

    pub fn cancel(&self, request_id: RequestId) -> Result<(), RequestTableError> {
        self.find_slot(request_id)?.cancel(request_id & !INDEX_MASK)
    }

    pub fn cancel_all(&self) {
        for index in 0..self.capacity.load(Ordering::SeqCst) {
            let Ok(slot) = self.find_slot(index as u64) else { continue };
            let state = slot.lifecycle.load(Ordering::SeqCst);
            if state & INDEX_MASK == SUBMITTED {
                let _ = slot.cancel(state & !INDEX_MASK);
            }
        }
    }

    pub fn reap(&self, request_id: RequestId, reason: ReapReason) {
        let Ok(slot) = self.find_slot(request_id) else { return };
        let expected = (request_id & !INDEX_MASK) | match reason {
            ReapReason::Completed => COMPLETED,
            ReapReason::Rejected => RESERVED,
        };
        if slot.lifecycle.compare_exchange(expected, FREE, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return;
        }
        let live = self.live.fetch_sub(1, Ordering::AcqRel) - 1;
        let capacity = self.capacity.load(Ordering::Acquire);
        if capacity <= self.initial.len() || live.saturating_mul(2) > capacity
            || self.maintenance.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let target = capacity.saturating_sub(capacity.div_ceil(4)).max(live);
        let mut grown = self.grown.write();
        while self.initial.len() + grown.len() > target
            && grown.last().is_some_and(|slot| slot.lifecycle.load(Ordering::Acquire) == FREE)
        {
            grown.pop();
        }
        self.capacity.store(self.initial.len() + grown.len(), Ordering::SeqCst);
        self.maintenance.store(false, Ordering::Release);
    }

    fn find_slot(&self, request_id: RequestId) -> Result<IoRequestSlotRef<'_>, RequestTableError> {
        let index = (request_id & INDEX_MASK) as usize;
        if let Some(slot) = self.initial.get(index) {
            Ok(IoRequestSlotRef::Initial(slot))
        } else {
            self.grown.read().get(index - self.initial.len()).cloned()
                .map(IoRequestSlotRef::Grown)
                .ok_or(RequestTableError::NotFound)
        }
    }
}

async fn run_file_open(
    owner_pid: u64,
    owner: ProgramHandle,
    path: Path,
    flags: OpenFlagsMask,
) -> Result<IoOperationValue, IoOperationError> {
    let file = File::open(&path, flags).await?;
    let program = owner.read();
    if owner_pid != program.pid {
        return Err(IoOperationError::InvalidHandle);
    }
    let handle = program.publish_resource(
        "IoEndpoints",
        guid_to_string(&generate_guid()),
        ObjectPayload::File(Arc::new(FileObject::new(file, flags))),
    ).map_err(|error| match error {
        OmError::OutOfMemory => IoOperationError::NoMemory,
        _ => IoOperationError::InvalidHandle,
    })?;
    Ok(IoOperationValue::Handle(handle))
}

pub(crate) async fn run_file_read(
    file: Arc<FileObject>,
    buffer: IoBuffer<'static, 'static, FromDevice>,
    offset: u64,
) -> Result<IoOperationValue, IoOperationError> {
    if buffer.len() == 0 {
        return Ok(IoOperationValue::Bytes(0));
    }
    let lease = file.take().await.map_err(|_| IoOperationError::InvalidHandle)?;
    let result = lease.file().read_iobuffer_at(offset, buffer).await;
    drop(lease);
    Ok(IoOperationValue::Bytes(result?))
}

pub(crate) async fn run_file_write(
    file: Arc<FileObject>,
    buffer: IoBuffer<'static, 'static, ToDevice>,
    offset: u64,
) -> Result<IoOperationValue, IoOperationError> {
    if buffer.len() == 0 {
        return Ok(IoOperationValue::Bytes(0));
    }
    let mut lease = file.take().await.map_err(|_| IoOperationError::InvalidHandle)?;
    let result = lease.file_mut().write_iobuffer_at(offset, buffer).await;
    drop(lease);
    Ok(IoOperationValue::Bytes(result?))
}

async fn run_file_delete_handle(file: Arc<FileObject>) -> Result<IoOperationValue, IoOperationError> {
    let mut lease = file.take().await.map_err(|_| IoOperationError::InvalidHandle)?;
    lease.file_mut().delete().await?;
    Ok(IoOperationValue::Complete)
}

async fn run_file_delete_path(path: Path) -> Result<IoOperationValue, IoOperationError> {
    let mut file = File::open(&path, OpenFlags::Open | OpenFlags::ReadWrite).await?;
    file.delete().await?;
    Ok(IoOperationValue::Complete)
}

async fn run_list_dir(owner: ProgramHandle, path: Path) -> Result<IoOperationValue, IoOperationError> {
    let entries = File::list_dir(&path).await?;
    let mut bytes = entries.join("\n").into_bytes();
    bytes.push(0);
    let program = owner.read();
    if program.terminating {
        return Err(IoOperationError::InvalidHandle);
    }
    let dst = program.virtual_map_auto_alloc(bytes.len()).map_err(|_| IoOperationError::NoMemory)?;
    let address = dst.as_u64();
    let copied = program.user_memory.lock().write_user(address, &bytes);
    if copied.is_err() {
        program.unmap_user_vm(dst, bytes.len()).map_err(|_| IoOperationError::NoMemory)?;
        return Err(IoOperationError::InvalidParameter);
    }
    Ok(IoOperationValue::Buffer { address, length: bytes.len() })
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
    let object = Object::new(ObjectPayload::Module(module));
    let handle = owner.read().create_user_handle_for_object(object);
    if handle == 0 {
        Err(IoOperationError::NoMemory)
    } else {
        Ok(IoOperationValue::Handle(handle))
    }
}
