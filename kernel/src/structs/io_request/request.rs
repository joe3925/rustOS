use alloc::format;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::{fmt, mem};
use core::fmt::{Debug, Formatter};
use core::future::Future;
use core::ops::Deref;
use core::pin::Pin;
use core::ptr::copy_nonoverlapping;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use crate::executable::program::{Program, ProgramHandle, QueueHandle, UserHandle, UserMessage};
use crate::file_system::file::File;
use crate::memory::io_buffer::OwnedIoBuffer;
use crate::memory::paging::layout::{base_page_size, kernel_space_base};
use crate::object_manager::manager::{OBJECT_MANAGER, Object, ObjectPayload};
use crate::scheduling::runtime::runtime::KernelExecutorPlatform;
use crate::util::generate_guid;
use kernel_executor::runtime::runtime::abort_task;
use kernel_sync::completion::TaskToken;
use kernel_types::guid_to_string;
use kernel_types::dma::{FromDevice, ToDevice};
use kernel_types::error::{DriverErrorKind, ErrorKind, FileErrorKind, KernelError};
use kernel_types::fs::{OpenFlags, Path};
use kernel_types::object_manager::ObjectTag;
use spin::{Mutex, RwLock};
use super::message::{MessageSendFuture, MqReceiveFuture};

pub type RequestId = u64;

pub const IO_STATUS_SUCCESS: u64 = 0;
pub const IO_STATUS_CANCELLED: u64 = 0xC000_0120;
pub const IO_STATUS_INVALID_PARAMETER: u64 = 0xC000_000D;
pub const IO_STATUS_INVALID_HANDLE: u64 = 0xC000_0008;
pub const IO_STATUS_BUFFER_TOO_SMALL: u64 = 0xC000_0023;
pub const IO_STATUS_NO_MEMORY: u64 = 0xC000_0017;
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
    MqReceive = 7,
    ObjectDestroy = 8,
    MessageSendAwait = 9,
    ModuleLoad = 10,

    SocketRecv = 64,
    SocketSend = 65,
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
            7 => Some(Self::MqReceive),
            8 => Some(Self::ObjectDestroy),
            9 => Some(Self::MessageSendAwait),
            10 => Some(Self::ModuleLoad),
            64 => Some(Self::SocketRecv),
            65 => Some(Self::SocketSend),
            66 => Some(Self::TimerWait),
            67 => Some(Self::ProcessWait),
            68 => Some(Self::Ioctl),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoRequestState {
    Free = 0,
    Submitted = 1,
    Running = 2,
    CancelRequested = 3,
    CompleteQueued = 4,
    Reaped = 5,
}

impl IoRequestState {
    #[inline]
    pub fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Free,
            1 => Self::Submitted,
            2 => Self::Running,
            3 => Self::CancelRequested,
            4 => Self::CompleteQueued,
            5 => Self::Reaped,
            _ => Self::Free,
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

struct FileObjectState {
    file: Option<File>,
    closed: bool,
    next_waiter: u64,
    waiters: Vec<(u64, Waker)>,
}

pub struct FileObject {
    state: Mutex<FileObjectState>,
}

impl Debug for FileObject {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileObject").finish_non_exhaustive()
    }
}

impl FileObject {
    pub fn new(file: File) -> Self {
        Self {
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
        flags: Vec<OpenFlags>,
        user_token: u64,
    },
    FileRead {
        file: Arc<FileObject>,
        buffer: OwnedIoBuffer<FromDevice>,
        offset: u64,
        user_token: u64,
    },
    FileWrite {
        file: Arc<FileObject>,
        buffer: OwnedIoBuffer<ToDevice>,
        offset: u64,
        user_token: u64,
    },
    FileDeleteHandle {
        file: Arc<FileObject>,
        user_token: u64,
    },
    FileDeletePath {
        path: Path,
        user_token: u64,
    },
    ListDir {
        owner: ProgramHandle,
        path: Path,
        user_token: u64,
    },
    ChangeDirectory {
        owner: ProgramHandle,
        path: Path,
        user_token: u64,
    },
    MqReceive {
        queue: QueueHandle,
        buffer: OwnedIoBuffer<FromDevice>,
        user_token: u64,
    },
    ObjectDestroy {
        object: Arc<Object>,
        user_token: u64,
    },
    MessageSendAwait {
        target: ProgramHandle,
        buffer: OwnedIoBuffer<ToDevice>,
        sender: UserHandle,
        user_token: u64,
    },
    ModuleLoad {
        owner: ProgramHandle,
        path: Path,
        search_dirs: Vec<Path>,
        user_token: u64,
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
            Self::MqReceive { .. } => IoOpcode::MqReceive,
            Self::ObjectDestroy { .. } => IoOpcode::ObjectDestroy,
            Self::MessageSendAwait { .. } => IoOpcode::MessageSendAwait,
            Self::ModuleLoad { .. } => IoOpcode::ModuleLoad,
        }
    }

    #[inline]
    pub fn user_token(&self) -> u64 {
        match self {
            Self::FileOpen { user_token, .. }
            | Self::FileRead { user_token, .. }
            | Self::FileWrite { user_token, .. }
            | Self::FileDeleteHandle { user_token, .. }
            | Self::FileDeletePath { user_token, .. }
            | Self::ListDir { user_token, .. }
            | Self::ChangeDirectory { user_token, .. }
            | Self::MqReceive { user_token, .. }
            | Self::ObjectDestroy { user_token, .. } => *user_token,
            Self::MessageSendAwait { user_token, .. } | Self::ModuleLoad { user_token, .. } => {
                *user_token
            }
        }
    }

    pub async fn execute(self) -> IoRequestOutput {
        match self {
            Self::FileOpen {
                owner_pid,
                owner,
                path,
                flags,
                ..
            } => run_file_open(owner_pid, owner, path, flags).await,
            Self::FileRead {
                file,
                buffer,
                offset,
                ..
            } => run_file_read(file, buffer, offset).await,
            Self::FileWrite {
                file,
                buffer,
                offset,
                ..
            } => run_file_write(file, buffer, offset).await,
            Self::FileDeleteHandle { file, .. } => run_file_delete_handle(file).await,
            Self::FileDeletePath { path, .. } => run_file_delete_path(path).await,
            Self::ListDir { owner, path, .. } => run_list_dir(owner, path).await,
            Self::ChangeDirectory { owner, path, .. } => run_change_directory(owner, path).await,
            Self::MqReceive { queue, buffer, .. } => {
                MqReceiveFuture {
                    registration: queue.queue.registration(),
                    queue,
                    buffer: Some(buffer),
                }
                .await
            }
            Self::ObjectDestroy { object, .. } => {
                let output = object.destroy().await;
                if output.status == IO_STATUS_SUCCESS {
                    let _ = OBJECT_MANAGER.unlink_object(&object);
                    object.mark_dead();
                }
                output
            }
            Self::MessageSendAwait {
                target,
                buffer,
                sender,
                ..
            } => {
                let mut wire = UserMessage([0; 48]);
                let result = buffer.copy_to_slice(&mut wire.0);
                drop(buffer);
                match result {
                    Ok(()) => {
                        let Some(mut message) = wire.decode() else {
                            return IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER);
                        };
                        message.sender = Some(sender);
                        message.delivery = None;
                        MessageSendFuture::new(target, message).await
                    }
                    Err(_) => IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER),
                }
            }
            Self::ModuleLoad {
                owner,
                path,
                search_dirs,
                ..
            } => run_module_load(owner, path, search_dirs).await,
        }
    }
}

pub struct IoRequestSlot {
    pub request_id: AtomicU64,
    pub state: AtomicU8,
    pub task: AtomicUsize,
}

impl IoRequestSlot {
    pub fn new() -> Self {
        Self {
            request_id: AtomicU64::new(0),
            state: AtomicU8::new(IoRequestState::Free as u8),
            task: AtomicUsize::new(0),
        }
    }
}

pub struct IoRequestTable {
    slots: RwLock<Vec<Arc<IoRequestSlot>>>,
    initial_slots: Box<[Arc<IoRequestSlot>]>,
    initial_capacity: usize,
    capacity: AtomicUsize,
    next_generation: AtomicU32,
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
pub enum RequestTableError {
    Full,
    NotFound,
    AlreadyComplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompleteTransition {
    Normal,
    Cancelled,
}

impl IoRequestTable {
    pub fn new(capacity: usize) -> Self {
        assert!(capacity <= u32::MAX as usize);
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(Arc::new(IoRequestSlot::new()));
        }

        Self {
            initial_slots: slots.clone().into_boxed_slice(),
            slots: RwLock::new(slots),
            initial_capacity: capacity,
            capacity: AtomicUsize::new(capacity),
            next_generation: AtomicU32::new(1),
            live: AtomicUsize::new(0),
            maintenance: AtomicBool::new(false),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity.load(Ordering::Acquire)
    }

    fn allocate_from(&self, slots: &[Arc<IoRequestSlot>], base: usize) -> Result<Option<RequestId>, RequestTableError> {

        for (index, slot) in slots.iter().enumerate() {
            if slot.state.load(Ordering::Acquire) != IoRequestState::Free as u8 {
                continue;
            }
            let generation = self.next_generation
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |next| next.checked_add(1))
                .map_err(|_| RequestTableError::Full)?;
            if slot
                .state
                .compare_exchange(
                    IoRequestState::Free as u8,
                    IoRequestState::Submitted as u8,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                continue;
            }

            let request_id = ((generation as u64) << 32) | ((base + index) as u64 + 1);
            slot.request_id.store(request_id, Ordering::Release);
            slot.task.store(0, Ordering::Release);
            self.live.fetch_add(1, Ordering::AcqRel);
            return Ok(Some(request_id));
        }
        Ok(None)
    }

    pub fn allocate(&self) -> Result<RequestId, RequestTableError> {

        loop {
            if self.next_generation.load(Ordering::Acquire) == u32::MAX {
                return Err(RequestTableError::Full);
            }
            if let Some(request_id) = self.allocate_from(&self.initial_slots, 0)? {
                return Ok(request_id);
            }
            let slots = self.slots.read();
            if let Some(request_id) = self.allocate_from(
                &slots[self.initial_capacity..],
                self.initial_capacity,
            )? {
                return Ok(request_id);
            }
            let current = slots.len();
            drop(slots);
            let add = current.div_ceil(2).max(1);
            if current.checked_add(add).is_none_or(|next| next > u32::MAX as usize) {
                return Err(RequestTableError::Full);
            }
            let mut slots = self.slots.write();
            if self.next_generation.load(Ordering::Acquire) == u32::MAX {
                return Err(RequestTableError::Full);
            }
            if slots.len() != current {
                continue;
            }
            if slots.try_reserve(add).is_err() {
                return Err(RequestTableError::Full);
            }
            let old_len = slots.len();
            for _ in 0..add {
                match Arc::try_new(IoRequestSlot::new()) {
                    Ok(slot) => slots.push(slot),
                    Err(_) => {
                        slots.truncate(old_len);
                        return Err(RequestTableError::Full);
                    }
                }
            }
            self.capacity.store(slots.len(), Ordering::Release);
        }
    }

    pub fn mark_running_or_cancelled(
        &self,
        request_id: RequestId,
    ) -> Result<CompleteTransition, RequestTableError> {

        let slot = self.find_slot(request_id)?;

        loop {
            let state = IoRequestState::from_u8(slot.state.load(Ordering::Acquire));
            match state {
                IoRequestState::Submitted => {
                    if slot
                        .state
                        .compare_exchange(
                            IoRequestState::Submitted as u8,
                            IoRequestState::Running as u8,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        return Ok(CompleteTransition::Normal);
                    }
                }
                IoRequestState::Running => return Ok(CompleteTransition::Normal),
                IoRequestState::CancelRequested => return Ok(CompleteTransition::Cancelled),
                IoRequestState::CompleteQueued | IoRequestState::Reaped | IoRequestState::Free => {
                    return Err(RequestTableError::AlreadyComplete);
                }
            }
        }
    }

    pub fn complete(&self, request_id: RequestId) -> Result<CompleteTransition, RequestTableError> {

        let slot = self.find_slot(request_id)?;
        loop {
            let state = IoRequestState::from_u8(slot.state.load(Ordering::Acquire));
            let transition = match state {
                IoRequestState::Submitted | IoRequestState::Running => CompleteTransition::Normal,
                IoRequestState::CancelRequested => CompleteTransition::Cancelled,
                IoRequestState::CompleteQueued | IoRequestState::Reaped | IoRequestState::Free => {
                    return Err(RequestTableError::AlreadyComplete);
                }
            };

            if slot
                .state
                .compare_exchange(
                    state as u8,
                    IoRequestState::CompleteQueued as u8,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                slot.task.store(0, Ordering::Release);
                return Ok(transition);
            }
        }
    }

    pub fn cancel(&self, request_id: RequestId) -> Result<(), RequestTableError> {

        let slot = self.find_slot(request_id)?;
        loop {
            let state = IoRequestState::from_u8(slot.state.load(Ordering::Acquire));
            match state {
                IoRequestState::Submitted | IoRequestState::Running => {
                    if slot
                        .state
                        .compare_exchange(
                            state as u8,
                            IoRequestState::CancelRequested as u8,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        if let Some(task) = TaskToken::from_raw(slot.task.load(Ordering::Acquire)) {
                            let _ = abort_task::<KernelExecutorPlatform>(task);
                        }
                        return Ok(());
                    }
                }
                IoRequestState::CancelRequested => return Ok(()),
                IoRequestState::CompleteQueued | IoRequestState::Reaped | IoRequestState::Free => {
                    return Err(RequestTableError::AlreadyComplete);
                }
            }
        }
    }

    pub fn cancel_all(&self) {

        let slots = self.slots.read();
        for slot in slots.iter() {
            loop {
                let state = IoRequestState::from_u8(slot.state.load(Ordering::Acquire));
                match state {
                    IoRequestState::Submitted | IoRequestState::Running => {
                        if slot
                            .state
                            .compare_exchange(
                                state as u8,
                                IoRequestState::CancelRequested as u8,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_ok()
                        {
                            if let Some(task) =
                                TaskToken::from_raw(slot.task.load(Ordering::Acquire))
                            {
                                let _ = abort_task::<KernelExecutorPlatform>(task);
                            }
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
    }

    pub fn install_task(&self, request_id: RequestId, task: TaskToken) {
        if let Ok(slot) = self.find_slot(request_id) {
            slot.task.store(task.raw(), Ordering::Release);
            if IoRequestState::from_u8(slot.state.load(Ordering::Acquire))
                == IoRequestState::CancelRequested
            {
                let _ = abort_task::<KernelExecutorPlatform>(task);
            }
        }
    }

    pub fn reap(&self, request_id: RequestId) {

        let Ok(slot) = self.find_slot(request_id) else {
            return;
        };

        if slot
            .state
            .compare_exchange(
                IoRequestState::CompleteQueued as u8,
                IoRequestState::Reaped as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            slot.request_id.store(0, Ordering::Release);
            slot.task.store(0, Ordering::Release);
            slot.state
                .store(IoRequestState::Free as u8, Ordering::Release);
            self.live.fetch_sub(1, Ordering::AcqRel);
            self.shrink_if_underused();
        }
    }

    pub fn reap_submitted(&self, request_id: RequestId) {
        let Ok(slot) = self.find_slot(request_id) else {
            return;
        };
        if slot
            .state
            .fetch_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |state| {
                    matches!(
                        IoRequestState::from_u8(state),
                        IoRequestState::Submitted | IoRequestState::CancelRequested
                    )
                    .then_some(IoRequestState::Reaped as u8)
                },
            )
            .is_ok()
        {
            slot.task.store(0, Ordering::Release);
            slot.request_id.store(0, Ordering::Release);
            slot.state.store(IoRequestState::Free as u8, Ordering::Release);
            self.live.fetch_sub(1, Ordering::AcqRel);
            self.shrink_if_underused();
        }
    }

    fn shrink_if_underused(&self) {
        let capacity = self.capacity();
        let live = self.live.load(Ordering::Acquire);
        if capacity <= self.initial_capacity || live.saturating_mul(2) > capacity {
            return;
        }
        if self.maintenance.swap(true, Ordering::AcqRel) {
            return;
        }
        let target = capacity
            .saturating_sub(capacity.div_ceil(4))
            .max(self.initial_capacity)
            .max(live);
        let mut slots = self.slots.write();
        while slots.len() > target {
            let removable = slots.last().is_some_and(|slot| {
                slot.state.load(Ordering::Acquire) == IoRequestState::Free as u8
            });
            if !removable {
                break;
            }
            slots.pop();
        }
        self.capacity.store(slots.len(), Ordering::Release);
        self.maintenance.store(false, Ordering::Release);
    }

    fn find_slot(&self, request_id: RequestId) -> Result<IoRequestSlotRef<'_>, RequestTableError> {

        let raw_index = request_id as u32;
        if raw_index == 0 {
            return Err(RequestTableError::NotFound);
        }
        let index = raw_index as usize - 1;
        let slot = if let Some(slot) = self.initial_slots.get(index) {
            IoRequestSlotRef::Initial(slot)
        } else {
            IoRequestSlotRef::Grown(
                self.slots
                    .read()
                    .get(index)
                    .cloned()
                    .ok_or(RequestTableError::NotFound)?,
            )
        };
        if slot.request_id.load(Ordering::Acquire) == request_id {
            Ok(slot)
        } else {
            Err(RequestTableError::NotFound)
        }
    }
}
fn kernel_error_status(error: KernelError) -> u64 {
    match error.kind() {
        ErrorKind::Driver(DriverErrorKind::InvalidParameter) => IO_STATUS_INVALID_PARAMETER,
        ErrorKind::Driver(DriverErrorKind::InsufficientResources) => IO_STATUS_NO_MEMORY,
        ErrorKind::File(kind) => {
            let code = match kind {
                FileErrorKind::AlreadyExists => 1,
                FileErrorKind::PathNotFound => 2,
                FileErrorKind::UnknownFailure => 3,
                FileErrorKind::NoBuffer => 4,
                FileErrorKind::BufferError(_) => 5,
                FileErrorKind::FilesystemError => 6,
                FileErrorKind::NotFat => 8,
                FileErrorKind::DriveNotFound => 9,
                FileErrorKind::IncompatibleFlags => 10,
                FileErrorKind::CorruptFilesystem => 11,
                FileErrorKind::InternalError => 12,
                FileErrorKind::BadPath => 13,
                FileErrorKind::AccessDenied => 14,
                FileErrorKind::NoSpace => 15,
                FileErrorKind::FileTooLarge => 16,
            };
            IO_STATUS_FILE_ERROR_BASE | code
        }
        ErrorKind::Driver(_) | ErrorKind::Registry(_) => IO_STATUS_FILE_ERROR_BASE | 3,
    }
}

#[inline(always)]
fn is_user_addr(addr: u64) -> bool {
    (base_page_size()..kernel_space_base().as_u64()).contains(&addr)
}

#[inline(always)]
fn user_ptr_range_ok(addr: u64, bytes: usize) -> bool {
    if bytes == 0 {
        return true;
    }

    is_user_addr(addr)
        && addr
            .checked_add(bytes as u64)
            .is_some_and(|end| is_user_addr(end - 1))
}

fn copy_to_user_bytes(owner: &ProgramHandle, dst: u64, bytes: &[u8]) -> Result<(), u64> {
    if !user_ptr_range_ok(dst, bytes.len()) {
        return Err(IO_STATUS_INVALID_PARAMETER);
    }
    let program = owner.read();
    unsafe {
        program.user_memory.lock().access_bytes(
            kernel_types::arch::VirtAddr::new(dst), bytes.len(), true, true, |target, offset, count| {
                copy_nonoverlapping(bytes.as_ptr().add(offset), target, count);
            },
        ).map_err(|_| IO_STATUS_INVALID_PARAMETER)
    }
}

fn alloc_user_bytes(owner: &ProgramHandle, bytes: &[u8]) -> Result<u64, u64> {
    let dst = owner
        .read()
        .virtual_map_auto_alloc(bytes.len())
        .map_err(|_| IO_STATUS_NO_MEMORY)?;
    copy_to_user_bytes(owner, dst.as_u64(), bytes)?;
    Ok(dst.as_u64())
}

#[inline]
fn create_file_handle(
    owner_pid: u64,
    owner: &ProgramHandle,
    file: File,
) -> Result<UserHandle, u64> {
    let dir = format!("\\Process\\{}\\Resources\\IoEndpoints", owner_pid);
    OBJECT_MANAGER
        .mkdir_p(dir.clone())
        .map_err(|_| IO_STATUS_INVALID_PARAMETER)?;

    let name = guid_to_string(&generate_guid());
    let file_object = Arc::new(FileObject::new(file));
    let object = Object::with_name(
        ObjectTag::File,
        name.clone(),
        ObjectPayload::File(file_object),
    );
    OBJECT_MANAGER
        .link(format!("{}\\{}", dir, name), &object)
        .map_err(|_| IO_STATUS_INVALID_PARAMETER)?;

    Ok(owner.read().create_user_handle_for_object(object))
}

async fn run_file_open(
    owner_pid: u64,
    owner: ProgramHandle,
    path: Path,
    flags: Vec<OpenFlags>,
) -> IoRequestOutput {
    match File::open(&path, &flags).await {
        Ok(file) => match create_file_handle(owner_pid, &owner, file) {
            Ok(handle) => IoRequestOutput::success(handle, 0),
            Err(status) => IoRequestOutput::error(status),
        },
        Err(error) => IoRequestOutput::error(kernel_error_status(error)),
    }
}

pub(crate) async fn run_file_read(
    file: Arc<FileObject>,
    buffer: OwnedIoBuffer<FromDevice>,
    offset: u64,
) -> IoRequestOutput {
    if buffer.len() == 0 {
        return IoRequestOutput::success(0, 0);
    }

    let lease = match file.take().await {
        Ok(lease) => lease,
        Err(_) => return IoRequestOutput::error(IO_STATUS_INVALID_HANDLE),
    };
    let mut buffer = buffer;
    let io_buffer = buffer.take();
    let n = match lease.file().read_iobuffer_at(offset, io_buffer).await {
        Ok(n) => n,
        Err(error) => return IoRequestOutput::error(kernel_error_status(error)),
    };
    drop(buffer);
    drop(lease);
    IoRequestOutput::success(n as u64, 0)
}

pub(crate) async fn run_file_write(
    file: Arc<FileObject>,
    buffer: OwnedIoBuffer<ToDevice>,
    offset: u64,
) -> IoRequestOutput {
    if buffer.len() == 0 {
        return IoRequestOutput::success(0, 0);
    }

    let mut lease = match file.take().await {
        Ok(lease) => lease,
        Err(_) => return IoRequestOutput::error(IO_STATUS_INVALID_HANDLE),
    };
    let mut buffer = buffer;
    let io_buffer = buffer.take();
    let output = match lease.file_mut().write_iobuffer_at(offset, io_buffer).await {
        Ok(written) => IoRequestOutput::success(written as u64, 0),
        Err(error) => IoRequestOutput::error(kernel_error_status(error)),
    };
    drop(buffer);
    output
}

async fn run_file_delete_handle(file: Arc<FileObject>) -> IoRequestOutput {
    let mut lease = match file.take().await {
        Ok(lease) => lease,
        Err(_) => return IoRequestOutput::error(IO_STATUS_INVALID_HANDLE),
    };
    match lease.file_mut().delete().await {
        Ok(()) => IoRequestOutput::success(0, 0),
        Err(error) => IoRequestOutput::error(kernel_error_status(error)),
    }
}

async fn run_file_delete_path(path: Path) -> IoRequestOutput {
    let mut file = match File::open(&path, &[OpenFlags::Open, OpenFlags::ReadWrite]).await {
        Ok(file) => file,
        Err(error) => return IoRequestOutput::error(kernel_error_status(error)),
    };

    match file.delete().await {
        Ok(()) => IoRequestOutput::success(0, 0),
        Err(error) => IoRequestOutput::error(kernel_error_status(error)),
    }
}

async fn run_list_dir(owner: ProgramHandle, path: Path) -> IoRequestOutput {
    let entries = match File::list_dir(&path).await {
        Ok(entries) => entries,
        Err(error) => return IoRequestOutput::error(kernel_error_status(error)),
    };

    let joined = entries.join("\n");
    let mut bytes = joined.into_bytes();
    bytes.push(0);

    match alloc_user_bytes(&owner, &bytes) {
        Ok(ptr) => IoRequestOutput::success(ptr, bytes.len() as u64),
        Err(status) => IoRequestOutput::error(status),
    }
}

async fn run_change_directory(owner: ProgramHandle, path: Path) -> IoRequestOutput {
    if let Err(status) = File::list_dir(&path).await {
        return IoRequestOutput::error(kernel_error_status(status));
    }

    owner.write().working_dir = path;
    IoRequestOutput::success(0, 0)
}

async fn run_module_load(
    owner: ProgramHandle,
    path: Path,
    search_dirs: Vec<Path>,
) -> IoRequestOutput {
    let module = match Program::load_module_for(&owner, path, search_dirs).await {
        Ok(module) => module,
        Err(_) => return IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER),
    };
    let object = Object::new(ObjectTag::Module, ObjectPayload::Module(module));
    let handle = owner.read().create_user_handle_for_object(object);
    if handle == 0 {
        IoRequestOutput::error(IO_STATUS_NO_MEMORY)
    } else {
        IoRequestOutput::success(handle, 0)
    }
}
