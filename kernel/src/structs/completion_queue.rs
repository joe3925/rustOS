use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::fmt::{Debug, Formatter};
use core::future::Future;
use core::hint::spin_loop;
use core::mem;
use core::num::NonZeroU64;
use core::ops::Deref;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::Poll;
use crate::object_manager::manager::Object;
use crate::platform::{ActivePlatform, CpuPlatform, current_is_in_interrupt};
use crate::scheduling::runtime::KernelExecutorPlatform;
use crate::scheduling::scheduler::{Timer, TimerWake, scheduler};
use crate::scheduling::task::{TaskHandle, UserThread};
use crate::structs::executor_domain::UserExecutorDomain;
use crate::sync_platform::{CompletionPort, CompletionPortPermit, KernelPlatform};
use hashbrown::HashMap;
use spin::Mutex;
use kernel_executor::runtime::{
    CallerFrame, FirstPoll, MAX_PORT_TASK_KEY, PORT_BATCH_SIZE, PortBatch, PortCancelError, PortTaskGroup, SpawnToPortError,
    spawn_many_to_port, try_submit_in_executor_domain,
};
use kernel_sync::channels::mpmc::TryRecvError;
use kernel_sync::completion::{CompletionPermit, PortPermits, PortReserveError, PortResizeError, TaskCompletion, TaskOutcome};
use user_types::io::{IoOpcode, MAX_QUEUE_CAPACITY, RequestId, IoCompletion as UserIoCompletion};
use user_types::status::IO_STATUS_CANCELLED;
use super::io_request::message::MessageQueue;
use super::io_request::request::{
    IoRequestOutput, KernelIoOp, run_file_read, run_file_write,
};

pub struct CompletionQueue<C: Send + 'static = u64> {
    pub owner_pid: u64,
    pub(crate) user_handles: AtomicUsize,
    pub(crate) submission: SubmissionQueue,
    pub completion_capacity: usize,
    pub flags: u64,
    completion_port: Arc<CompletionPort<Completed<C>>>,
    completion_chunk_capacity: usize,
    resizing_completion_port: AtomicBool,
    pub(crate) message_waits: Mutex<HashMap<RequestId, Arc<MessageQueue>>>,
}

#[derive(Clone, Debug)]
pub struct SubmissionQueue {
    pub(crate) default_domain: Arc<UserExecutorDomain>,
    tasks: Arc<PortTaskGroup>,
}

impl<C: Send + 'static> Deref for CompletionQueue<C> {
    type Target = SubmissionQueue;

    fn deref(&self) -> &Self::Target {
        &self.submission
    }
}

#[derive(Debug)]
pub(crate) enum BlockingIo {
    Idle,
    Waiting,
    Ready(IoRequestOutput),
}

pub(crate) struct CallerResult {
    pub(crate) output: IoRequestOutput,
    pub(crate) file: Option<Arc<Object>>,
}

impl From<(IoRequestOutput, Arc<Object>)> for CallerResult {
    fn from((output, file): (IoRequestOutput, Arc<Object>)) -> Self {
        Self { output, file: Some(file) }
    }
}

impl From<IoRequestOutput> for CallerResult {
    fn from(output: IoRequestOutput) -> Self {
        Self { output, file: None }
    }
}

impl From<TaskOutcome<CallerResult>> for CallerResult {
    fn from(result: TaskOutcome<CallerResult>) -> Self {
        match result {
            TaskOutcome::Completed(value) => value,
            TaskOutcome::Cancelled => Self { output: IoRequestOutput::error(IO_STATUS_CANCELLED), file: None },
        }
    }
}

pub(crate) enum CompletionTarget<'a> {
    Caller(&'a Arc<UserThread>, Option<&'a mut CallerFrame<KernelExecutorPlatform>>),
    Queue(&'a CompletionQueue, u64),
}

struct CallerPermit {
    thread: Arc<UserThread>,
}

pub struct Completed<C> {
    pub context: C,
    pub opcode: IoOpcode,
    pub result: Result<IoRequestValue, IoRequestFailure>,
}

#[derive(Debug)]
pub struct IoRequestValue {
    pub value: u64,
    pub extra: u64,
}

#[derive(Debug)]
pub struct IoRequestFailure {
    pub status: NonZeroU64,
    pub value: u64,
    pub extra: u64,
}

pub struct SubmitError<C> {
    pub operation: KernelIoOp,
    pub context: C,
    pub cause: CompletionQueueError,
}

pub struct BatchSubmission<C, I> {
    pub accepted: Vec<RequestId>,
    pub rejected: Option<SubmitError<C>>,
    pub remaining: I,
}

impl SubmissionQueue {
    pub(crate) fn is_closed(&self) -> bool {
        self.tasks.is_closed()
    }

    fn check_submission(&self, domain: &UserExecutorDomain) -> Result<(), CompletionQueueError> {
        if self.is_closed() {
            return Err(CompletionQueueError::Closed);
        }
        if domain.is_draining() {
            return Err(CompletionQueueError::DomainUnavailable);
        }
        Ok(())
    }
}

impl<C: Send + 'static> Drop for CompletionQueue<C> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl<C: Send + 'static> Debug for CompletionQueue<C> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompletionQueue")
            .field("owner_pid", &self.owner_pid)
            .field("default_domain", &self.default_domain.id())
            .field("completion_capacity", &self.completion_capacity)
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionQueueError {
    InvalidCapacity,
    CompletionQueueFull,
    RequestNotFound,
    RequestAlreadyComplete,
    Closed,
    DomainUnavailable,
    InterruptContext,
    AllocationFailed,
    TaskTableFull,
}

impl From<SpawnToPortError> for CompletionQueueError {
    fn from(error: SpawnToPortError) -> Self {
        match error {
            SpawnToPortError::InvalidDomain | SpawnToPortError::DomainClosing => Self::DomainUnavailable,
            SpawnToPortError::InterruptContext => Self::InterruptContext,
            SpawnToPortError::FutureAllocationFailed => Self::AllocationFailed,
            SpawnToPortError::TaskAllocationFailed => Self::TaskTableFull,
        }
    }
}

impl<C: Send + 'static> CompletionQueue<C> {
    pub fn new(
        owner_pid: u64,
        executor_domain: Arc<UserExecutorDomain>,
        request_capacity: usize,
        completion_capacity: usize,
        flags: u64,
    ) -> Result<Arc<Self>, CompletionQueueError> {
        if !(1..=MAX_QUEUE_CAPACITY).contains(&request_capacity)
            || !(1..=MAX_QUEUE_CAPACITY).contains(&completion_capacity)
        {
            return Err(CompletionQueueError::InvalidCapacity);
        }

        let completion_chunk_capacity = completion_capacity.div_ceil(4).next_power_of_two();
        let tasks = Arc::try_new(PortTaskGroup::default())
            .map_err(|_| CompletionQueueError::AllocationFailed)?;
        let completion_port = CompletionPort::try_new(completion_capacity, completion_chunk_capacity)
            .map_err(|_| CompletionQueueError::AllocationFailed)?;
        Arc::try_new(Self {
            owner_pid,
            user_handles: AtomicUsize::new(0),
            submission: SubmissionQueue { default_domain: executor_domain, tasks },
            completion_capacity: completion_port.capacity(),
            flags,
            completion_port,
            completion_chunk_capacity,
            resizing_completion_port: AtomicBool::new(false),
            message_waits: Mutex::new(HashMap::new()),
        }).map_err(|_| CompletionQueueError::AllocationFailed)
    }

    pub async fn next(&self) -> Option<Completed<C>> {
        let completion = self.completion_port.recv_async().await.ok()?;
        Some(self.consume_completion(completion))
    }

    pub fn shutdown(&self) {
        self.tasks.close::<KernelExecutorPlatform>();
        let pending = mem::take(&mut *self.message_waits.lock());
        for (id, source) in pending {
            source.cancel_wait(id);
        }
        self.completion_port.close();
    }

    fn reserve_submissions(&self, count: usize) -> Result<PortPermits<KernelPlatform, Completed<C>>, CompletionQueueError> {
        loop {
            match self.completion_port.try_reserve_many(count) {
                Ok(permit) => return Ok(permit),
                Err(PortReserveError::Closed) => return Err(CompletionQueueError::Closed),
                Err(PortReserveError::Full) => {}
            }

            if self
                .resizing_completion_port
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let current = self.completion_port.capacity();
                if current >= MAX_QUEUE_CAPACITY {
                    self.resizing_completion_port.store(false, Ordering::Release);
                    return Err(CompletionQueueError::CompletionQueueFull);
                }
                let requested = current.div_ceil(2).max(self.completion_chunk_capacity)
                    .min(MAX_QUEUE_CAPACITY - current);
                let additional = requested
                    .div_ceil(self.completion_chunk_capacity)
                    .saturating_mul(self.completion_chunk_capacity);
                let result = self.completion_port.try_grow(additional);
                self.resizing_completion_port
                    .store(false, Ordering::Release);
                result.map_err(|error| match error {
                    PortResizeError::Closed => CompletionQueueError::Closed,
                    PortResizeError::AllocationFailed => CompletionQueueError::AllocationFailed,
                    _ => CompletionQueueError::CompletionQueueFull,
                })?;
            } else {
                spin_loop();
            }
        }
    }

    pub(crate) fn reserve_completion(
        &self,
        domain: &UserExecutorDomain,
        opcode: IoOpcode,
        context: C,
    ) -> Result<IoCompletionPermit<C>, CompletionQueueError> {
        self.check_submission(domain)?;
        if current_is_in_interrupt() {
            return Err(CompletionQueueError::InterruptContext);
        }
        let port = self.reserve_submissions(1)?.next().unwrap();
        Ok(IoCompletionPermit { port, opcode, context })
    }

    fn reclaim_completion_capacity(&self) {
        let capacity = self.completion_port.capacity();
        if capacity <= self.completion_capacity {
            return;
        }
        let outstanding = self.completion_port.outstanding();
        if outstanding.saturating_mul(2) > capacity {
            return;
        }
        if self
            .resizing_completion_port
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let capacity = self.completion_port.capacity();
        let outstanding = self.completion_port.outstanding();
        if capacity > self.completion_capacity && outstanding.saturating_mul(2) <= capacity {
            let lower_bound = self.completion_capacity.max(outstanding);
            let desired_removal = capacity.div_ceil(4).max(self.completion_chunk_capacity);
            let removable = desired_removal.min(capacity.saturating_sub(lower_bound))
                / self.completion_chunk_capacity
                * self.completion_chunk_capacity;
            let target = capacity.saturating_sub(removable);
            if removable != 0 {
                let _ = self.completion_port.try_shrink_to(target);
            }
        }
        self.resizing_completion_port
            .store(false, Ordering::Release);
    }

    fn consume_completion(&self, completion: TaskCompletion<Completed<C>>) -> Completed<C> {
        self.reclaim_completion_capacity();
        completion.outcome.expect("mapped I/O permit emitted cancellation")
    }

    pub fn cancel(&self, request_id: RequestId) -> Result<(), CompletionQueueError> {
        if request_id > MAX_PORT_TASK_KEY {
            let source = self.message_waits.lock().get(&request_id).cloned();
            if let Some(source) = source {
                return source.cancel_wait(request_id).then_some(())
                    .ok_or(CompletionQueueError::RequestAlreadyComplete);
            }
        }
        match self.tasks.cancel::<KernelExecutorPlatform>(request_id) {
            Ok(()) => Ok(()),
            Err(PortCancelError::NotFound) if !self.completion_port.contains_key(request_id) => {
                Err(CompletionQueueError::RequestNotFound)
            }
            Err(_) => Err(CompletionQueueError::RequestAlreadyComplete),
        }
    }
}

const STREAM_READ_MIN_BYTES: usize = 64 * 1024;

pub(crate) struct IoBatch<'a, 'b, C: Send + 'static> {
    tasks: &'a mut PortBatch<'b, KernelExecutorPlatform>,
    queue: &'a CompletionQueue<C>,
    permits: Option<PortPermits<KernelPlatform, Completed<C>>>,
    remaining: usize,
    next_read_offset: Option<NonZeroU64>,
}

impl<C: Send + 'static> IoBatch<'_, '_, C> {
    pub(crate) fn submit(&mut self, operation: KernelIoOp, context: C) -> Result<RequestId, SubmitError<C>> {
        let port = match self.permits.as_mut().and_then(Iterator::next) {
            Some(port) => port,
            None => {
                let mut permits = match self.queue.reserve_submissions(self.remaining) {
                    Ok(permits) => permits,
                    Err(cause) => return Err(SubmitError { operation, context, cause }),
                };
                let first = permits.next().unwrap();
                self.permits = Some(permits);
                first
            }
        };
        let opcode = operation.opcode();
        let affinity = match &operation {
            KernelIoOp::FileRead { file, buffer, offset }
                if buffer.len() >= STREAM_READ_MIN_BYTES
                    && self.next_read_offset.is_none_or(|next| next.get() == *offset) =>
            {
                self.next_read_offset = NonZeroU64::new(offset.saturating_add(buffer.len() as u64));
                Some(Arc::as_ptr(file).addr())
            }
            KernelIoOp::FileWrite { file, .. } => Some(Arc::as_ptr(file).addr()),
            _ => None,
        };
        let mut input = Some((operation, IoCompletionPermit { port, opcode, context }));
        let result = match opcode {
            IoOpcode::FileRead => self.tasks.spawn(self.remaining, affinity, || {
                let (KernelIoOp::FileRead { file, buffer, offset }, permit) = input.take().unwrap() else { unreachable!() };
                (run_file_read(file, buffer, offset), permit)
            }),
            IoOpcode::FileWrite => self.tasks.spawn(self.remaining, affinity, || {
                let (KernelIoOp::FileWrite { file, buffer, offset }, permit) = input.take().unwrap() else { unreachable!() };
                (run_file_write(file, buffer, offset), permit)
            }),
            _ => self.tasks.spawn(self.remaining, affinity, || {
                let (operation, permit) = input.take().unwrap();
                (operation.execute(), permit)
            }),
        };
        self.remaining -= 1;
        result.map_err(|cause| {
            let (operation, permit) = input.unwrap();
            SubmitError { operation, context: permit.context, cause: cause.into() }
        })
    }
}

impl UserExecutorDomain {
    pub(crate) fn with_batch<C: Send + 'static, R>(
        &self,
        queue: &CompletionQueue<C>,
        count: usize,
        submit: impl FnOnce(&mut IoBatch<'_, '_, C>) -> R,
    ) -> Result<R, CompletionQueueError> {
        queue.check_submission(self)?;
        spawn_many_to_port(&self.domain, &queue.tasks, |tasks| {
            submit(&mut IoBatch { tasks, queue, permits: None, remaining: count, next_read_offset: None })
        }).map_err(Into::into)
    }

    pub fn submit<C: Send + 'static>(
        &self,
        queue: &CompletionQueue<C>,
        operation: KernelIoOp,
        context: C,
    ) -> Result<RequestId, SubmitError<C>> {
        let mut input = Some((operation, context));
        self.with_batch(queue, 1, |batch| {
            let (operation, context) = input.take().unwrap();
            batch.submit(operation, context)
        }).unwrap_or_else(|cause| {
            let (operation, context) = input.unwrap();
            Err(SubmitError { operation, context, cause })
        })
    }

    #[inline(always)]
    pub(crate) fn submit_future<F: Future + Send + 'static>(
        &self,
        queue: &SubmissionQueue,
        target: CompletionTarget<'_>,
        opcode: IoOpcode,
        make_future: impl FnOnce() -> F,
    ) -> Result<(RequestId, Poll<CallerResult>), (CompletionQueueError, Option<u64>)>
    where
        F::Output: Into<CallerResult>,
    {
        match target {
            CompletionTarget::Caller(thread, frame) => {
                queue.check_submission(self).map_err(|cause| (cause, None))?;
                let first = frame.map_or(FirstPoll::Local, FirstPoll::Caller);
                try_submit_in_executor_domain(
                    &self.domain, first, make_future, &queue.tasks,
                    || CallerPermit { thread: thread.clone() },
                ).map(|(id, result)| (id, result.map(|completed| CallerResult::from(completed.outcome))))
                    .map_err(|cause| (cause.into(), None))
            }
            CompletionTarget::Queue(queue, context) => {
                let mut permit = Some(queue.reserve_completion(self, opcode, context)
                    .map_err(|cause| (cause, Some(context)))?);
                let mut frame = CallerFrame::new();
                let first = match opcode {
                    IoOpcode::FileRead | IoOpcode::FileWrite => FirstPoll::Shared,
                    IoOpcode::MqWait | IoOpcode::ProcessWait | IoOpcode::ThreadWait | IoOpcode::TimerWait => {
                        FirstPoll::Caller(&mut frame)
                    }
                    _ => FirstPoll::Local,
                };
                match try_submit_in_executor_domain(
                    &self.domain, first, make_future, &queue.tasks, || permit.take().unwrap(),
                ) {
                    Ok((id, result)) => {
                        if let Poll::Ready(completion) = result {
                            permit.unwrap().complete(completion);
                        }
                        Ok((id, Poll::Pending))
                    }
                    Err(cause) => Err((cause.into(), Some(permit.unwrap().context))),
                }
            }
        }
    }

    pub fn submit_many<C: Send + 'static, I: IntoIterator<Item = (KernelIoOp, C)>>(
        &self,
        queue: &CompletionQueue<C>,
        submissions: I,
    ) -> BatchSubmission<C, I::IntoIter> {
        let mut batch = BatchSubmission {
            accepted: Vec::new(),
            rejected: None,
            remaining: submissions.into_iter(),
        };
        while let Some((operation, context)) = batch.remaining.next() {
            let count = batch.remaining.size_hint().0.saturating_add(1).min(PORT_BATCH_SIZE);
            let mut first = Some((operation, context));
            let result = self.with_batch(queue, count, |tasks| {
                if batch.accepted.try_reserve(count).is_err() {
                    return Err(CompletionQueueError::AllocationFailed);
                }
                for (operation, context) in first.take().into_iter().chain(batch.remaining.by_ref().take(count - 1)) {
                    match tasks.submit(operation, context) {
                        Ok(id) => batch.accepted.push(id),
                        Err(error) => {
                            batch.rejected = Some(error);
                            break;
                        }
                    }
                }
                Ok(())
            });
            if let Err(cause) = result.and_then(|r| r) {
                let (operation, context) = first.unwrap();
                batch.rejected = Some(SubmitError { operation, context, cause });
            }
            if batch.rejected.is_some() {
                break;
            }
        }
        batch
    }
}

impl CompletionQueue<u64> {
    pub(crate) fn wait_completions(
        &self,
        out: &mut [UserIoCompletion],
        timeout_ns: u64,
        task: &TaskHandle,
        stop: impl Fn() -> bool,
    ) -> usize {
        let mut count = 0;
        let mut next_chunk = None;
        let mut retries = if out.len() > 1 && timeout_ns == u64::MAX
            && ActivePlatform::processor_count() > 1 && self.tasks.outstanding() > 1
        {
            32
        } else {
            0
        };
        while count < out.len() {
            let completion = if count == 0 && retries == 0 && timeout_ns == u64::MAX {
                let Ok(completion) = self.completion_port.recv_until(task, &stop) else { break };
                completion
            } else {
                match self.completion_port.try_recv_from(&mut next_chunk) {
                    Ok(completion) => completion,
                    Err(TryRecvError::Disconnected) => break,
                    Err(TryRecvError::Empty) if retries != 0 && self.tasks.outstanding() != 0 => {
                        retries -= 1;
                        for _ in 0..8 {
                            spin_loop();
                        }
                        continue;
                    }
                    Err(TryRecvError::Empty) if count != 0 || timeout_ns == 0 => break,
                    Err(TryRecvError::Empty) if timeout_ns == u64::MAX => {
                        retries = 0;
                        continue;
                    }
                    Err(TryRecvError::Empty) => {
                        let mut timer = Timer::new(timeout_ns);
                        timer.register(TimerWake::Task(task.clone()));
                        match self.completion_port.recv_until(task, || stop() || timer.expired()) {
                            Ok(completion) => completion,
                            Err(_) if !stop() => match self.completion_port.try_recv() {
                                Ok(completion) => completion,
                                Err(_) => break,
                            },
                            Err(_) => break,
                        }
                    }
                }
            };
            let request_id = completion.key;
            let completed = self.consume_completion(completion);
            let output = match completed.result {
                Ok(value) => IoRequestOutput::success(value.value, value.extra),
                Err(error) => IoRequestOutput {
                    status: error.status.get(),
                    result: error.value,
                    extra: error.extra,
                },
            };
            let user_token = completed.context;
            out[count] = UserIoCompletion {
                request_id,
                token: user_token,
                opcode: completed.opcode as u32,
                reserved: 0,
                status: output.status,
                result: output.result,
                extra: output.extra,
            };
            count += 1;
        }
        count
    }
}

impl CompletionPermit<CallerResult> for CallerPermit {
    fn complete(self, completion: TaskCompletion<CallerResult>) {
        let output = CallerResult::from(completion.outcome).output;
        let mut slot = self.thread.io_result.lock();
        let wake = matches!(*slot, BlockingIo::Waiting);
        *slot = BlockingIo::Ready(output);
        drop(slot);
        if wake && let Some(task) = scheduler().get_task_by_id(self.thread.id.load(Ordering::Acquire)) {
            scheduler().unpark(&task);
        }
    }
}

pub(crate) struct IoCompletionPermit<C> {
    port: CompletionPortPermit<Completed<C>>,
    opcode: IoOpcode,
    context: C,
}

impl<C: Send + 'static> CompletionPermit<CallerResult> for IoCompletionPermit<C> {
    fn complete(self, completion: TaskCompletion<CallerResult>) {
        let output = CallerResult::from(completion.outcome).output;
        let result = match NonZeroU64::new(output.status) {
            None => Ok(IoRequestValue { value: output.result, extra: output.extra }),
            Some(status) => Err(IoRequestFailure { status, value: output.result, extra: output.extra }),
        };
        self.port.complete(TaskCompletion {
            task: completion.task,
            key: completion.key,
            outcome: TaskOutcome::Completed(Completed {
                context: self.context,
                opcode: self.opcode,
                result,
            }),
        });
    }
}
