use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::fmt::{Debug, Formatter};
use core::future::Future;
use core::hint::spin_loop;
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use crate::platform::current_is_in_interrupt;
use crate::scheduling::runtime::KernelExecutorPlatform;
use crate::scheduling::scheduler::{Timer, TimerWake};
use crate::scheduling::task::TaskHandle;
use crate::structs::executor_domain::UserExecutorDomain;
use crate::sync_platform::{CompletionPort, CompletionPortPermit};
use kernel_executor::global_async::ExecutorDomainId;
use kernel_executor::runtime::{SpawnToPortError, try_spawn_to_port_in_executor_domain};
use kernel_sync::channels::mpmc::TryRecvError;
use kernel_sync::completion::{CompletionPermit, PortReserveError, PortResizeError, TaskCompletion, TaskOutcome};
use user_types::io::{IoOpcode, MAX_QUEUE_CAPACITY, RequestId, UserIoCompletion};
use user_types::status::IO_STATUS_CANCELLED;
use super::io_request::request::{
    IoRequestOutput, IoRequestTable, KernelIoOp, ReapReason, RequestTableError,
    run_file_read, run_file_write,
};

pub struct CompletionQueue<C: Send + 'static = u64> {
    pub owner_pid: u64,
    pub(crate) user_handles: AtomicUsize,
    pub bound_executor_domain: ExecutorDomainId,
    pub request_capacity: usize,
    pub completion_capacity: usize,
    pub flags: u64,
    requests: Arc<QueueRequests>,
    completion_port: Arc<CompletionPort<Completed<C>>>,
    completion_chunk_capacity: usize,
    resizing_completion_port: AtomicBool,
}

struct QueueRequests {
    executor_domain: Arc<UserExecutorDomain>,
    table: IoRequestTable,
    closed: AtomicBool,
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
    pub accepted: Vec<Cancellation>,
    pub rejected: Option<SubmitError<C>>,
    pub remaining: I,
}

pub struct Cancellation {
    requests: Arc<QueueRequests>,
    request_id: RequestId,
}

impl Cancellation {
    pub fn request(&self) {
        let _ = self.requests.table.cancel(self.request_id);
    }

    pub(crate) fn into_wire(self) -> RequestId {
        self.request_id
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
            .field("bound_executor_domain", &self.bound_executor_domain)
            .field("request_capacity", &self.request_capacity)
            .field("completion_capacity", &self.completion_capacity)
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionQueueError {
    InvalidCapacity,
    RequestTableFull,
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

        let completion_chunk_capacity = completion_capacity.div_ceil(4);
        let table = IoRequestTable::try_new(request_capacity)
            .map_err(|_| CompletionQueueError::AllocationFailed)?;
        let bound_executor_domain = executor_domain.id();
        let requests = Arc::try_new(QueueRequests {
            executor_domain,
            table,
            closed: AtomicBool::new(false),
        }).map_err(|_| CompletionQueueError::AllocationFailed)?;
        let completion_port = CompletionPort::try_new(completion_capacity, completion_chunk_capacity)
            .map_err(|_| CompletionQueueError::AllocationFailed)?;
        Arc::try_new(Self {
            owner_pid,
            user_handles: AtomicUsize::new(0),
            bound_executor_domain,
            request_capacity,
            completion_capacity,
            flags,
            requests,
            completion_port,
            completion_chunk_capacity,
            resizing_completion_port: AtomicBool::new(false),
        }).map_err(|_| CompletionQueueError::AllocationFailed)
    }

    pub fn submit(
        &self,
        operation: KernelIoOp,
        context: C,
    ) -> Result<Cancellation, SubmitError<C>> {
        let (port, request_id) = match self.reserve_submission() {
            Ok(reservation) => reservation,
            Err(cause) => return Err(SubmitError { operation, context, cause }),
        };
        let permit = IoCompletionPermit {
            port,
            requests: self.requests.clone(),
            opcode: operation.opcode(),
            context,
        };
        match operation {
            KernelIoOp::FileRead { .. } => self.submit_future(
                request_id, operation, permit, true, |op| {
                    let KernelIoOp::FileRead { file, buffer, offset } = op else { unreachable!() };
                    async move { run_file_read(file, buffer, offset).await.into() }
                },
            ),
            KernelIoOp::FileWrite { .. } => self.submit_future(
                request_id, operation, permit, true, |op| {
                    let KernelIoOp::FileWrite { file, buffer, offset } = op else { unreachable!() };
                    async move { run_file_write(file, buffer, offset).await.into() }
                },
            ),
            _ => self.submit_future(request_id, operation, permit, false, KernelIoOp::execute),
        }
    }

    #[inline(never)]
    fn submit_future<F: Future<Output = IoRequestOutput> + Send + 'static>(
        &self,
        request_id: RequestId,
        operation: KernelIoOp,
        permit: IoCompletionPermit<C>,
        prefer_shared_queue: bool,
        make_future: impl FnOnce(KernelIoOp) -> F,
    ) -> Result<Cancellation, SubmitError<C>> {
        let result = try_spawn_to_port_in_executor_domain::<KernelExecutorPlatform, _, _, _, _>(
            &self.requests.executor_domain.domain,
            operation,
            make_future,
            request_id,
            permit,
            prefer_shared_queue,
            |task| {
                self.requests.table.install_task(request_id, task);
                if self.requests.closed.load(Ordering::SeqCst) {
                    let _ = self.requests.table.cancel(request_id);
                }
            },
        );
        match result {
            Ok(_) => Ok(Cancellation { requests: self.requests.clone(), request_id }),
            Err((operation, permit, cause)) => {
                self.requests.table.reap(request_id, ReapReason::Rejected);
                Err(SubmitError { operation, context: permit.context, cause: cause.into() })
            }
        }
    }

    pub fn submit_many<I: IntoIterator<Item = (KernelIoOp, C)>>(
        &self,
        submissions: I,
    ) -> BatchSubmission<C, I::IntoIter> {
        let mut batch = BatchSubmission {
            accepted: Vec::new(),
            rejected: None,
            remaining: submissions.into_iter(),
        };
        for (operation, context) in batch.remaining.by_ref() {
            let interrupt = current_is_in_interrupt();
            if interrupt || batch.accepted.try_reserve(1).is_err() {
                batch.rejected = Some(SubmitError {
                    operation,
                    context,
                    cause: if interrupt {
                        CompletionQueueError::InterruptContext
                    } else {
                        CompletionQueueError::AllocationFailed
                    },
                });
                break;
            }
            match self.submit(operation, context) {
                Ok(cancel) => batch.accepted.push(cancel),
                Err(error) => {
                    batch.rejected = Some(error);
                    break;
                }
            }
        }
        batch
    }

    pub async fn next(&self) -> Option<Completed<C>> {
        let completion = self.completion_port.recv_async().await.ok()?;
        Some(self.consume_completion(completion))
    }

    pub fn shutdown(&self) {
        if !self.requests.closed.swap(true, Ordering::SeqCst) {
            self.completion_port.close();
            self.requests.table.cancel_all();
        }
    }

    fn reserve_submission(
        &self,
    ) -> Result<(CompletionPortPermit<Completed<C>>, RequestId), CompletionQueueError> {
        if current_is_in_interrupt() {
            return Err(CompletionQueueError::InterruptContext);
        }
        if self.requests.closed.load(Ordering::Acquire) {
            return Err(CompletionQueueError::Closed);
        }
        if self.requests.executor_domain.is_draining() {
            return Err(CompletionQueueError::DomainUnavailable);
        }
        loop {
            match self.completion_port.try_reserve() {
                Ok(permit) => {
                    let request_id = self.requests.table.allocate()
                        .map_err(|_| CompletionQueueError::RequestTableFull)?;
                    return Ok((permit, request_id));
                }
                Err(PortReserveError::Closed) => return Err(CompletionQueueError::Closed),
                Err(PortReserveError::Full) => {}
            }

            if self
                .resizing_completion_port
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let current = self.completion_port.capacity();
                let requested = current.div_ceil(2).max(self.completion_chunk_capacity);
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
            let desired_removal = capacity.div_ceil(4);
            let removable = desired_removal.min(capacity.saturating_sub(lower_bound))
                / self.completion_chunk_capacity
                * self.completion_chunk_capacity;
            let target = capacity.saturating_sub(removable);
            // Reclamation is opportunistic. A busy or non-representable chunk
            // layout is left intact and reconsidered after a later reap.
            if removable != 0 {
                let _ = self.completion_port.try_shrink_to(target);
            }
        }
        self.resizing_completion_port
            .store(false, Ordering::Release);
    }

    fn consume_completion(&self, completion: TaskCompletion<Completed<C>>) -> Completed<C> {
        self.requests.table.reap(completion.key, ReapReason::Completed);
        self.reclaim_completion_capacity();
        completion.outcome.expect("mapped I/O permit emitted cancellation")
    }
}

impl CompletionQueue<u64> {
    pub(crate) fn cancel_wire(&self, request_id: RequestId) -> Result<(), CompletionQueueError> {
        self.requests.table.cancel(request_id).map_err(|err| match err {
            RequestTableError::NotFound => CompletionQueueError::RequestNotFound,
            RequestTableError::AlreadyComplete => CompletionQueueError::RequestAlreadyComplete,
            RequestTableError::Full => CompletionQueueError::RequestTableFull,
        })
    }

    pub(crate) fn wait_completions(
        &self,
        out: &mut [UserIoCompletion],
        timeout_ns: u64,
        task: &TaskHandle,
        stop: impl Fn() -> bool,
    ) -> usize {
        let mut count = 0;
        while count < out.len() {
            let completion = if count == 0 && timeout_ns == u64::MAX {
                let Ok(completion) = self.completion_port.recv_until(&stop) else { break };
                completion
            } else {
                match self.completion_port.try_recv() {
                    Ok(completion) => completion,
                    Err(TryRecvError::Disconnected) => break,
                    Err(TryRecvError::Empty) if count == 0 && timeout_ns != 0 => {
                        let mut timer = Timer::new(timeout_ns);
                        timer.register(TimerWake::Task(task.clone()));
                        match self.completion_port.recv_until(|| stop() || timer.expired()) {
                            Ok(completion) => completion,
                            Err(_) if !stop() => match self.completion_port.try_recv() {
                                Ok(completion) => completion,
                                Err(_) => break,
                            },
                            Err(_) => break,
                        }
                    }
                    Err(TryRecvError::Empty) => break,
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
            out[count] = UserIoCompletion {
                request_id,
                user_token: completed.context,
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

struct IoCompletionPermit<C> {
    port: CompletionPortPermit<Completed<C>>,
    requests: Arc<QueueRequests>,
    opcode: IoOpcode,
    context: C,
}

impl<C: Send + 'static> CompletionPermit<IoRequestOutput> for IoCompletionPermit<C> {
    fn complete(self, completion: TaskCompletion<IoRequestOutput>) {
        self.requests.table.complete(completion.key)
            .expect("accepted operation lost its request slot");
        let output = match completion.outcome {
            TaskOutcome::Completed(output) => output,
            TaskOutcome::Cancelled => IoRequestOutput::error(IO_STATUS_CANCELLED),
        };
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
