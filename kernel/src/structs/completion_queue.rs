use alloc::sync::Arc;
use core::fmt;
use core::cell::Cell;
use core::fmt::{Debug, Formatter};
use core::future::Future;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, Ordering};
use crate::scheduling::runtime::{KernelExecutorPlatform, yield_now};
use crate::structs::executor_domain::UserExecutorDomain;
use crate::structs::stopwatch::Stopwatch;
use crate::sync_platform::{CompletionPort, CompletionPortPermit};
use kernel_executor::global_async::ExecutorDomainId;
use kernel_executor::runtime::{SpawnToPortError, try_spawn_to_port_in_executor_domain};
use kernel_sync::channels::mpmc::TryRecvError;
use kernel_sync::completion::{CompletionPermit, PortReserveError, TaskCompletion, TaskOutcome};
use super::io_request::request::{
    CompleteTransition, IO_STATUS_CANCELLED, IoOpcode, IoRequestOutput, IoRequestTable, KernelIoOp,
    RequestId, RequestTableError, UserIoCompletion, run_file_read, run_file_write,
};

pub struct CompletionQueue {
    pub owner_pid: u64,
    pub bound_executor_domain: ExecutorDomainId,
    executor_domain: Arc<UserExecutorDomain>,
    pub request_capacity: usize,
    pub completion_capacity: usize,
    pub flags: u64,

    request_table: IoRequestTable,
    completion_port: Arc<CompletionPort<UserIoCompletion>>,
    completion_chunk_capacity: usize,
    resizing_completion_port: AtomicBool,
    closed: AtomicBool,
}

#[derive(Clone, Copy)]
struct DirectCompletion {
    queue: *const CompletionQueue,
    request_id: RequestId,
    output: *const Cell<Option<UserIoCompletion>>,
}

#[thread_local]
static DIRECT_COMPLETION: Cell<Option<DirectCompletion>> = Cell::new(None);

struct DirectCompletionGuard(Option<DirectCompletion>);

impl Drop for DirectCompletionGuard {
    fn drop(&mut self) {
        DIRECT_COMPLETION.set(self.0);
    }
}

impl Debug for CompletionQueue {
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

impl CompletionQueue {
    pub fn new(
        owner_pid: u64,
        executor_domain: Arc<UserExecutorDomain>,
        request_capacity: usize,
        completion_capacity: usize,
        flags: u64,
    ) -> Result<Arc<Self>, CompletionQueueError> {
        if request_capacity == 0 || completion_capacity == 0 {
            return Err(CompletionQueueError::InvalidCapacity);
        }

        let completion_chunk_capacity = completion_capacity.div_ceil(4).max(1);
        Ok(Arc::new(Self {
            owner_pid,
            bound_executor_domain: executor_domain.id(),
            executor_domain,
            request_capacity,
            completion_capacity,
            flags,
            request_table: IoRequestTable::new(request_capacity),
            completion_port: CompletionPort::new(
                completion_capacity,
                completion_chunk_capacity,
            ),
            completion_chunk_capacity,
            resizing_completion_port: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        }))
    }

    pub fn enqueue(self: &Arc<Self>, op: KernelIoOp) -> Result<RequestId, CompletionQueueError> {
        self.enqueue_inner(op, None)
    }

    fn enqueue_inner(
        self: &Arc<Self>,
        op: KernelIoOp,
        direct: Option<&Cell<Option<UserIoCompletion>>>,
    ) -> Result<RequestId, CompletionQueueError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(CompletionQueueError::Closed);
        }
        if self.executor_domain.is_draining() {
            return Err(CompletionQueueError::DomainUnavailable);
        }
        let port_permit = self.reserve_completion_slot()?;

        let request_id = self
            .request_table
            .allocate()
            .map_err(|_| CompletionQueueError::RequestTableFull)?;

        let _guard = direct.map(|output| {
            DirectCompletionGuard(DIRECT_COMPLETION.replace(Some(DirectCompletion {
                queue: Arc::as_ptr(self),
                request_id,
                output,
            })))
        });

        let opcode = op.opcode();
        let user_token = op.user_token();
        let permit = IoCompletionPermit {
            port_permit: Some(port_permit),
            queue: self.clone(),
            opcode,
            user_token,
        };
        match op {
            KernelIoOp::FileRead { file, buffer, offset, .. } => {
                self.enqueue_future(request_id, permit, true, move || {
                    async move { run_file_read(file, buffer, offset).await.into() }
                })
            }
            KernelIoOp::FileWrite { file, buffer, offset, .. } => {
                self.enqueue_future(request_id, permit, true, move || {
                    async move { run_file_write(file, buffer, offset).await.into() }
                })
            }
            op => self.enqueue_future(request_id, permit, false, move || op.execute()),
        }
    }

    pub fn enqueue_wait(
        self: &Arc<Self>,
        op: KernelIoOp,
        timeout_ns: u64,
    ) -> Result<(RequestId, Option<UserIoCompletion>), CompletionQueueError> {
        let completed = Cell::new(None);
        let request = self.enqueue_inner(op, Some(&completed))?;
        let completion = if let Some(completion) = completed.take() {
            Some(completion)
        } else {
            let mut out = [UserIoCompletion::default()];
            (self.wait_completions(&mut out, timeout_ns) != 0).then_some(out[0])
        };
        Ok((request, completion))
    }

    #[inline(never)]
    fn enqueue_future<F: Future<Output = IoRequestOutput> + Send + 'static>(
        self: &Arc<Self>,
        request_id: RequestId,
        permit: IoCompletionPermit,
        prefer_shared_queue: bool,
        make_future: impl FnOnce() -> F,
    ) -> Result<RequestId, CompletionQueueError> {
        if let Err(error) = try_spawn_to_port_in_executor_domain::<KernelExecutorPlatform, _, _, _>(
            &self.executor_domain.domain,
            make_future,
            request_id,
            permit,
            prefer_shared_queue,
            |task| self.request_table.install_task(request_id, task),
        ) {
            self.request_table.reap_submitted(request_id);
            return Err(error.into());
        }
        Ok(request_id)
    }

    pub fn enqueue_many(
        self: &Arc<Self>,
        ops: impl IntoIterator<Item = KernelIoOp>,
        out_ids: &mut [RequestId],
    ) -> usize {
        let mut submitted = 0usize;

        for (output, op) in out_ids.iter_mut().zip(ops) {
            match self.enqueue(op) {
                Ok(request_id) => {
                    *output = request_id;
                    submitted += 1;
                }
                Err(_) => break,
            }
        }

        submitted
    }

    pub fn poll_completions(&self, out: &mut [UserIoCompletion]) -> usize {
        let mut count = 0usize;

        while count < out.len() {
            let completion = match self.completion_port.try_recv() {
                Ok(completion) => self.consume_completion(completion),
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            };
            out[count] = completion;
            count += 1;
        }

        count
    }

    pub fn wait_completions(&self, out: &mut [UserIoCompletion], timeout_ns: u64) -> usize {
        if out.is_empty() {
            return 0;
        }

        let count = self.poll_completions(out);
        if count != 0 || timeout_ns == 0 {
            return count;
        }

        if timeout_ns == u64::MAX {
            let first = match self.completion_port.recv() {
                Ok(completion) => self.consume_completion(completion),
                Err(_) => return 0,
            };
            out[0] = first;
            return 1 + self.poll_completions(&mut out[1..]);
        }

        let timer = Stopwatch::start();
        loop {
            let count = self.poll_completions(out);
            if count != 0 {
                return count;
            }
            if timer.elapsed_nanos() >= timeout_ns {
                return 0;
            }

            yield_now();
        }
    }

    pub fn cancel(&self, request_id: RequestId) -> Result<(), CompletionQueueError> {
        self.request_table
            .cancel(request_id)
            .map_err(|err| match err {
                RequestTableError::NotFound => CompletionQueueError::RequestNotFound,
                RequestTableError::AlreadyComplete => CompletionQueueError::RequestAlreadyComplete,
                RequestTableError::Full => CompletionQueueError::RequestTableFull,
            })
    }

    pub fn shutdown(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.request_table.cancel_all();
        }
    }

    fn reserve_completion_slot(
        self: &Arc<Self>,
    ) -> Result<CompletionPortPermit<UserIoCompletion>, CompletionQueueError> {
        loop {
            match self.completion_port.try_reserve() {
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
                let requested = current.div_ceil(2).max(self.completion_chunk_capacity);
                let additional = requested
                    .div_ceil(self.completion_chunk_capacity)
                    .saturating_mul(self.completion_chunk_capacity);
                let result = self.completion_port.try_grow(additional);
                self.resizing_completion_port
                    .store(false, Ordering::Release);
                result.map_err(|_| CompletionQueueError::CompletionQueueFull)?;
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

    fn consume_completion(
        &self,
        completion: TaskCompletion<UserIoCompletion>,
    ) -> UserIoCompletion {
        let completion = match completion.outcome {
            TaskOutcome::Completed(completion) => completion,
            TaskOutcome::Cancelled => unreachable!("mapped I/O permit emitted cancellation"),
        };
        self.request_table.reap(completion.request_id);
        self.reclaim_completion_capacity();
        completion
    }
}

struct IoCompletionPermit {
    port_permit: Option<CompletionPortPermit<UserIoCompletion>>,
    queue: Arc<CompletionQueue>,
    opcode: IoOpcode,
    user_token: u64,
}

impl CompletionPermit<IoRequestOutput> for IoCompletionPermit {
    fn complete(mut self, completion: TaskCompletion<IoRequestOutput>) {
        let output = match completion.outcome {
            TaskOutcome::Completed(output) => output,
            TaskOutcome::Cancelled => IoRequestOutput::error(IO_STATUS_CANCELLED),
        };
        let transition = self
            .queue
            .request_table
            .complete(completion.key)
            .unwrap_or(CompleteTransition::Cancelled);
        let output = if self.queue.executor_domain.is_draining() {
            IoRequestOutput::error(IO_STATUS_CANCELLED)
        } else { match transition {
            CompleteTransition::Normal => output,
            CompleteTransition::Cancelled => IoRequestOutput::error(IO_STATUS_CANCELLED),
        }};
        let user = UserIoCompletion {
            request_id: completion.key,
            user_token: self.user_token,
            opcode: self.opcode as u32,
            reserved: 0,
            status: output.status,
            result: output.result,
            extra: output.extra,
        };
        if let Some(direct) = DIRECT_COMPLETION.get() {
            if direct.queue == Arc::as_ptr(&self.queue) && direct.request_id == completion.key {
                drop(self.port_permit.take().expect("I/O port permit missing"));
                self.queue.request_table.reap(completion.key);
                self.queue.reclaim_completion_capacity();
                unsafe { (*direct.output).set(Some(user)) };
                return;
            }
        }
        self.port_permit
            .take()
            .expect("I/O port permit missing")
            .complete(TaskCompletion {
                task: completion.task,
                key: completion.key,
                outcome: TaskOutcome::Completed(user),
            });
    }
}
