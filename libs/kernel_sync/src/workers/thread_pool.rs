use alloc::format;
use alloc::boxed::Box;
use alloc::string::String;
use crate::sync::Arc;
use core::marker::PhantomData;
use crate::channels::mpmc::{
    BoundedReceiver, BoundedSendError, BoundedSender, Receiver, RecvError, Sender, TryRecvError,
    bounded_mpmc_channel, mpmc_channel,
};
use crate::platform::contract::Platform;
#[cfg(any(loom, feature = "loom"))]
use crate::sync::atomic::AtomicTryUpdate;
use crate::sync::atomic::{AtomicUsize, Ordering, fence};

pub type JobFn = extern "C" fn(usize);

#[derive(Clone, Copy, Debug)]
pub struct Job {
    pub f: JobFn,
    pub a: usize,
}

impl From<(extern "C" fn(usize), usize)> for Job {
    fn from(job: (extern "C" fn(usize), usize)) -> Self {
        Job { f: job.0, a: job.1 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitError {
    Shutdown,
    Full,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueSendError {
    Full,
    Disconnected,
}

#[derive(Clone, Copy, Debug)]
pub struct BoundedJobsConfig {
    pub max_jobs: usize,
    pub receiver_block_slots: usize,
}

pub trait JobQueue<P: Platform>: 'static {
    type Sender: Clone + Send + Sync + 'static;
    type Receiver: Clone + Send + Sync + 'static;
    type Config: Copy;

    fn channel(config: Self::Config) -> (Self::Sender, Self::Receiver);
    fn send(sender: &Self::Sender, job: Job) -> Result<(), QueueSendError>;
    fn send_many(sender: &Self::Sender, jobs: &[Job]) -> usize {
        jobs.iter()
            .take_while(|&&job| Self::send(sender, job).is_ok())
            .count()
    }
    fn recv(receiver: &Self::Receiver, drained: impl Fn() -> bool) -> Result<Job, RecvError>;
    fn wake_all(receiver: &Self::Receiver);
    fn try_recv(receiver: &Self::Receiver) -> Result<Job, TryRecvError>;
}

pub struct UnboundedJobs<P: Platform>(PhantomData<P>);

impl<P: Platform> JobQueue<P> for UnboundedJobs<P> {
    type Sender = Sender<P, Job>;
    type Receiver = Receiver<P, Job>;
    type Config = ();

    fn channel(_: Self::Config) -> (Self::Sender, Self::Receiver) {
        mpmc_channel::<P, Job>()
    }

    fn send(sender: &Self::Sender, job: Job) -> Result<(), QueueSendError> {
        sender.send(job).map_err(|_| QueueSendError::Disconnected)
    }

    fn send_many(sender: &Self::Sender, jobs: &[Job]) -> usize {
        sender.send_many(jobs)
    }

    fn recv(receiver: &Self::Receiver, drained: impl Fn() -> bool) -> Result<Job, RecvError> {
        receiver.recv_with_spin_until(128, drained)
    }

    fn wake_all(receiver: &Self::Receiver) {
        receiver.wake_all();
    }

    fn try_recv(receiver: &Self::Receiver) -> Result<Job, TryRecvError> {
        receiver.try_recv()
    }
}

pub struct BoundedJobs<P: Platform>(PhantomData<P>);

impl<P: Platform> JobQueue<P> for BoundedJobs<P> {
    type Sender = BoundedSender<P, Job>;
    type Receiver = BoundedReceiver<P, Job>;
    type Config = BoundedJobsConfig;

    fn channel(config: Self::Config) -> (Self::Sender, Self::Receiver) {
        assert!(config.max_jobs > 0);
        assert!(config.receiver_block_slots > 0);

        bounded_mpmc_channel::<P, Job>(config.max_jobs, config.receiver_block_slots)
    }

    fn send(sender: &Self::Sender, job: Job) -> Result<(), QueueSendError> {
        sender.try_send(job).map_err(|err| match err {
            BoundedSendError::Full(_) => QueueSendError::Full,
            BoundedSendError::Disconnected(_) => QueueSendError::Disconnected,
        })
    }

    fn send_many(sender: &Self::Sender, jobs: &[Job]) -> usize {
        sender.send_many(jobs)
    }

    fn recv(receiver: &Self::Receiver, drained: impl Fn() -> bool) -> Result<Job, RecvError> {
        receiver.recv_with_spin_until(2048, drained)
    }

    fn wake_all(receiver: &Self::Receiver) {
        receiver.wake_all();
    }

    fn try_recv(receiver: &Self::Receiver) -> Result<Job, TryRecvError> {
        receiver.try_recv()
    }
}

const CLOSED: usize = 1 << (usize::BITS - 1);

struct Shared {
    num_workers: AtomicUsize,
    total_workers: AtomicUsize,
    pending: AtomicUsize,
    block_on_enabled: bool,
}

impl Shared {
    fn reserve(&self, count: usize) -> Result<(), SubmitError> {
        self.pending.try_update(Ordering::AcqRel, Ordering::Acquire, |pending| {
            pending.checked_add(count).filter(|&next| next < CLOSED)
        }).map(|_| ()).map_err(|pending| {
            if pending & CLOSED != 0 { SubmitError::Shutdown } else { SubmitError::Full }
        })
    }

    fn release<P: Platform, Q: JobQueue<P>>(&self, count: usize, receiver: &Q::Receiver) {
        if self.pending.fetch_sub(count, Ordering::AcqRel) == (CLOSED | count) {
            fence(Ordering::SeqCst);
            Q::wake_all(receiver);
        }
    }
}

struct WorkerCtx<P: Platform, Q: JobQueue<P>> {
    shared: Arc<Shared>,
    receiver: Q::Receiver,
    _idx: usize,
    _platform: PhantomData<P>,
}

pub struct ThreadPoolImpl<P: Platform, Q: JobQueue<P>> {
    shared: Arc<Shared>,
    sender: Q::Sender,
    receiver: Q::Receiver,
    _queue: PhantomData<Q>,
    _platform: PhantomData<P>,
}

pub type ThreadPool<P> = ThreadPoolImpl<P, UnboundedJobs<P>>;
pub type BoundedThreadPool<P> = ThreadPoolImpl<P, BoundedJobs<P>>;

impl<P: Platform> ThreadPoolImpl<P, UnboundedJobs<P>> {
    pub fn new(threads: usize) -> Self {
        Self::new_with_block_on(threads, false, ())
    }

    pub fn new_blocking(threads: usize) -> Self {
        Self::new_with_block_on(threads, true, ())
    }

}

impl<P: Platform> ThreadPoolImpl<P, BoundedJobs<P>> {
    pub fn new(threads: usize, max_jobs: usize) -> Self {
        let config = BoundedJobsConfig {
            max_jobs,
            receiver_block_slots: threads,
        };

        Self::new_with_block_on(threads, false, config)
    }

    pub fn new_blocking(threads: usize, max_jobs: usize) -> Self {
        let config = BoundedJobsConfig {
            max_jobs,
            receiver_block_slots: threads,
        };

        Self::new_with_block_on(threads, true, config)
    }

}

impl<P, Q> ThreadPoolImpl<P, Q>
where
    P: Platform,
    Q: JobQueue<P>,
{
    fn new_with_block_on(threads: usize, block_on_enabled: bool, config: Q::Config) -> Self {
        assert!(threads > 0);

        let (sender, receiver) = Q::channel(config);

        let shared = Arc::new(Shared {
            total_workers: AtomicUsize::new(threads),
            num_workers: AtomicUsize::new(0),
            pending: AtomicUsize::new(0),
            block_on_enabled,
        });

        for i in 0..threads {
            shared.num_workers.fetch_add(1, Ordering::Release);

            let ctx = Box::new(WorkerCtx::<P, Q> {
                shared: shared.clone(),
                receiver: receiver.clone(),
                _idx: i,
                _platform: PhantomData,
            });

            let name: String = format!("thread_pool_worker_{i}");
            P::spawn_thread(
                name,
                worker_entry::<P, Q>,
                Box::into_raw(ctx) as usize,
                i % P::processor_count().max(1),
            );
        }

        Self {
            shared,
            sender,
            receiver,
            _queue: PhantomData,
            _platform: PhantomData,
        }
    }

    pub fn try_submit(&self, function: JobFn, context: usize) -> Result<(), SubmitError> {
        self.shared.reserve(1)?;
        let result = Q::send(
            &self.sender,
            Job {
                f: function,
                a: context,
            },
        );

        match result {
            Ok(()) => Ok(()),
            Err(err) => {
                self.shared.release::<P, Q>(1, &self.receiver);

                Err(match err {
                    QueueSendError::Full => SubmitError::Full,
                    QueueSendError::Disconnected => SubmitError::Disconnected,
                })
            }
        }
    }

    pub fn submit_many(&self, jobs: &[Job]) -> usize {
        if jobs.is_empty() || self.shared.reserve(jobs.len()).is_err() {
            return 0;
        }

        let sent = Q::send_many(&self.sender, jobs);

        let failed = jobs.len() - sent;

        if failed != 0 {
            self.shared.release::<P, Q>(failed, &self.receiver);
        }

        sent
    }

    pub fn submit_if_runnable(&self, f: JobFn, a: usize) {
        if self.try_submit(f, a).is_err() {
            (f)(a);
        }
    }

    pub fn try_execute_one(&self) -> bool {
        match Q::try_recv(&self.receiver) {
            Ok(job) => {
                self.shared.release::<P, Q>(1, &self.receiver);
                (job.f)(job.a);
                true
            }
            Err(_) => false,
        }
    }

    pub fn shutdown(&self) {
        self.shared.pending.fetch_or(CLOSED, Ordering::AcqRel);
        fence(Ordering::SeqCst);
        Q::wake_all(&self.receiver);
    }

    pub fn is_shutdown(&self) -> bool {
        self.shared.pending.load(Ordering::Acquire) & CLOSED != 0
    }

    pub fn workers(&self) -> usize {
        self.shared.num_workers.load(Ordering::Acquire)
    }

    pub fn total_workers(&self) -> usize {
        self.shared.total_workers.load(Ordering::Acquire)
    }

    pub fn work_amount_hint(&self) -> usize {
        self.shared.pending.load(Ordering::Relaxed) & !CLOSED
    }
}

impl<P, Q> Drop for ThreadPoolImpl<P, Q>
where
    P: Platform,
    Q: JobQueue<P>,
{
    fn drop(&mut self) {
        self.shutdown();
    }
}

extern "C" fn worker_entry<P, Q>(ctx: usize)
where
    P: Platform,
    Q: JobQueue<P>,
{
    let WorkerCtx { shared, receiver, .. } =
        unsafe { *Box::from_raw(ctx as *mut WorkerCtx<P, Q>) };

    if shared.block_on_enabled {
        P::prepare_blocking_worker();
    }

    loop {
        let job = match Q::recv(&receiver, || shared.pending.load(Ordering::Acquire) == CLOSED) {
            Ok(job) => job,
            Err(_) => break,
        };

        shared.release::<P, Q>(1, &receiver);

        (job.f)(job.a);
    }

    shared.num_workers.fetch_sub(1, Ordering::AcqRel);
}
