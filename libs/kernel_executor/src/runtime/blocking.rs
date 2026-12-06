use crate::blocking_task::{BlockingMetadata, PreparedBlocking};
use crate::domain::{ExecutorDomainId, ExecutorDomainState};
use crate::global_async::GlobalAsyncExecutor;
use crate::platform::{
    CurrentExecutorContext, CurrentExecutorContextGuard, ExecutorPlatform, Job,
    current_executor_context,
};
#[cfg(miri)]
use crate::sync::Mutex;
use crate::sync::atomic::Ordering;
use alloc::vec::Vec;

pub use crate::blocking_task::BlockingJoin;

pub(crate) struct BlockingEntry {
    pub(crate) domain_id: ExecutorDomainId,
    _job: PreparedBlocking,
}

pub(crate) struct BlockingRegistry {
    pub(crate) entries: Vec<Option<BlockingEntry>>,
    pub(crate) next_free: usize,
}

#[cfg(miri)]
static MIRI_BLOCKING_TASKS: Mutex<Vec<Option<PreparedBlocking>>> = Mutex::new(Vec::new());

extern "C" fn blocking_trampoline<E: ExecutorPlatform>(ctx: usize) {
    #[cfg(miri)]
    let job = MIRI_BLOCKING_TASKS
        .lock()
        .get_mut(ctx.checked_sub(1).expect("null blocking task handle"))
        .and_then(Option::take)
        .expect("missing blocking task handle");
    #[cfg(not(miri))]
    let job = unsafe { PreparedBlocking::from_raw(ctx as *mut BlockingMetadata) };
    let raw = job.metadata().domain_id.load(Ordering::Acquire);
    let run = || {
        if !job.try_start_running() {
            return;
        }
        let registry = job.metadata().registry_index.swap(0, Ordering::AcqRel);
        if registry != 0 {
            let entry = {
                let mut tasks = GlobalAsyncExecutor::<E>::global().blocking_tasks.lock();
                let index = registry - 1;
                let entry = tasks.entries[index].take();
                tasks.next_free = tasks.next_free.min(index);
                entry
            };
            drop(entry);
        }
        let _context = (raw != 0).then(|| {
            CurrentExecutorContextGuard::<E>::enter(CurrentExecutorContext {
                task_id: 0,
                domain_id: raw,
            })
        });
        unsafe { job.run_claimed() };
    };
    if raw == 0 {
        run();
    } else {
        GlobalAsyncExecutor::<E>::global().with_executor_domain(
            ExecutorDomainId::from_raw(raw),
            |domain, _| {
                if domain.state() != ExecutorDomainState::Dead {
                    run();
                }
            },
        );
    }
}

#[inline(always)]
fn register_blocking<E: ExecutorPlatform>(job: PreparedBlocking) -> Option<Job> {
    let raw = current_executor_context::<E>().map_or(0, |context| context.domain_id);
    job.metadata().domain_id.store(raw, Ordering::Release);
    let accepted = raw == 0
        || GlobalAsyncExecutor::<E>::global()
            .with_executor_domain(
                ExecutorDomainId::from_raw(raw),
                #[inline(always)]
                |domain, _| {
                    if domain.state() == ExecutorDomainState::Dead {
                        return false;
                    }
                    let entry = BlockingEntry {
                        domain_id: ExecutorDomainId::from_raw(raw),
                        _job: job.clone_owner(),
                    };
                    let mut tasks = GlobalAsyncExecutor::<E>::global().blocking_tasks.lock();
                    let start = tasks.next_free;
                    let index = tasks.entries[start..]
                        .iter()
                        .position(Option::is_none)
                        .map_or(tasks.entries.len(), |offset| start + offset);
                    if index == tasks.entries.len() {
                        tasks.entries.push(Some(entry));
                    } else {
                        tasks.entries[index] = Some(entry);
                    }
                    tasks.next_free = index + 1;
                    job.metadata()
                        .registry_index
                        .store(index + 1, Ordering::Release);
                    true
                },
            )
            .unwrap_or(false);
    if !accepted {
        let _context = CurrentExecutorContextGuard::<E>::enter(CurrentExecutorContext {
            task_id: 0,
            domain_id: raw,
        });
        drop(job);
        return None;
    }
    #[cfg(miri)]
    let ptr = {
        let mut tasks = MIRI_BLOCKING_TASKS.lock();
        let index = tasks
            .iter()
            .position(Option::is_none)
            .unwrap_or(tasks.len());
        if index == tasks.len() {
            tasks.push(Some(job));
        } else {
            tasks[index] = Some(job);
        }
        index + 1
    };
    #[cfg(not(miri))]
    let ptr = job.into_raw() as usize;
    Some(Job {
        f: blocking_trampoline::<E>,
        a: ptr,
    })
}

#[inline(always)]
pub fn submit_prepared_blocking<E: ExecutorPlatform>(job: PreparedBlocking) {
    if let Some(job) = register_blocking::<E>(job) {
        E::submit_blocking(job);
    }
}

pub fn submit_prepared_blocking_many<E: ExecutorPlatform>(jobs: Vec<PreparedBlocking>) {
    let mut accepted = Vec::with_capacity(jobs.len());
    for job in jobs {
        if let Some(job) = register_blocking::<E>(job) {
            accepted.push(job);
        }
    }
    if !accepted.is_empty() {
        E::submit_blocking_many(&accepted);
    }
}

pub fn spawn_blocking<E: ExecutorPlatform, F, R>(func: F) -> BlockingJoin<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let (join, job) = PreparedBlocking::prepare(func);
    submit_prepared_blocking::<E>(job);
    join
}

pub fn spawn_blocking_many<E: ExecutorPlatform, F, R>(funcs: Vec<F>) -> Vec<BlockingJoin<R>>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    if funcs.is_empty() {
        return Vec::new();
    }
    let mut joins = Vec::with_capacity(funcs.len());
    let mut jobs = Vec::with_capacity(funcs.len());
    for func in funcs {
        let (join, job) = PreparedBlocking::prepare(func);
        if let Some(job) = register_blocking::<E>(job) {
            jobs.push(job);
        }
        joins.push(join);
    }
    E::submit_blocking_many(&jobs);
    joins
}

#[cfg(all(test, not(any(loom, feature = "loom"))))]
mod tests {
    use super::*;
    use crate::blocking_task::{SharedTask, SharedTaskHeader};
    use crate::sync::Arc;
    use crate::test_support::TestExecutorPlatform;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use kernel_sync::completion::TaskOutcome;

    fn run_same_blocking_task_twice<F>(
        task: Arc<SharedTask<F, usize>>,
        header: *const SharedTaskHeader<usize>,
    ) where
        F: FnOnce() -> usize + Send + 'static,
    {
        let ctx1 = Arc::into_raw(task.clone()) as usize;
        let ctx2 = Arc::into_raw(task) as usize;

        blocking_trampoline::<TestExecutorPlatform>(ctx1);
        blocking_trampoline::<TestExecutorPlatform>(ctx2);

        let header = unsafe { &*header };
        assert_eq!(header.take_result(), Some(TaskOutcome::Completed(321)));
    }

    // This test covers the blocking trampoline's reentry guard. If a worker and
    // a steal path both try to execute the same blocking job, the closure must run
    // once and the second trampoline entry must return before touching the job.
    #[test]
    fn blocking_trampoline_runs_shared_task_at_most_once_when_reentered() {
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_for_task = runs.clone();
        let task = Arc::new(SharedTask::new(move || {
            runs_for_task.fetch_add(1, Ordering::AcqRel);
            321usize
        }));
        let result_owner = task.clone();
        let header = &result_owner.header as *const SharedTaskHeader<usize>;

        run_same_blocking_task_twice(task, header);

        assert_eq!(runs.load(Ordering::Acquire), 1);
    }
}
