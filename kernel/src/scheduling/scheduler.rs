#[cfg(feature = "kernel-bench")]
use crate::platform::BenchmarkPlatform;
use crate::executable::program::PROGRAM_MANAGER;
use crate::idt::interrupt_impl::{InterruptGuard, drain_softirqs};
use crate::memory::heap::heap::mimalloc_thread_done;
use crate::memory::paging::address_space::{
    current_address_space_root, kernel_address_space_root, switch_address_space_root,
};
use crate::memory::paging::stack::StackSize;
use crate::platform::{
    ActivePlatform, CpuPlatform, InterruptPlatform, MAX_CPUS, TaskPlatform, TimerPlatform,
    current_is_in_interrupt,
};
use crate::scheduling::domain::{
    CpuSet, DomainBinding, DomainEntry, DomainId, DomainMaster, EnqueueReason, KERNEL_DOMAIN_ID,
    RoundRobinDomainAlgorithm, SwitchOutOutcome, TaskSchedBinding, USER_DOMAIN_ID,
};
use crate::scheduling::fifo_scheduler::{
    FifoClass, FifoPriority, FifoTaskState, build_fifo_domain, fifo_task_sched_binding,
};
use crate::scheduling::reclaim::{drain, has_pending};
use crate::scheduling::rcu;
use crate::scheduling::runtime::yield_now;
use crate::scheduling::state::{SchedState, State};
use crate::scheduling::task::{Task, TaskError, TaskHandle, TaskStack, TaskTable, TaskUpdate, UserStack};
use crate::scheduling::tls::CURRENT_PROCESS_ID;
use crate::structs::per_cpu::PerCpu;
use crate::structs::stopwatch::Stopwatch;
use crate::util::KERNEL_INITIALIZED;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use core::future::Future;
use core::mem::ManuallyDrop;
use core::pin::Pin;
use core::ptr::{from_ref, null_mut};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use kernel_types::irq::{IrqFrame, IrqHandleRef, PlatformCpuId};
use spin::{Mutex, MutexGuard, Once};

const TASK_TABLE_INITIAL_SLOTS: usize = 4096;

#[inline]
fn returns_to_user(state: &State) -> bool {
    #[cfg(target_arch = "x86_64")]
    { state.cs & 3 == 3 }
    #[cfg(target_arch = "aarch64")]
    { state.spsr & 0xf == 0 }
}

pub(crate) fn kernel_task_sched_binding() -> TaskSchedBinding {
    fifo_task_sched_binding(FifoPriority::Normal)
}

pub(crate) fn user_task_sched_binding() -> TaskSchedBinding {
    scheduler()
        .fifo_domain_binding(USER_DOMAIN_ID)
        .bind(FifoTaskState::new(FifoPriority::Normal))
}

#[derive(Debug)]
pub enum TaskMigrationError {
    TaskNotFound(u64),
    PendingMigration(u64),
}

#[repr(align(64))]
pub struct CoreScheduler {
    scheduling: Mutex<SchedulerState>,
    current_task_id: AtomicU64,
    idle_task: TaskHandle,
    current_is_idle: AtomicBool,
    platform_cpu_id: PlatformCpuId,
}

struct SchedulerState {
    current: Option<TaskHandle>,
}

pub struct RunQueueAccess<'a> {
    cpu_id: usize,
    state: MutexGuard<'a, SchedulerState>,
}

impl RunQueueAccess<'_> {
    pub(crate) fn cpu_id(&self) -> usize {
        self.cpu_id
    }
}

pub struct LocalScheduler<'a> {
    current: Option<TaskUpdate<'static>>,
    access: RunQueueAccess<'a>,
}

impl Drop for LocalScheduler<'_> {
    #[inline]
    fn drop(&mut self) {
        self.access.state.current = self.current.take().map(TaskUpdate::into_handle);
    }
}

pub struct Scheduler {
    all_tasks: TaskTable,
    cores: [AtomicPtr<CoreScheduler>; MAX_CPUS],
    domains: DomainMaster<RoundRobinDomainAlgorithm>,
    kernel_binding: DomainBinding<FifoClass>,
    user_binding: DomainBinding<FifoClass>,
    next_task_id: AtomicU64,
    num_cores: AtomicUsize,
}

pub static SCHEDULER: Once<Scheduler> = Once::new();
static REAPER: Once<TaskHandle> = Once::new();
static NEXT_DEADLINE: AtomicU64 = AtomicU64::new(u64::MAX);
static TIMERS: Mutex<TimerQueue> = Mutex::new(TimerQueue {
    next_id: 1,
    first: None,
    entries: BTreeMap::new(),
});

struct TimerQueue {
    next_id: u64,
    first: Option<((u64, u64), TimerWake)>,
    entries: BTreeMap<(u64, u64), TimerWake>,
}

pub(crate) enum TimerWake {
    Task(TaskHandle),
    Async(Waker),
}

pub(crate) struct Timer {
    deadline: u64,
    id: u64,
}

impl Timer {
    pub(crate) fn new(timeout_ns: u64) -> Self {
        let cycles = (timeout_ns as u128 * ActivePlatform::cycle_counter_frequency_hz() as u128)
            .div_ceil(1_000_000_000);
        let deadline = ActivePlatform::cycle_counter()
            .saturating_add(cycles.min(u64::MAX as u128) as u64);
        Self { deadline, id: 0 }
    }

    pub(crate) fn expired(&self) -> bool {
        ActivePlatform::cycle_counter() >= self.deadline
    }

    pub(crate) fn register(&mut self, wake: TimerWake) {
        let mut timers = TIMERS.lock();
        if self.id == 0 {
            self.id = timers.next_id;
            timers.next_id = timers.next_id.checked_add(1).expect("timer IDs exhausted");
        }
        let key = (self.deadline, self.id);
        let previous = if self.deadline < NEXT_DEADLINE.load(Ordering::Relaxed) {
            let displaced = timers.first.replace((key, wake));
            NEXT_DEADLINE.store(self.deadline, Ordering::Release);
            displaced.and_then(|(key, wake)| timers.entries.insert(key, wake))
        } else if timers.first.as_ref().is_some_and(|(first, _)| *first == key) {
            timers.first.replace((key, wake)).map(|(_, previous)| previous)
        } else {
            timers.entries.insert(key, wake)
        };
        drop(timers);
        drop(previous);
    }
}

impl Future for Timer {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.expired() {
            return Poll::Ready(());
        }
        self.register(TimerWake::Async(cx.waker().clone()));
        Poll::Pending
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        if self.id == 0 || self.deadline < NEXT_DEADLINE.load(Ordering::Acquire) {
            return;
        }
        let mut timers = TIMERS.lock();
        let key = (self.deadline, self.id);
        let removed = if timers.first.as_ref().is_some_and(|(first, _)| *first == key) {
            timers.first.take().map(|(_, wake)| wake)
        } else {
            timers.entries.remove(&key)
        };
        if removed.is_some() && self.deadline == NEXT_DEADLINE.load(Ordering::Relaxed) {
            publish_deadline(&timers);
        }
        drop(timers);
        drop(removed);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn kernel_timer_poll(deadline: u64, id: u64, waker: &Waker) -> u64 {
    let mut timer = Timer { deadline, id };
    if Pin::new(&mut timer).poll(&mut Context::from_waker(waker)).is_ready() {
        0
    } else {
        ManuallyDrop::new(timer).id
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn kernel_timer_cancel(deadline: u64, id: u64) {
    drop(Timer { deadline, id });
}

fn publish_deadline(timers: &TimerQueue) {
    let next = timers.first.as_ref().map(|(key, _)| key.0)
        .or_else(|| timers.entries.first_key_value().map(|(key, _)| key.0))
        .unwrap_or(u64::MAX);
    NEXT_DEADLINE.store(next, Ordering::Release);
}

fn timer_due() -> bool {
    let deadline = NEXT_DEADLINE.load(Ordering::Acquire);
    deadline != u64::MAX && ActivePlatform::cycle_counter() >= deadline
}

pub(crate) fn start_reaper() {
    REAPER.call_once(|| {
        let task = Task::new_kernel_mode(reaper_entry, 0, StackSize::Medium, "reaper".into(), 0);
        scheduler().add_task(task.clone());
        task
    });
}

extern "C" fn reaper_entry(_: usize) {
    let mut participant = rcu::DOMAIN.get().unwrap().register().pin();
    loop {
        scheduler().reap_retired_tasks();
        let backlog = rcu::pending() && unsafe { rcu::collect(&mut participant) };
        while timer_due() {
            let mut timers = TIMERS.lock();
            if !timer_due() {
                break;
            }
            let Some((_, wake)) = timers.first.take().or_else(|| timers.entries.pop_first()) else { break };
            publish_deadline(&timers);
            drop(timers);
            match wake {
                TimerWake::Task(task) => scheduler().unpark(&task),
                TimerWake::Async(waker) => waker.wake(),
            }
        }
        if backlog || has_pending() || scheduler().all_tasks.has_retired() {
            yield_now();
        } else {
            scheduler().park_current();
        }
    }
}

pub(super) fn wake_reaper() {
    if let Some(task) = REAPER.get() {
        scheduler().unpark(task);
    }
}

pub fn scheduler() -> &'static Scheduler {
    SCHEDULER.get().expect("scheduler is not initialized")
}

impl Scheduler {
    pub(crate) fn new(cpu_count: usize) -> Self {
        let (kernel_domain, kernel_binding) = DomainEntry::with_binding(
            KERNEL_DOMAIN_ID,
            build_fifo_domain("kernel", CpuSet::all(), cpu_count),
        );
        let (user_domain, user_binding) = DomainEntry::with_binding(
            USER_DOMAIN_ID,
            build_fifo_domain("user", CpuSet::all(), cpu_count),
        );
        Self {
            all_tasks: TaskTable::new(TASK_TABLE_INITIAL_SLOTS),
            cores: [const { AtomicPtr::new(null_mut()) }; MAX_CPUS],
            domains: DomainMaster::new(
                vec![kernel_domain, user_domain].into_boxed_slice(),
                cpu_count,
            ),
            kernel_binding,
            user_binding,
            next_task_id: AtomicU64::new(1),
            num_cores: AtomicUsize::new(0),
        }
    }

    pub(crate) fn fifo_domain_binding(&self, id: DomainId) -> &DomainBinding<FifoClass> {
        match id {
            KERNEL_DOMAIN_ID => &self.kernel_binding,
            USER_DOMAIN_ID => &self.user_binding,
            _ => panic!("unknown FIFO scheduler domain"),
        }
    }

    #[inline(always)]
    fn core(&self, cpu_id: usize) -> Option<&CoreScheduler> {
        let slot = self.cores.get(cpu_id)?;
        let ptr = slot.load(Ordering::Acquire);
        unsafe { ptr.as_ref() }
    }

    #[inline(always)]
    fn build_core(&self, cpu_id: usize, platform_cpu_id: PlatformCpuId) -> Box<CoreScheduler> {
        let idle = Task::new_kernel_mode(
            ActivePlatform::idle_task_entry(),
            0,
            StackSize::Tiny,
            "".into(),
            0,
        );

        ActivePlatform::mark_idle_task_context(&mut idle.inner.write().context);

        let _idle_id = self.register_task_no_reap(idle.clone());
        idle.try_update().unwrap().set_target_cpu(cpu_id);

        Box::new(CoreScheduler {
            scheduling: Mutex::new(SchedulerState { current: None }),
            current_task_id: AtomicU64::new(0),
            idle_task: idle.clone(),
            current_is_idle: AtomicBool::new(false),
            platform_cpu_id,
        })
    }

    pub fn init_core(&self, cpu_id: usize) {
        assert!(
            cpu_id < MAX_CPUS,
            "cpu id {} exceeds scheduler domain cpu capacity {}",
            cpu_id,
            MAX_CPUS
        );

        if self.core(cpu_id).is_some() {
            return;
        }

        let expected = self.num_cores();
        assert!(
            cpu_id == expected,
            "cpu ids must be contiguous (got {}, expected next {})",
            cpu_id,
            expected
        );

        let platform_cpu_id = ActivePlatform::current_platform_cpu_id();
        let core = self.build_core(cpu_id, platform_cpu_id);
        self.restore_thread_local_storage(&core.idle_task);
        self.cores[cpu_id].store(Box::into_raw(core), Ordering::Release);
        self.num_cores();
    }

    fn register_task_no_reap(&self, task: TaskHandle) -> u64 {
        if current_is_in_interrupt() {
            panic!("attempted to register task from interrupt context");
        }

        let id = self
            .all_tasks
            .insert(&task)
            .unwrap_or_else(|| panic!("task table exhausted while registering non-reap task"));

        self.next_task_id.fetch_add(1, Ordering::Relaxed);
        id
    }

    #[inline(always)]
    pub fn reap_retired_tasks(&self) {
        if current_is_in_interrupt() {
            return;
        }

        if self.all_tasks.has_retired() {
            self.all_tasks.reap_retired();
        }
        drain();
    }

    #[inline(always)]
    pub(super) fn unregister_task(&self, task: &TaskHandle) {
        let id = task.task_id();
        if id != 0 && self.all_tasks.retire(id, task) {
            wake_reaper();
        }
    }

    pub fn add_task(&self, task: TaskHandle) -> u64 {
        self.add_task_on(task, None)
    }

    pub fn add_task_on(&self, task: TaskHandle, cpu: Option<usize>) -> u64 {
        if self.num_cores() == 0 {
            return 0;
        }
        self.try_add_task_on(task, cpu, || (), |id| Ok(id))
            .expect("unable to register kernel task")
    }

    pub(crate) fn try_add_task_on<T, E>(
        &self,
        task: TaskHandle,
        cpu: Option<usize>,
        unavailable: impl FnOnce() -> E,
        publish: impl FnOnce(u64) -> Result<T, E>,
    ) -> Result<T, E> {
        if self.num_cores() == 0 || current_is_in_interrupt() {
            return Err(unavailable());
        }
        let mut update = loop {
            if let Some(update) = task.try_update() {
                break update;
            }
            yield_now();
        };
        self.reap_retired_tasks();
        let id = self.all_tasks.insert(&task).or_else(|| {
            self.reap_retired_tasks();
            self.all_tasks.insert(&task)
        }).ok_or_else(unavailable)?;
        let published = match publish(id) {
            Ok(value) => value,
            Err(error) => {
                self.unregister_task(&task);
                return Err(error);
            }
        };
        self.next_task_id.fetch_add(1, Ordering::Relaxed);
        self.domains.enqueue(
            update.domain_id(),
            &mut update,
            if cpu.is_some() {
                EnqueueReason::NewOnCpu
            } else {
                EnqueueReason::New
            },
            cpu.unwrap_or_else(|| self.new_task_placement_start()),
        );
        Ok(published)
    }

    pub(crate) fn kick_remote_core(&self, cpu: usize) {
        let current = ActivePlatform::current_percpu();
        if cpu == current.cpu_id as usize {
            if current_is_in_interrupt() {
                current
                    .local_schedule_pending
                    .store(true, Ordering::Relaxed);
            }
            return;
        }
        if !KERNEL_INITIALIZED.load(Ordering::Acquire) {
            return;
        }

        if let Some(core) = self.core(cpu) {
            let _ = ActivePlatform::send_ipi(
                core.platform_cpu_id,
                ActivePlatform::scheduler_ipi_vector(),
            );
        }
    }

    #[inline(always)]
    pub fn get_task_by_id(&self, id: u64) -> Option<TaskHandle> {
        self.all_tasks.get(id)
    }

    pub fn get_current_task(&self, cpu_id: usize) -> Option<TaskHandle> {
        let core = self.core(cpu_id)?;
        loop {
            let id = core.current_task_id.load(Ordering::Acquire);
            let task = self.all_tasks.get(id);
            if core.current_task_id.load(Ordering::Acquire) == id {
                return task;
            }
        }
    }

    pub fn get_local_current_task(&self) -> Option<TaskHandle> {
        loop {
            let cpu_id = ActivePlatform::current_cpu_id();
            let task = self.get_current_task(cpu_id);
            if ActivePlatform::current_cpu_id() == cpu_id {
                return task;
            }
        }
    }

    pub fn try_get_current_task(&self, cpu_id: usize) -> Option<TaskHandle> {
        let core = self.core(cpu_id)?;
        let id = core.current_task_id.load(Ordering::Acquire);
        let task = self.all_tasks.get(id);
        if core.current_task_id.load(Ordering::Acquire) == id {
            task
        } else {
            None
        }
    }

    pub(crate) fn try_core_scheduler(&self, cpu_id: usize) -> Option<RunQueueAccess<'_>> {
        let core = self.core(cpu_id)?;
        Some(RunQueueAccess {
            cpu_id,
            state: core.scheduling.try_lock()?,
        })
    }

    pub fn delete_task(&self, id: u64) -> Result<(), TaskError> {
        if let Some(h) = self.get_task_by_id(id) {
            h.terminate();
            Ok(())
        } else {
            Err(TaskError::NotFound(id))
        }
    }

    pub fn migrate_task_domain(
        &self,
        id: u64,
        sched_binding: TaskSchedBinding,
    ) -> Result<(), TaskMigrationError> {
        let Some(mut task) = self.get_task_by_id(id) else {
            return Err(TaskMigrationError::TaskNotFound(id));
        };

        let mut update = loop {
            match task.try_into_update() {
                Ok(update) => break update,
                Err(handle) => task = handle,
            }
            yield_now();
        };
        if update.set_pending_sched_binding(sched_binding).is_err() {
            return Err(TaskMigrationError::PendingMigration(id));
        }
        if update.sched_state() == SchedState::Blocked {
            self.commit_pending_migration(
                &mut update,
                ActivePlatform::current_cpu_id(),
                ActivePlatform::cycle_counter(),
            );
        }
        let target_cpu = update.target_cpu();
        update.notify_after_update(target_cpu);
        Ok(())
    }

    pub(crate) fn enqueue_woken_task(&self, task: &mut TaskUpdate) {
        let hint = task.target_cpu();
        self.domains
            .enqueue(task.domain_id(), task, EnqueueReason::Wakeup, hint);
    }

    pub fn unpark(&self, task: &TaskHandle) {
        task.grant_permit();
        drop(task.try_update());
    }

    pub fn park_current(&self) {
        debug_assert!(ActivePlatform::with_interrupts_disabled(|| !ActivePlatform::current_percpu().rcu.active()));
        if !ActivePlatform::interrupts_enabled() || current_is_in_interrupt() {
            panic!("cannot park in interrupt context");
        }
        let Some(current) = self.get_local_current_task() else {
            return;
        };
        let mut update = loop {
            if let Some(update) = current.try_update() {
                break update;
            }
            yield_now();
        };
        let cpu_id = ActivePlatform::current_cpu_id();
        if self
            .core(cpu_id)
            .is_some_and(|core| TaskHandle::ptr_eq(&current, &core.idle_task))
        {
            return;
        }
        if update.consume_permit() {
            return;
        }
        if !update.set_sched_state(SchedState::Parking) {
            return;
        }
        drop(update);
        while current.sched_state() == SchedState::Parking {
            yield_now();
        }
    }

    unsafe fn schedule_next(
        &self,
        local: &mut LocalScheduler<'_>,
        state: *mut State,
    ) -> Option<()> {
        let access = &mut local.access;
        let cpu_id = access.cpu_id();
        let core = self.core(cpu_id)?;
        let now_cycles = ActivePlatform::cycle_counter();
        let previous_present = local.current.as_ref().map(|_| ());
        let previous_is_idle = local
            .current
            .as_ref()
            .is_some_and(|task| TaskHandle::ptr_eq(task, &core.idle_task));
        if let Some(previous) = local.current.as_ref() {
            if previous.sched_state() == SchedState::Running
                && !TaskHandle::ptr_eq(previous, &core.idle_task)
                && !self.domains.should_preempt(previous.domain_id(), previous)
            {
                return previous_present;
            }
        }

        let mut selected = None;
        for _ in 0..TASK_TABLE_INITIAL_SLOTS {
            let Some(mut candidate) = self.domains.pick_next(access, now_cycles) else {
                break;
            };
            match candidate.sched_state() {
                SchedState::Terminated => {
                    self.handle_switch_out(
                        &mut candidate,
                        cpu_id,
                        now_cycles,
                        SwitchOutOutcome::Terminated,
                    );
                    continue;
                }
                SchedState::Runnable => {}
                _ => panic!("non-runnable task selected"),
            }
            if self.commit_pending_migration(&mut candidate, cpu_id, now_cycles) {
                let hint = candidate.target_cpu();
                self.domains.enqueue(
                    candidate.domain_id(),
                    &mut candidate,
                    EnqueueReason::Migrated,
                    hint,
                );
                continue;
            }
            let prepared = candidate.inner.try_read().map(|inner| {
                let root = match &candidate.stack {
                    TaskStack::Kernel(_) => kernel_address_space_root(),
                    TaskStack::User(stack) => stack.memory.address_space_root(),
                };
                (inner.context, inner.fpu_state.clone(), root, inner.parent_pid)
            });
            let Some((context, fpu, root, pid)) = prepared else {
                let hint = candidate.target_cpu();
                self.domains.enqueue(
                    candidate.domain_id(),
                    &mut candidate,
                    EnqueueReason::Preempted,
                    hint,
                );
                continue;
            };
            if returns_to_user(&context)
                && candidate.user_stack().is_some_and(|stack| stack.syscall.exit.load(Ordering::Acquire))
            {
                candidate.finish_exit();
                self.handle_switch_out(&mut candidate, cpu_id, now_cycles, SwitchOutOutcome::Terminated);
                continue;
            }
            selected = Some((candidate, context, fpu, root, pid));
            break;
        }

        if selected.is_none() {
            if let Some(previous) = local.current.as_mut() {
                let resume = match previous.sched_state() {
                    SchedState::Running | SchedState::Runnable => {
                        !previous.has_pending_sched_binding()
                    }
                    SchedState::Parking => previous.consume_permit(),
                    _ => false,
                };
                if resume
                    && (previous.sched_state() == SchedState::Running
                        || previous.set_sched_state(SchedState::Running))
                {
                    return previous_present;
                }
                if TaskHandle::ptr_eq(previous, &core.idle_task) {
                    return previous_present;
                }
            }
            let idle = core.idle_task.clone().try_into_update().ok()?;
            let (context, fpu, pid) = {
                let inner = idle.inner.try_read()?;
                (inner.context, inner.fpu_state.clone(), inner.parent_pid)
            };
            selected = Some((idle, context, fpu, kernel_address_space_root(), pid));
        }

        let (mut next, context, fpu, root, pid) = selected.unwrap();
        if let Some(previous) = local.current.as_ref() {
            // FIXME: this can lead to a lost task. fragment this lock so that the write lock for inner context and fpu state can only be aquired by the scheduler.
            let Some(mut inner) = previous.inner.try_write() else {
                if !TaskHandle::ptr_eq(&next, &core.idle_task) {
                    let hint = next.target_cpu();
                    self.domains.enqueue(
                        next.domain_id(),
                        &mut next,
                        EnqueueReason::Preempted,
                        hint,
                    );
                }
                return None;
            };
            unsafe { inner.update_from_context(state) };
            inner.save_fpu_state();
        }
        if !next.set_sched_state(SchedState::Running) {
            self.handle_switch_out(&mut next, cpu_id, now_cycles, SwitchOutOutcome::Terminated);
            return previous_present;
        }

        let mut previous = local.current.take();
        if let Some(prev) = previous.as_mut() {
            if !TaskHandle::ptr_eq(prev, &core.idle_task) {
                let outcome = match prev.sched_state() {
                    SchedState::Running | SchedState::Runnable => {
                        if prev.set_sched_state(SchedState::Runnable) {
                            SwitchOutOutcome::StillRunnable
                        } else {
                            SwitchOutOutcome::Terminated
                        }
                    }
                    SchedState::Parking => {
                        if prev.consume_permit() {
                            if prev.set_sched_state(SchedState::Runnable) {
                                SwitchOutOutcome::StillRunnable
                            } else {
                                SwitchOutOutcome::Terminated
                            }
                        } else if prev.set_sched_state(SchedState::Blocked) {
                            SwitchOutOutcome::Blocking
                        } else {
                            SwitchOutOutcome::Terminated
                        }
                    }
                    SchedState::Blocked => SwitchOutOutcome::Blocking,
                    SchedState::Terminated => SwitchOutOutcome::Terminated,
                };
                self.handle_switch_out(prev, cpu_id, now_cycles, outcome);
            }
        }

        if current_address_space_root() != root {
            unsafe { switch_address_space_root(root) };
        }
        if let TaskStack::User(stack) = &next.stack {
            unsafe { ActivePlatform::activate_user_tls(stack.tls.thread_pointer) };
            let cpu = ActivePlatform::current_percpu();
            cpu.syscall_user_stack.store(from_ref::<UserStack>(stack.as_ref()).cast_mut(), Ordering::Release);
            cpu.exception_stack_top.store(stack.syscall_stack.top().as_u64(), Ordering::Release);
        } else if previous.as_ref().is_some_and(|prev| prev.user_stack().is_some()) {
            ActivePlatform::current_percpu().syscall_user_stack.store(null_mut(), Ordering::Release);
        }
        self.restore_thread_local_storage(&next);
        if next.tls_thread_pointer.load(Ordering::Relaxed) != 0 {
            CURRENT_PROCESS_ID.set(pid);
        }
        unsafe { ActivePlatform::restore_task_context(&context, state) };
        ActivePlatform::restore_fpu_state(&fpu);
        core.current_is_idle.store(
            TaskHandle::ptr_eq(&next, &core.idle_task),
            Ordering::Release,
        );
        core.current_task_id
            .store(next.task_id(), Ordering::Release);
        #[cfg(feature = "kernel-bench")]
        ActivePlatform::record_task_selection(next.task_id());
        local.current = Some(next);
        if let Some(prev) = previous.as_ref() {
            if prev.sched_state() == SchedState::Terminated {
                self.unregister_task(prev);
            }
        }
        drop(previous);
        previous_present.filter(|_| !previous_is_idle)
    }

    fn handle_switch_out(
        &self,
        task: &mut TaskUpdate,
        cpu_id: usize,
        now_cycles: u64,
        outcome: SwitchOutOutcome,
    ) {
        if outcome == SwitchOutOutcome::StillRunnable && task.has_pending_sched_binding() {
            if self.commit_pending_migration(task, cpu_id, now_cycles) {
                let hint = task.target_cpu();
                self.domains
                    .enqueue(task.domain_id(), task, EnqueueReason::Migrated, hint);
                return;
            }
        }
        self.domains
            .on_switch_out(task.domain_id(), task, cpu_id, now_cycles, outcome);
        if outcome == SwitchOutOutcome::Terminated
            && self
                .core(cpu_id)
                .is_none_or(|core| core.current_task_id.load(Ordering::Acquire) != task.task_id())
        {
            self.unregister_task(task);
        }
    }

    fn commit_pending_migration(
        &self,
        task: &mut TaskUpdate,
        cpu_id: usize,
        now_cycles: u64,
    ) -> bool {
        let Some(new_binding) = task.take_pending_sched_binding() else {
            return false;
        };

        self.domains.on_switch_out(
            task.domain_id(),
            task,
            cpu_id,
            now_cycles,
            SwitchOutOutcome::Migrated,
        );
        drop(task.replace_sched_binding(new_binding));
        true
    }

    #[inline(always)]
    pub fn restore_page_table(&self, task_handle: &TaskHandle) {
        if task_handle.is_kernel_mode() {
            unsafe { switch_address_space_root(kernel_address_space_root()) };
            return;
        }

        let Some(inner) = task_handle.inner.try_read() else {
            return;
        };
        let pid = inner.parent_pid;
        drop(inner);

        match PROGRAM_MANAGER.try_with(pid, |program| {
            program.map(|program| unsafe { switch_address_space_root(program.address_space_root) })
        }) {
            Ok(Some(())) => {}
            Ok(None) => task_handle.terminate(),
            Err(()) => {}
        }
    }

    #[inline(always)]
    pub fn restore_thread_local_storage(&self, task_handle: &TaskHandle) {
        let thread_pointer = task_handle.tls_thread_pointer.load(Ordering::Relaxed);

        // SAFETY: kernel tasks retain their KernelTls allocation in TaskInner
        // for as long as this thread pointer can be scheduled.
        unsafe { ActivePlatform::activate_kernel_tls(thread_pointer) };
    }

    pub fn maybe_balance(&self) {
        let current_tick = ActivePlatform::timer_tick_count();
        self.domains.maybe_balance(current_tick);
    }

    pub fn num_cores(&self) -> usize {
        let mut count = self.num_cores.load(Ordering::Acquire);

        loop {
            if count == self.cores.len() || self.cores[count].load(Ordering::Acquire).is_null() {
                return count;
            }

            match self.num_cores.compare_exchange(
                count,
                count + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => count += 1,
                Err(actual) => count = actual,
            }
        }
    }

    pub(crate) fn new_task_placement_start(&self) -> usize {
        let n = self.num_cores();
        if n == 0 {
            0
        } else {
            self.next_task_id.load(Ordering::Relaxed) as usize % n
        }
    }

    pub(crate) fn cpu_is_idle(&self, cpu_id: usize) -> bool {
        self.core(cpu_id)
            .is_some_and(|core| core.current_is_idle.load(Ordering::Acquire))
    }

}

#[unsafe(no_mangle)]
#[cfg_attr(irq_check, irq::context)]
#[inline(never)]
pub(crate) unsafe extern "C" fn irq_return_tail(state: *mut State, current: &'static PerCpu) {
    if !current.soft_irq_queue.is_empty() {
        drain_softirqs();
    }
    if !KERNEL_INITIALIZED.load(Ordering::Relaxed) {
        return;
    }

    let timer_pending = current.timer_reschedule_pending.load(Ordering::Relaxed);
    let yield_pending = current.yield_reschedule_pending.load(Ordering::Relaxed);
    let stack = unsafe { current.syscall_user_stack.load(Ordering::Acquire).as_ref() };
    let user = stack.is_some() && returns_to_user(unsafe { &*state });
    let exit = user && stack.is_some_and(|stack| stack.syscall.exit.load(Ordering::Acquire));
    if !timer_pending && !yield_pending && !exit {
        if !current.local_schedule_pending.load(Ordering::Relaxed) {
            return;
        }
        if !scheduler().cpu_is_idle(current.cpu_id as usize) {
            current
                .local_schedule_pending
                .store(false, Ordering::Relaxed);
            return;
        }
    }

    if current.rcu.active() {
        return;
    }
    if timer_pending && rcu::pending() {
        unsafe { current.rcu.quiescent() };
    }
    let _guard = InterruptGuard::for_irq();
    let scheduler = scheduler();
    if let Some(stack) = stack {
        if user {
            if let Some(transfer) = unsafe { (*stack.syscall.transfer.get()).take() } {
                transfer.defer_reclaim();
            }
            if exit {
                let task = scheduler.get_current_task(current.cpu_id as usize).expect("user IRQ without a task");
                task.exit_user_context(unsafe { &mut *state });
            }
        } else {
            stack.syscall.evict.store(true, Ordering::Relaxed);
        }
    }
    if timer_pending && current.cpu_id == 0 && (timer_due() || rcu::pending()) {
        wake_reaper();
    }
    let Some(mut access) = scheduler.try_core_scheduler(current.cpu_id as usize) else {
        return;
    };
    let task = match access.state.current.take() {
        Some(task) => match task.try_into_update() {
            Ok(update) => Some(update),
            Err(task) => {
                access.state.current = Some(task);
                return;
            }
        },
        None => None,
    };
    let mut local = LocalScheduler {
        current: task,
        access,
    };
    current
        .timer_reschedule_pending
        .store(false, Ordering::Relaxed);
    current
        .yield_reschedule_pending
        .store(false, Ordering::Relaxed);
    current
        .local_schedule_pending
        .store(false, Ordering::Relaxed);

    let stopwatch = timer_pending.then(Stopwatch::start);
    let previous = unsafe { scheduler.schedule_next(&mut local, state) };
    if let Some(stopwatch) = stopwatch {
        ActivePlatform::record_timer_schedule(stopwatch.elapsed_nanos() as usize, previous.is_some());
    }
    drop(local);
    if timer_pending {
        scheduler.maybe_balance();
    }
}

#[cfg_attr(irq_check, irq::context)]
pub(crate) extern "C" fn ipi_handler(
    _: u32,
    _: u32,
    _: &mut IrqFrame,
    _: IrqHandleRef<'_>,
    _: usize,
) -> bool {
    ActivePlatform::current_percpu()
        .soft_irq_kick_pending
        .store(false, Ordering::Relaxed);
    if KERNEL_INITIALIZED.load(Ordering::Relaxed) {
        ActivePlatform::current_percpu()
            .local_schedule_pending
            .store(true, Ordering::Relaxed);
    }
    true
}

#[cfg_attr(irq_check, irq::context)]
pub(crate) extern "C" fn yield_interrupt(
    _: u32,
    _: u32,
    _: &mut IrqFrame,
    _: IrqHandleRef<'_>,
    _: usize,
) -> bool {
    if KERNEL_INITIALIZED.load(Ordering::Relaxed) {
        ActivePlatform::current_percpu()
            .yield_reschedule_pending
            .store(true, Ordering::Relaxed);
    }
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_task_end() -> ! {
    mimalloc_thread_done();

    let task = scheduler().get_local_current_task().unwrap();
    task.terminate();
    drop(task);

    loop {
        yield_now();
    }
}
