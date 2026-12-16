use alloc::boxed::Box;
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::ptr::{NonNull, addr_of_mut};
use core::sync::atomic::{AtomicUsize, Ordering};
use crate::platform::MAX_CPUS;
use crate::scheduling::fifo_scheduler::FifoClass;
use crate::scheduling::reclaim;
use crate::scheduling::reclaim::ReclaimNode;
use crate::scheduling::scheduler::RunQueueAccess;
use crate::scheduling::task::{TaskHandle, TaskUpdate};

const CPU_SET_WORD_BITS: usize = u64::BITS as usize;
const CPU_SET_WORDS: usize = (MAX_CPUS + CPU_SET_WORD_BITS - 1) / CPU_SET_WORD_BITS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainId(pub u16);

pub const KERNEL_DOMAIN_ID: DomainId = DomainId(0);
pub const USER_DOMAIN_ID: DomainId = DomainId(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnqueueReason {
    New,
    NewOnCpu,
    Wakeup,
    Preempted,
    Yielded,
    Migrated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchOutOutcome {
    StillRunnable,
    Blocking,
    Terminated,
    Migrated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuSet {
    words: [u64; CPU_SET_WORDS],
}

impl CpuSet {
    pub const fn all() -> Self {
        Self {
            words: [u64::MAX; CPU_SET_WORDS],
        }
    }

    pub const fn empty() -> Self {
        Self {
            words: [0; CPU_SET_WORDS],
        }
    }

    pub fn single(cpu_id: usize) -> Self {
        let mut set = Self::empty();
        set.insert(cpu_id);
        set
    }

    pub fn range(start: usize, end_exclusive: usize) -> Self {
        let mut set = Self::empty();
        let mut cpu = start;
        while cpu < end_exclusive.min(MAX_CPUS) {
            set.insert(cpu);
            cpu += 1;
        }
        set
    }

    pub fn insert(&mut self, cpu_id: usize) {
        if cpu_id >= MAX_CPUS {
            return;
        }

        self.words[cpu_id / CPU_SET_WORD_BITS] |= 1u64 << (cpu_id % CPU_SET_WORD_BITS);
    }

    pub fn remove(&mut self, cpu_id: usize) {
        if cpu_id >= MAX_CPUS {
            return;
        }

        self.words[cpu_id / CPU_SET_WORD_BITS] &= !(1u64 << (cpu_id % CPU_SET_WORD_BITS));
    }

    #[inline(always)]
    pub fn contains(&self, cpu_id: usize) -> bool {
        if cpu_id >= MAX_CPUS {
            return false;
        }

        (self.words[cpu_id / CPU_SET_WORD_BITS] & (1u64 << (cpu_id % CPU_SET_WORD_BITS))) != 0
    }
}

pub trait SchedulerClass: Send + Sync + 'static {
    type CpuState: Send + Sync + 'static;
    type TaskState: Send + Sync + 'static;

    fn select_cpu(
        &self,
        per_cpu: &[Option<Self::CpuState>],
        cpus: &CpuSet,
        task: &TaskHandle,
        _task_state: &Self::TaskState,
        reason: EnqueueReason,
        hint_cpu: usize,
    ) -> Option<usize>;

    fn enqueue(
        &self,
        cpu_id: usize,
        cpu: &Self::CpuState,
        task: &mut TaskUpdate,
        reason: EnqueueReason,
    );

    fn pick_next(
        &self,
        access: &mut RunQueueAccess<'_>,
        cpu: &Self::CpuState,
        now_cycles: u64,
    ) -> Option<TaskUpdate<'static>>;

    fn on_switch_out(
        &self,
        cpu_id: usize,
        cpu: &Self::CpuState,
        task: &mut TaskUpdate,
        now_cycles: u64,
        outcome: SwitchOutOutcome,
    );

    fn effective_load(&self, cpu_id: usize, cpu: &Self::CpuState) -> usize;

    fn steal_one(
        &self,
        src_cpu_id: usize,
        src_cpu: &Self::CpuState,
        dst_cpu_id: usize,
        dst_cpu: &Self::CpuState,
    ) -> Option<TaskUpdate<'static>>;

    fn on_task_exit(&self, task: &TaskUpdate);

    fn should_preempt(&self, _task: &TaskHandle, _task_state: &Self::TaskState) -> bool {
        true
    }

    fn maybe_balance(&self, _per_cpu: &[Option<Self::CpuState>], _now_tick: usize) {}
}

pub struct Domain<C: SchedulerClass> {
    name: &'static str,
    cpus: CpuSet,
    class: C,
    per_cpu: Box<[Option<C::CpuState>]>,
}

impl<C: SchedulerClass> Domain<C> {
    pub fn new(
        name: &'static str,
        cpus: CpuSet,
        class: C,
        per_cpu: Box<[Option<C::CpuState>]>,
    ) -> Self {
        Self {
            name,
            cpus,
            class,
            per_cpu,
        }
    }

    #[inline(always)]
    fn cpu_state(&self, cpu_id: usize) -> &C::CpuState {
        self.per_cpu
            .get(cpu_id)
            .and_then(Option::as_ref)
            .unwrap_or_else(|| panic!("domain {} has no cpu state for cpu {}", self.name, cpu_id))
    }

    fn enqueue(&self, task: &mut TaskUpdate, reason: EnqueueReason, hint_cpu: usize) -> usize {
        let cpu_id = task.with_class_state(|task_state: &C::TaskState| {
            self.class
                .select_cpu(
                    &self.per_cpu,
                    &self.cpus,
                    &task,
                    task_state,
                    reason,
                    hint_cpu,
                )
                .unwrap_or_else(|| panic!("domain {} has no eligible cpu", self.name))
        });
        task.set_target_cpu(cpu_id);
        self.class
            .enqueue(cpu_id, self.cpu_state(cpu_id), task, reason);
        task.notify_after_update(cpu_id);
        cpu_id
    }

    fn on_switch_out(
        &self,
        task: &mut TaskUpdate,
        cpu_id: usize,
        now_cycles: u64,
        outcome: SwitchOutOutcome,
    ) {
        self.class
            .on_switch_out(cpu_id, self.cpu_state(cpu_id), task, now_cycles, outcome);

        if outcome == SwitchOutOutcome::Terminated {
            self.class.on_task_exit(task);
        }
    }

    fn pick_next(&self, access: &mut RunQueueAccess<'_>, now_cycles: u64) -> Option<TaskUpdate<'static>> {
        let cpu_id = access.cpu_id();
        if !self.cpus.contains(cpu_id) {
            return None;
        }
        self.class
            .pick_next(access, self.cpu_state(cpu_id), now_cycles)
    }

    fn should_preempt(&self, task: &TaskUpdate) -> bool {
        task.with_class_state(|task_state: &C::TaskState| {
            self.class.should_preempt(task, task_state)
        })
    }

    fn maybe_balance(&self, now_tick: usize) {
        self.class.maybe_balance(&self.per_cpu, now_tick);
    }
}

#[repr(align(64))]
pub struct DomainCursor(pub AtomicUsize);

pub trait DomainAlgorithm: Send + Sync {
    fn pick_next(
        &self,
        domains: &[DomainEntry],
        per_cpu_cursor: &[DomainCursor],
        access: &mut RunQueueAccess<'_>,
        now_cycles: u64,
    ) -> Option<TaskUpdate<'static>>;
}
#[derive(Default)]
pub struct RoundRobinDomainAlgorithm;

impl DomainAlgorithm for RoundRobinDomainAlgorithm {
    fn pick_next(
        &self,
        domains: &[DomainEntry],
        per_cpu_cursor: &[DomainCursor],
        access: &mut RunQueueAccess<'_>,
        now_cycles: u64,
    ) -> Option<TaskUpdate<'static>> {
        let cpu_id = access.cpu_id();
        if domains.is_empty() {
            return None;
        }

        let cursor = per_cpu_cursor
            .get(cpu_id)
            .unwrap_or_else(|| panic!("domain cursor missing for cpu {}", cpu_id));

        let mut idx = cursor.0.load(Ordering::Relaxed);
        if idx >= domains.len() {
            idx %= domains.len();
        }

        for _ in 0..domains.len() {
            let domain = &domains[idx].kind;
            idx += 1;
            if idx == domains.len() {
                idx = 0;
            }

            let next = match domain {
                DomainKind::Fifo(domain) => domain.pick_next(access, now_cycles),
            };
            if let Some(task) = next {
                cursor.0.store(idx, Ordering::Relaxed);
                return Some(task);
            }
        }

        None
    }
}

pub enum DomainKind {
    Fifo(Domain<FifoClass>),
}

impl From<Domain<FifoClass>> for DomainKind {
    fn from(domain: Domain<FifoClass>) -> Self {
        Self::Fifo(domain)
    }
}

pub struct DomainEntry {
    id: DomainId,
    kind: DomainKind,
}

impl DomainEntry {
    pub fn with_binding<C: SchedulerClass>(id: DomainId, domain: Domain<C>) -> (Self, DomainBinding<C>)
    where
        Domain<C>: Into<DomainKind>,
    {
        (Self { id, kind: domain.into() }, DomainBinding { id, class: PhantomData })
    }
}

pub struct DomainBinding<C: SchedulerClass> {
    id: DomainId,
    class: PhantomData<fn() -> C>,
}

impl<C: SchedulerClass> DomainBinding<C> {
    pub fn bind(&self, state: C::TaskState) -> TaskSchedBinding {
        TaskSchedBinding::new(self.id, state)
    }
}

pub struct DomainMaster<A>
where
    A: DomainAlgorithm,
{
    domains: Box<[DomainEntry]>,
    per_cpu_cursor: Box<[DomainCursor]>,
    algorithm: A,
}

impl<A> DomainMaster<A>
where
    A: DomainAlgorithm + Default,
{
    pub fn new(domains: Box<[DomainEntry]>, cpu_count: usize) -> Self {
        for (index, domain) in domains.iter().enumerate() {
            assert!(!domains[..index].iter().any(|other| other.id == domain.id), "duplicate scheduler domain ID");
        }
        let mut per_cpu_cursor = Vec::with_capacity(cpu_count);
        for _ in 0..cpu_count {
            per_cpu_cursor.push(DomainCursor(AtomicUsize::new(0)));
        }

        Self {
            domains,
            per_cpu_cursor: per_cpu_cursor.into_boxed_slice(),
            algorithm: A::default(),
        }
    }

    fn get(&self, id: DomainId) -> &DomainKind {
        self.domains
            .iter()
            .find(|domain| domain.id == id)
            .map(|domain| &domain.kind)
            .unwrap_or_else(|| panic!("unknown scheduler domain {:?}", id))
    }

    pub fn enqueue(
        &self,
        id: DomainId,
        task: &mut TaskUpdate,
        reason: EnqueueReason,
        hint_cpu: usize,
    ) -> usize {
        match self.get(id) {
            DomainKind::Fifo(domain) => domain.enqueue(task, reason, hint_cpu),
        }
    }

    pub fn on_switch_out(
        &self,
        id: DomainId,
        task: &mut TaskUpdate,
        cpu_id: usize,
        now_cycles: u64,
        outcome: SwitchOutOutcome,
    ) {
        match self.get(id) {
            DomainKind::Fifo(domain) => domain.on_switch_out(task, cpu_id, now_cycles, outcome),
        }
    }

    pub fn pick_next(&self, access: &mut RunQueueAccess<'_>, now_cycles: u64) -> Option<TaskUpdate<'static>> {
        self.algorithm
            .pick_next(&self.domains, &self.per_cpu_cursor, access, now_cycles)
    }

    pub fn should_preempt(&self, id: DomainId, task: &TaskUpdate) -> bool {
        match self.get(id) {
            DomainKind::Fifo(domain) => domain.should_preempt(task),
        }
    }

    pub fn maybe_balance(&self, current_tick: usize) {
        for domain in self.domains.iter() {
            match &domain.kind {
                DomainKind::Fifo(domain) => domain.maybe_balance(current_tick),
            }
        }
    }
}

#[derive(Debug)]
pub struct TaskSchedBinding {
    domain: DomainId,
    class_state: NonNull<()>,
    state_type: core::any::TypeId,
    allocation: NonNull<ReclaimNode>,
}

#[repr(C)]
struct ClassState<T> {
    reclaim: ReclaimNode,
    value: T,
}

unsafe impl Send for TaskSchedBinding {}
unsafe impl Sync for TaskSchedBinding {}

impl TaskSchedBinding {
    fn new<T: Send + Sync + 'static>(domain: DomainId, class_state: T) -> Self {
        #[cfg_attr(irq_check, irq::forbidden)]
        unsafe fn drop_state<T>(ptr: *mut ReclaimNode) {
            unsafe {
                drop(Box::from_raw(ptr.cast::<ClassState<T>>()));
            }
        }

        let allocation = Box::into_raw(Box::new(ClassState {
            reclaim: ReclaimNode::new(drop_state::<T>),
            value: class_state,
        }));
        let class_state = unsafe {
            NonNull::new_unchecked(addr_of_mut!((*allocation).value)).cast()
        };
        let allocation = unsafe { NonNull::new_unchecked(allocation.cast()) };

        Self {
            domain,
            class_state,
            state_type: core::any::TypeId::of::<T>(),
            allocation,
        }
    }

    #[inline(always)]
    pub fn domain_id(&self) -> DomainId {
        self.domain
    }

    #[inline(always)]
    pub(crate) fn class_state<T: 'static>(&self) -> &T {
        assert_eq!(self.state_type, core::any::TypeId::of::<T>());
        unsafe { self.class_state.cast::<T>().as_ref() }
    }
}

impl Drop for TaskSchedBinding {
    fn drop(&mut self) {
        unsafe {
            reclaim::enqueue(self.allocation);
        }
    }
}
