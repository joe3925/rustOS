use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use kernel_types::runtime::BlockOnThreadState;
use core::mem;
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::mem::{ManuallyDrop, forget, replace};
use core::ops::Deref;
use core::ptr::{NonNull, null_mut, read};
use core::future::poll_fn;
use core::pin::pin;
use kernel_sync::queues::waiter_queue::WaiterQueue;
use user_types::exception::{
    EXCEPTION_ACCESS_VIOLATION, EXCEPTION_STACK_OVERFLOW, ExceptionRecord, StackBounds,
};
use user_types::startup::{ExitReason, ProcessExitStatus};
use crate::arch::exception_handlers::enter_dispatch;
use crate::object_manager::manager::OBJECT_MANAGER;
use crate::object_manager::namespace::resource_path;
use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering, fence,
};
use crate::executable::program::{HandleTable, IoBinding, PROGRAM_MANAGER, ProcessExit, Program};
use crate::executable::tls::UserTls;
use crate::memory::paging::address_space::current_address_space_root;
use crate::memory::paging::layout::{align_up_to_base_page, base_page_size};
use crate::memory::paging::map::map_kernel_range;
use crate::memory::paging::stack::{
    KernelStack, StackSize, allocate_kernel_stack, kernel_stack_max_bytes,
};
use crate::memory::user_pins::{MappedImage, UserMemoryPins};
use crate::platform::{ActivePlatform, CpuPlatform, TaskPlatform, current_is_in_interrupt};
use crate::println;
use crate::scheduling::domain::{DomainId, TaskSchedBinding};
use crate::scheduling::reclaim::{ReclaimNode, enqueue};
use crate::scheduling::runtime::yield_now;
use crate::scheduling::scheduler::{kernel_task_sched_binding, scheduler, user_task_sched_binding};
use crate::scheduling::state::{FpuState, SchedState, State};
use crate::scheduling::tls::KernelTls;
use crate::structs::completion_queue::BlockingIo;
use crate::structs::io_request::request::IoRequestOutput;
use crate::vec::Vec;
use kernel_sync::queues::WaitState;
use kernel_types::arch::{PageFlags, VirtAddr};
use kernel_types::status::PageMapError;
use spin::{Mutex, Once, RwLock};

pub type TaskEntry = <ActivePlatform as TaskPlatform>::TaskEntry;

pub const IDLE_UUID_UPPER: u64 = 0x1c82f35548bcbe24;
pub const IDLE_MAGIC_LOWER: u64 = 0x890189d70ecaca7f;
/// Sentinel value indicating no task in wait queue
pub const WAIT_QUEUE_NONE: u64 = 0;
const SCHED_STATE_MASK: u8 = 7;
const SCHED_UPDATING: u8 = 8;
const SCHED_PERMIT: u8 = 16;
const SCHED_RETIRE_BLOCKED: u8 = 32;

static EXIT_FPU_STATE: Once<FpuState> = Once::new();

#[derive(Debug)]
pub(super) enum TaskStack {
    Kernel(Mutex<Option<KernelStack>>),
    User(Box<UserStack>),
}

#[derive(Debug)]
pub(crate) struct SyscallContext {
    pub(crate) exit: AtomicBool,
    pub(crate) evict: AtomicBool,
    pub(crate) version: Arc<AtomicU64>,
    pub(crate) transfer: UnsafeCell<Option<Box<IoBinding>>>,
}

unsafe impl Sync for SyscallContext {}

#[derive(Debug)]
pub struct UserThread {
    pub id: AtomicU64,
    pub(crate) exit_code: Once<u32>,
    pub(crate) io_result: Mutex<BlockingIo>,
    retired: AtomicBool,
    waiters: WaiterQueue,
}

impl UserThread {
    pub(crate) fn wait_for_io(&self, exit: &AtomicBool) -> Option<IoRequestOutput> {
        loop {
            let mut slot = self.io_result.lock();
            if let BlockingIo::Ready(value) = *slot {
                *slot = BlockingIo::Idle;
                return Some(value);
            }
            if exit.load(Ordering::Acquire) {
                *slot = BlockingIo::Idle;
                return None;
            }
            *slot = BlockingIo::Waiting;
            drop(slot);
            scheduler().park_current();
        }
    }

    pub async fn wait(&self) {
        let mut waiter = pin!(self.waiters.registration());
        poll_fn(|cx| waiter.as_mut().poll_until(cx, || {
            self.retired.load(Ordering::Acquire).then_some(())
        })).await
    }
}

#[derive(Debug)]
pub(crate) struct UserStack {
    pub(crate) syscall: SyscallContext,
    pub(crate) thread: Arc<UserThread>,
    pub(crate) handles: Arc<HandleTable>,
    threads: Weak<Mutex<Vec<TaskHandle>>>,
    last: AtomicBool,
    pub(crate) memory: Arc<UserMemoryPins>,
    bottom: u64,
    pub(crate) syscall_stack: KernelStack,
    pub(crate) tls: UserTls,
    exit_context: State,
    pub(crate) fault: Once<UserFault>,
    process_exit: Arc<ProcessExit>,
    pub(crate) exceptions: Option<Box<Mutex<UserExceptions>>>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct UserFault {
    pub record: ExceptionRecord,
    pub cause: u64,
    pub syndrome: u64,
}

const EXCEPTION_DEPTH: usize = 2;
static NEXT_EXCEPTION_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub(crate) struct ExceptionSlot {
    pub id: u64,
    pub fault: UserFault,
    pub stack: StackBounds,
    pub state: State,
    pub fpu: FpuState,
}

#[derive(Debug)]
pub(crate) struct UserExceptions {
    entry: u64,
    top: u64,
    stride: u64,
    pub slots: Vec<ExceptionSlot>,
    pub depth: usize,
    pub pending: Option<State>,
}

impl UserExceptions {
    pub(crate) fn dispatch(&mut self, task: &TaskRef, fault: UserFault, tls: u64) -> State {
        let index = self.depth;
        let top = self.top - self.stride * index as u64;
        let bounds = if index == 0 {
            StackBounds {
                low: task.guard_page.load(Ordering::Acquire) + base_page_size(),
                high: task.stack_start.load(Ordering::Relaxed),
            }
        } else {
            StackBounds { low: top + base_page_size(), high: top + self.stride }
        };
        let slot = &mut self.slots[index];
        slot.id = NEXT_EXCEPTION_ID.fetch_add(1, Ordering::Relaxed);
        if slot.id == 0 {
            slot.id = NEXT_EXCEPTION_ID.fetch_add(1, Ordering::Relaxed);
        }
        slot.fault = fault;
        slot.stack = bounds;
        let mut state = slot.state;
        enter_dispatch(&mut state, self.entry, top, slot.id, tls);
        self.depth += 1;
        state
    }
}

#[derive(Debug)]
/// TaskRef is the primary handle to a task, containing:
/// - Atomic scheduling state accessible without locks (for scheduler hot path)
/// - Inner Task data behind RwLock (for context, stack info, etc.)
///
/// This separation allows the scheduler to check task state and make
/// scheduling decisions without contending on the Task RwLock.
#[repr(C)]
pub struct TaskRef {
    reclaim: ReclaimNode,
    references: AtomicUsize,
    /// Unique task identifier (immutable after creation)
    pub id: AtomicU64,

    /// Current scheduling state (Runnable, Running, Parking, Blocked, Terminated)
    /// Accessed atomically by scheduler without taking inner lock
    sched_state: AtomicU8,

    /// Preferred CPU for this task's run queue
    /// Used by unpark() to decide where to enqueue
    target_cpu: AtomicUsize,

    /// Intrusive wait queue link - holds task ID of next waiter (or WAIT_QUEUE_NONE)
    /// Used for mutex, condvar, channel wait queues
    pub wait_next: WaitState,

    pub(crate) block_on_state: Arc<BlockOnThreadState>,

    /// The inner task data (context, stack, etc.) - requires lock for access
    pub inner: RwLock<Task>,

    pub(super) stack: TaskStack,

    /// Top of the allocated stack region (write-once, read lock-free)
    pub stack_start: AtomicU64,

    /// Current guard page address; advanced downward on each stack growth.
    /// Written only by the page-fault handler while the task is running on
    /// this CPU — no lock needed.
    pub guard_page: AtomicU64,

    pub stack_size: AtomicU64,


    /// Scheduler-restored kernel TLS pointer for this task.
    pub tls_thread_pointer: AtomicU64,

    /// Active scheduler-domain binding and erased scheduler-class state.
    sched_binding: RwLock<TaskSchedBinding>,
    active_domain_id: AtomicU32,

    /// Lazy domain migration target. The scheduler commits this at a point
    /// where the task is not owned by an old-domain run queue.
    pending_sched_binding: UnsafeCell<Option<TaskSchedBinding>>,

    /// Fast negative check for the common path where no lazy migration exists.
    pending_sched_binding_present: AtomicBool,
}

/// Handle type used throughout the scheduler
#[derive(Debug)]
pub struct TaskHandle {
    ptr: NonNull<TaskRef>,
}

unsafe impl Send for TaskHandle {}
unsafe impl Sync for TaskHandle {}

impl TaskHandle {
    fn new(task: TaskRef) -> Self {
        Self {
            ptr: NonNull::from(Box::leak(Box::new(task))),
        }
    }

    pub(crate) fn ptr_eq(a: &Self, b: &Self) -> bool {
        a.ptr == b.ptr
    }

    pub fn terminate(&self) {
        if let Some(stack) = self.user_stack() {
            stack.syscall.exit.store(true, Ordering::Release);
            scheduler().unpark(self);
            scheduler().kick_remote_core(self.target_cpu());
            return;
        }
        self.finish_exit();
    }

    #[cold]
    pub(super) fn exit_user_context(&self, state: &mut State) {
        let stack = self.user_stack().expect("user return without a user stack");
        self.finish_exit();
        ActivePlatform::restore_fpu_state(EXIT_FPU_STATE.get().expect("missing user exit FPU state"));
        unsafe { ActivePlatform::restore_task_context(&stack.exit_context, state) };
    }

    pub(crate) fn finish_exit(&self) {
        let previous = self.sched_state.try_update(Ordering::AcqRel, Ordering::Acquire, |word| {
            let mut next = (word & !SCHED_STATE_MASK) | SchedState::Terminated as u8;
            if word & SCHED_STATE_MASK == SchedState::Blocked as u8 && word & SCHED_UPDATING != 0 {
                next |= SCHED_RETIRE_BLOCKED;
            }
            Some(next)
        });
        if let Ok(word) = previous
            && word & SCHED_STATE_MASK != SchedState::Terminated as u8
            && let Some(stack) = self.user_stack()
            && stack.process_exit.running.fetch_sub(1, Ordering::AcqRel) == 1
        {
            stack.last.store(true, Ordering::Release);
        }
        if previous.is_ok_and(|word| word & (SCHED_STATE_MASK | SCHED_UPDATING) == SchedState::Blocked as u8) {
            scheduler().unregister_task(self);
        }
    }

    pub(crate) fn strong_count(&self) -> usize {
        self.references.load(Ordering::Acquire)
    }

    pub(crate) fn try_update(&self) -> Option<TaskUpdate<'_>> {
        if !self.try_lock_update() {
            return None;
        }
        Some(TaskUpdate {
            task: ManuallyDrop::new(Self { ptr: self.ptr }),
            notify_cpu: None,
            owns_handle: false,
            _borrow: PhantomData,
        })
    }

    pub(crate) fn try_into_update(self) -> Result<TaskUpdate<'static>, Self> {
        if !self.try_lock_update() {
            return Err(self);
        }
        Ok(TaskUpdate {
            task: ManuallyDrop::new(self),
            notify_cpu: None,
            owns_handle: true,
            _borrow: PhantomData,
        })
    }

    fn try_lock_update(&self) -> bool {
        let mut word = self.sched_state.load(Ordering::Acquire);
        loop {
            if word & SCHED_UPDATING != 0 {
                return false;
            }
            match self.sched_state.compare_exchange(
                word,
                word | SCHED_UPDATING,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => word = actual,
            }
        }
    }
}

impl Clone for TaskHandle {
    fn clone(&self) -> Self {
        if self
            .references
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                if count != 0 && count < isize::MAX as usize {
                    Some(count + 1)
                } else {
                    None
                }
            })
            .is_err()
        {
            // TODO: FIXME
            panic!("handle overflow");
        }
        Self { ptr: self.ptr }
    }
}

impl Deref for TaskHandle {
    type Target = TaskRef;

    fn deref(&self) -> &TaskRef {
        unsafe { self.ptr.as_ref() }
    }
}

impl Drop for TaskHandle {
    #[cfg_attr(irq_check, irq::context)]
    fn drop(&mut self) {
        if self.references.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            unsafe { enqueue(self.ptr.cast()) };
        }
    }
}

#[cfg_attr(irq_check, irq::forbidden)]
unsafe fn reclaim_task(node: *mut ReclaimNode) {
    unsafe { drop(Box::from_raw(node.cast::<TaskRef>())) };
}

pub struct TaskUpdate<'a> {
    task: ManuallyDrop<TaskHandle>,
    notify_cpu: Option<u32>,
    owns_handle: bool,
    _borrow: PhantomData<&'a TaskHandle>,
}

impl Deref for TaskUpdate<'_> {
    type Target = TaskHandle;

    fn deref(&self) -> &TaskHandle {
        &self.task
    }
}

impl TaskUpdate<'_> {
    pub(crate) fn set_sched_state(&mut self, state: SchedState) -> bool {
        self.task
            .sched_state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |word| {
                if SchedState::from_u8(word & SCHED_STATE_MASK) == SchedState::Terminated {
                    None
                } else {
                    Some((word & !SCHED_STATE_MASK) | state as u8)
                }
            })
            .is_ok()
    }

    pub(crate) fn consume_permit(&mut self) -> bool {
        self.task
            .sched_state
            .fetch_and(!SCHED_PERMIT, Ordering::AcqRel)
            & SCHED_PERMIT
            != 0
    }

    pub(crate) fn set_target_cpu(&mut self, cpu: usize) {
        self.task.target_cpu.store(cpu, Ordering::Relaxed);
    }

    pub(crate) fn notify_after_update(&mut self, cpu: usize) {
        self.notify_cpu = Some(cpu as u32);
    }

    pub(crate) fn with_class_state<T: 'static, R>(&self, f: impl FnOnce(&T) -> R) -> R {
        let binding = unsafe { &*self.task.sched_binding.as_mut_ptr() };
        f(binding.class_state::<T>())
    }

    pub(crate) fn set_pending_sched_binding(
        &mut self,
        sched_binding: TaskSchedBinding,
    ) -> Result<(), TaskSchedBinding> {
        let pending = unsafe { &mut *self.task.pending_sched_binding.get() };
        if pending.is_some() {
            return Err(sched_binding);
        }

        *pending = Some(sched_binding);
        self.task
            .pending_sched_binding_present
            .store(true, Ordering::Release);
        Ok(())
    }

    pub(crate) fn take_pending_sched_binding(&mut self) -> Option<TaskSchedBinding> {
        if !self.has_pending_sched_binding() {
            return None;
        }

        let pending = unsafe { &mut *self.task.pending_sched_binding.get() };
        let binding = pending.take();
        self.task
            .pending_sched_binding_present
            .store(false, Ordering::Release);
        binding
    }

    pub(crate) fn replace_sched_binding(
        &mut self,
        sched_binding: TaskSchedBinding,
    ) -> TaskSchedBinding {
        let new_domain_id = sched_binding.domain_id();
        let mut active = self.task.sched_binding.write();
        let old = replace(&mut *active, sched_binding);
        self.task
            .active_domain_id
            .store(new_domain_id.0 as u32, Ordering::Release);
        old
    }
}

impl TaskUpdate<'_> {
    pub(crate) fn into_handle(mut self) -> TaskHandle {
        self.release_update();
        let this = mem::ManuallyDrop::new(self);
        if this.owns_handle {
            unsafe { read(&*this.task) }
        } else {
            TaskHandle::clone(&this.task)
        }
    }

    fn release_update(&mut self) {
        let mut word = self.task.sched_state.load(Ordering::Acquire);
        loop {
            if word & SCHED_STATE_MASK == SchedState::Blocked as u8 && word & SCHED_PERMIT != 0 {
                let runnable =
                    (word & !(SCHED_STATE_MASK | SCHED_PERMIT)) | SchedState::Runnable as u8;
                match self.task.sched_state.compare_exchange(
                    word,
                    runnable,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        scheduler().enqueue_woken_task(self);
                        word = self.task.sched_state.load(Ordering::Acquire);
                    }
                    Err(actual) => word = actual,
                }
                continue;
            }
            match self.task.sched_state.compare_exchange(
                word,
                word & !(SCHED_UPDATING | SCHED_RETIRE_BLOCKED),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if word & SCHED_RETIRE_BLOCKED != 0 {
                        scheduler().unregister_task(self);
                    }
                    break;
                }
                Err(actual) => word = actual,
            }
        }
        if let Some(cpu) = self.notify_cpu.take() {
            scheduler().kick_remote_core(cpu as usize);
        }
    }
}

impl Drop for TaskUpdate<'_> {
    fn drop(&mut self) {
        self.release_update();
        if self.owns_handle {
            unsafe { ManuallyDrop::drop(&mut self.task) };
        }
    }
}

#[derive(Debug)]
pub(crate) enum KernelStackFaultResolution {
    Grown,
    NotStack,
    Overflow,
    GrowthFailed(PageMapError),
}

pub(crate) extern "C" fn yield_terminated_task(_: usize) {
    loop {
        yield_now();
    }
}

#[cold]
pub(crate) fn deliver_user_exception(state: &mut State, record: ExceptionRecord, cause: u64, syndrome: u64) {
    let task = scheduler()
        .get_current_task(ActivePlatform::current_cpu_id())
        .expect("user exception without a running task");
    let TaskStack::User(stack) = &task.stack else {
        panic!("user exception in a kernel task: {record:?}");
    };
    assert_eq!(current_address_space_root(), stack.memory.address_space_root());
    if stack.syscall.exit.load(Ordering::Acquire) {
        return task.exit_user_context(state);
    }
    let mut fault = UserFault { record, cause, syndrome };
    if let Some(exceptions) = &stack.exceptions
        && let Some(mut exceptions) = exceptions.try_lock()
    {
        let index = exceptions.depth;
        if let Some(slot) = exceptions.slots.get_mut(index) {
            slot.state = *state;
            ActivePlatform::save_fpu_state(&mut slot.fpu);
            *state = exceptions.dispatch(&task, fault, stack.tls.thread_pointer);
            ActivePlatform::restore_fpu_state(EXIT_FPU_STATE.get().unwrap());
            return;
        }
        fault = exceptions.slots[0].fault;
    }
    stack.fault.call_once(|| fault);
    task.exit_user_context(state);
}

pub(crate) fn resolve_current_user_stack_fault(state: &mut State, fault_address: u64) -> Result<(), u32> {
    const MAX_PAGES_PER_FAULT: usize = 16;
    let task = scheduler()
        .get_current_task(ActivePlatform::current_cpu_id())
        .expect("user stack fault without a running task");
    let TaskStack::User(stack) = &task.stack else {
        panic!("user stack fault in a kernel task");
    };
    assert_eq!(current_address_space_root(), stack.memory.address_space_root());
    if stack.syscall.exit.load(Ordering::Acquire) {
        task.exit_user_context(state);
        return Ok(());
    }
    let page_size = base_page_size();
    let mut guard = task.guard_page.load(Ordering::Acquire);
    if (stack.bottom - page_size..stack.bottom).contains(&fault_address) {
        return Err(EXCEPTION_STACK_OVERFLOW);
    }
    if fault_address < stack.bottom || fault_address >= guard + page_size {
        return Err(EXCEPTION_ACCESS_VIOLATION);
    }
    let top = task.stack_start.load(Ordering::Relaxed);
    for _ in 0..MAX_PAGES_PER_FAULT {
        match unsafe { stack.memory.map_user_data(guard, page_size, true) } {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(_) => return Err(EXCEPTION_STACK_OVERFLOW),
        }
        task.stack_size.store(top - guard, Ordering::Release);
        task.guard_page.store(guard - page_size, Ordering::Release);
        if fault_address >= guard {
            break;
        }
        guard -= page_size;
    }
    Ok(())
}

pub(crate) fn resolve_current_kernel_stack_fault(fault_address: u64, stack_pointer: u64) -> KernelStackFaultResolution {
    let Some(task) =
        scheduler().get_current_task(ActivePlatform::current_cpu_id())
    else {
        return KernelStackFaultResolution::NotStack;
    };
    let page_size = base_page_size();
    let flags = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE;
    if let TaskStack::User(user) = &task.stack {
        let stack = &user.syscall_stack;
        let top = stack.top().as_u64();
        let reserved_start = top.saturating_sub(kernel_stack_max_bytes());
        let mut mapped = stack.mapped_start.load(Ordering::Acquire);
        if !(reserved_start..=top).contains(&stack_pointer)
            || !(reserved_start..mapped).contains(&fault_address)
        {
            return KernelStackFaultResolution::NotStack;
        }
        while fault_address < mapped {
            mapped -= page_size;
            if let Err(error) = unsafe { map_kernel_range(VirtAddr::new(mapped), page_size, flags, false) } {
                return KernelStackFaultResolution::GrowthFailed(error);
            }
            stack.mapped_start.store(mapped, Ordering::Release);
        }
        return KernelStackFaultResolution::Grown;
    }

    let stack_top = task.stack_start.load(Ordering::Acquire);
    let reserved_start = stack_top.saturating_sub(kernel_stack_max_bytes());
    if fault_address < reserved_start || fault_address >= stack_top {
        return KernelStackFaultResolution::NotStack;
    }

    while fault_address
        < task
            .guard_page
            .load(Ordering::Acquire)
            .saturating_add(page_size)
    {
        if task.guard_page.load(Ordering::Acquire) < reserved_start {
            return KernelStackFaultResolution::Overflow;
        }
        match task.grow_stack(flags) {
            Ok(true) => {}
            Ok(false) => return KernelStackFaultResolution::Overflow,
            Err(error) => return KernelStackFaultResolution::GrowthFailed(error),
        }
    }

    KernelStackFaultResolution::Grown
}

impl TaskRef {
    pub(crate) fn user_stack(&self) -> Option<&UserStack> {
        match &self.stack {
            TaskStack::User(stack) => Some(stack),
            TaskStack::Kernel(_) => None,
        }
    }

    pub(crate) fn user_thread(&self) -> Option<&Arc<UserThread>> {
        self.user_stack().map(|stack| &stack.thread)
    }

    pub(crate) fn user_tls(&self) -> Option<&UserTls> {
        self.user_stack().map(|stack| &stack.tls)
    }

    /// Get the current scheduling state
    #[inline(always)]
    pub fn sched_state(&self) -> SchedState {
        SchedState::from_u8(self.sched_state.load(Ordering::Acquire) & SCHED_STATE_MASK)
    }

    /// Get the target CPU for this task
    #[inline(always)]
    pub fn target_cpu(&self) -> usize {
        self.target_cpu.load(Ordering::Relaxed)
    }

    /// Check if task is terminated (convenience method)
    #[inline(always)]
    pub fn is_terminated(&self) -> bool {
        self.sched_state() == SchedState::Terminated
    }

    /// Deliver a wake permit (called by unpark)
    /// Returns the previous permit value
    #[inline(always)]
    pub fn grant_permit(&self) -> u8 {
        (self.sched_state.fetch_or(SCHED_PERMIT, Ordering::AcqRel) & SCHED_PERMIT != 0) as u8
    }

    /// Check if permit is available without consuming
    #[inline(always)]
    pub fn has_permit(&self) -> bool {
        self.sched_state.load(Ordering::Acquire) & SCHED_PERMIT != 0
    }

    /// Get the task ID
    #[inline(always)]
    pub fn task_id(&self) -> u64 {
        self.id.load(Ordering::Relaxed)
    }

    /// Set the task ID (should only be called once during task creation)
    #[inline(always)]
    pub fn set_task_id(&self, id: u64) {
        self.id.store(id, Ordering::Relaxed);
        if let Some(thread) = self.user_thread() {
            thread.id.store(id, Ordering::Release);
        }
    }

    #[inline(always)]
    pub fn domain_id(&self) -> DomainId {
        DomainId(self.active_domain_id.load(Ordering::Acquire) as u16)
    }

    #[inline(always)]
    pub fn is_kernel_mode(&self) -> bool {
        matches!(self.stack, TaskStack::Kernel(_))
    }

    #[inline(always)]
    pub(crate) fn has_pending_sched_binding(&self) -> bool {
        self.pending_sched_binding_present.load(Ordering::Acquire)
    }

    /// Attempt to grow the kernel stack by one page.
    ///
    /// Called from the page-fault handler without holding `inner` — safe
    /// because a task can only fault on the CPU it is currently running on,
    /// so there is no concurrent writer for `guard_page`.
    pub fn grow_stack(&self, flags: PageFlags) -> Result<bool, PageMapError> {
        let TaskStack::Kernel(kernel_stack) = &self.stack else {
            return Ok(false);
        };

        let gp = self.guard_page.load(Ordering::Acquire);
        if gp == 0 {
            return Ok(false);
        }

        let page_size = base_page_size();
        let next_guard = match gp.checked_sub(page_size) {
            Some(v) => v,
            None => return Ok(false),
        };

        unsafe {
            map_kernel_range(VirtAddr::new(gp), page_size, flags, false)?;
        }
        if let Some(stack) = kernel_stack.lock().as_ref() {
            stack.mapped_start.store(gp, Ordering::Release);
        }

        let stack_top = self.stack_start.load(Ordering::Acquire);
        if stack_top != 0 && gp < stack_top {
            self.stack_size.store(stack_top - gp, Ordering::Release);
        } else {
            self.stack_size.fetch_add(page_size, Ordering::AcqRel);
        }

        self.guard_page.store(next_guard, Ordering::Release);

        Ok(true)
    }

    /// Unmap the kernel stack backing this task.
    pub fn destroy(&self) {
        let TaskStack::Kernel(kernel_stack) = &self.stack else {
            return;
        };
        let stack_top = self.stack_start.swap(0, Ordering::AcqRel);
        if stack_top == 0 {
            return;
        }

        self.guard_page.store(0, Ordering::Release);
        self.stack_size.store(0, Ordering::Release);
        let stack = kernel_stack.lock().take();
        drop(stack);
    }
}

impl Drop for TaskRef {
    fn drop(&mut self) {
        self.destroy();
    }
}

/// Inner task data - accessed through RwLock
#[derive(Debug)]
pub struct Task {
    pub name: String,
    pub context: State,
    pub fpu_state: FpuState,
    pub kernel_tls: Option<KernelTls>,
    pub parent_pid: u64,

    // Accounting (can be accessed via inner lock or made atomic if needed)
}

impl Task {
    pub fn new_user_mode(
        entry_point: usize,
        context: usize,
        stack_reserve: u64,
        stack_commit: u64,
        program: &Program,
        name: String,
        parent_pid: u64,
    ) -> Result<TaskHandle, PageMapError> {
        let page_size = base_page_size();
        let stack_size = align_up_to_base_page(stack_commit.max(page_size)).ok_or(PageMapError::NoMemory)?;
        let reserve = align_up_to_base_page(stack_reserve).ok_or(PageMapError::NoMemory)?;
        if stack_size > reserve {
            return Err(PageMapError::TranslationFailed);
        }
        let range = program.tracker.reserve_auto(reserve.checked_add(page_size).ok_or(PageMapError::NoMemory)?)
            .map_err(|_| PageMapError::NoMemory)?;
        let bottom = range.start().as_u64() + page_size;
        let top = range.end().as_u64();
        let memory = &program.user_memory;
        let kernel_stack = allocate_kernel_stack(StackSize::Large)?;
        EXIT_FPU_STATE.call_once(FpuState::default);
        let exit_context =
            ActivePlatform::new_kernel_task_context(yield_terminated_task, 0, kernel_stack.top());
        let stack = MappedImage { range: Some(range), memory: memory.clone() };
        let tls = UserTls::new(program, bottom, top, stack, entry_point, context)?;
        let exceptions = if let Some(entry) = program.exception_dispatcher {
            let bytes = align_up_to_base_page(StackSize::Large.as_bytes()).ok_or(PageMapError::NoMemory)?;
            let stride = bytes + page_size;
            let range = program.tracker.reserve_auto(stride * EXCEPTION_DEPTH as u64)
                .map_err(|_| PageMapError::NoMemory)?;
            let top = range.end().as_u64();
            tls.storage.lock().as_mut().unwrap().exception_stack = Some(MappedImage {
                range: Some(range), memory: memory.clone(),
            });
            let mut slots = Vec::new();
            slots.try_reserve_exact(EXCEPTION_DEPTH).map_err(|_| PageMapError::NoMemory)?;
            for index in 0..EXCEPTION_DEPTH {
                let end = top - stride * index as u64;
                unsafe { memory.map_user_data(end - bytes, bytes, false)? };
                slots.push(ExceptionSlot {
                    id: 0,
                    state: ActivePlatform::new_user_task_context(entry as usize, 0, VirtAddr::new(end), tls.thread_pointer),
                    fpu: FpuState::default(),
                    stack: StackBounds::default(),
                    fault: UserFault::default(),
                });
            }
            Some(Box::try_new(Mutex::new(UserExceptions {
                entry, top, stride, slots, depth: 0, pending: None,
            })).map_err(|_| PageMapError::NoMemory)?)
        } else {
            None
        };
        let user_stack = Box::try_new(UserStack {
            handles: program.handle_table.clone(),
            syscall: SyscallContext {
                exit: AtomicBool::new(false),
                evict: AtomicBool::new(false),
                version: program.handle_table.version.clone(),
                transfer: UnsafeCell::new(None),
            },
            thread: Arc::try_new(UserThread {
                id: AtomicU64::new(0),
                exit_code: Once::new(),
                io_result: Mutex::new(BlockingIo::Idle),
                retired: AtomicBool::new(false),
                waiters: WaiterQueue::new(),
            })
            .map_err(|_| PageMapError::NoMemory)?,
            threads: Arc::downgrade(&program.threads),
            last: AtomicBool::new(false),
            memory: memory.clone(),
            bottom,
            syscall_stack: kernel_stack,
            tls,
            exceptions,
            exit_context,
            fault: Once::new(),
            process_exit: program.exited.clone(),
        })
        .map_err(|_| PageMapError::NoMemory)?;
        unsafe { memory.map_user_data(top - stack_size, stack_size, false)? };
        let (entry_point, context) = match program.tls_entry {
            Some(start) => (start, user_stack.tls.thread_pointer as usize + 0x60),
            None => (entry_point, context),
        };
        let state = ActivePlatform::new_user_task_context(
            entry_point, context, VirtAddr::new(top), user_stack.tls.thread_pointer,
        );
        Ok(Self::from_start(
            state,
            name,
            parent_pid,
            top,
            stack_size,
            TaskStack::User(user_stack),
            user_task_sched_binding(),
        ))
    }

    pub fn new_kernel_mode(
        entry_point: TaskEntry,
        context: usize,
        stack_size: StackSize,
        name: String,
        parent_pid: u64,
    ) -> TaskHandle {
        Self::new_kernel_mode_with_sched_binding(
            entry_point,
            context,
            stack_size,
            name,
            parent_pid,
            kernel_task_sched_binding(),
        )
    }

    pub(crate) fn new_kernel_mode_with_sched_binding(
        entry_point: TaskEntry,
        context: usize,
        stack_size: StackSize,
        name: String,
        parent_pid: u64,
        sched_binding: TaskSchedBinding,
    ) -> TaskHandle {
        let kernel_stack = allocate_kernel_stack(stack_size).unwrap_or_else(|error| {
            panic!(
                "Failed to allocate {:?} stack: {:?}; physical used={}, usable={}",
                stack_size,
                error,
                crate::memory::paging::frame_alloc::used_bytes(),
                crate::memory::paging::frame_alloc::total_usable_bytes(),
            );
        });
        let stack_top = kernel_stack.top();
        let state = ActivePlatform::new_kernel_task_context(entry_point, context, stack_top);
        Self::from_start(
            state,
            name,
            parent_pid,
            stack_top.as_u64(),
            stack_size.as_bytes(),
            TaskStack::Kernel(Mutex::new(Some(kernel_stack))),
            sched_binding,
        )
    }

    fn from_start(
        state: State,
        name: String,
        parent_pid: u64,
        stack_top: u64,
        stack_size: u64,
        stack: TaskStack,
        sched_binding: TaskSchedBinding,
    ) -> TaskHandle {
        let kernel_tls = ActivePlatform::new_kernel_tls();
        let tls_thread_pointer = kernel_tls
            .as_ref()
            .map_or(0, ActivePlatform::kernel_tls_thread_pointer);
        let inner_task = Task {
            name,
            context: state,
            fpu_state: FpuState::default(),
            kernel_tls,
            parent_pid,
        };
        let active_domain_id = sched_binding.domain_id();
        TaskHandle::new(TaskRef {
            reclaim: ReclaimNode::new(reclaim_task),
            references: AtomicUsize::new(1),
            id: AtomicU64::new(0),
            sched_state: AtomicU8::new(SchedState::Runnable as u8),
            target_cpu: AtomicUsize::new(ActivePlatform::current_cpu_id()),
            wait_next: WaitState::new(WAIT_QUEUE_NONE),
            block_on_state: Arc::new(BlockOnThreadState::new()),
            inner: RwLock::new(inner_task),
            stack,
            stack_start: AtomicU64::new(stack_top),
            guard_page: AtomicU64::new(initial_guard_page(stack_top, stack_size)),
            stack_size: AtomicU64::new(stack_size),
            tls_thread_pointer: AtomicU64::new(tls_thread_pointer),
            sched_binding: RwLock::new(sched_binding),
            active_domain_id: AtomicU32::new(active_domain_id.0 as u32),
            pending_sched_binding: UnsafeCell::new(None),
            pending_sched_binding_present: AtomicBool::new(false),
        })
    }

    /// # Safety
    /// `context` must point to a live, aligned interrupt state owned by the
    /// current scheduling operation.
    pub unsafe fn update_from_context(&mut self, context: *mut State) {
        self.context = unsafe { *context };
    }

    #[inline(always)]
    pub fn save_fpu_state(&mut self) {
        ActivePlatform::save_fpu_state(&mut self.fpu_state);
    }

    #[inline(always)]
    pub fn restore_fpu_state(&mut self) {
        ActivePlatform::restore_fpu_state(&self.fpu_state);
    }
}

fn initial_guard_page(stack_top: u64, stack_size: u64) -> u64 {
    if stack_top == 0 || stack_size == 0 {
        return 0;
    }
    let bottom = match stack_top.checked_sub(stack_size) {
        Some(v) => v,
        None => return 0,
    };
    match bottom.checked_sub(base_page_size()) {
        Some(v) => v,
        None => 0,
    }
}

const TASK_ID_INDEX_BITS: u64 = 32;
const TASK_ID_INDEX_MASK: u64 = (1u64 << TASK_ID_INDEX_BITS) - 1;
const TASK_ID_MAX_GENERATION: u64 = 1u64 << (64 - TASK_ID_INDEX_BITS);

pub use kernel_types::status::TaskError;

const TASK_SLOT_EMPTY: usize = 0;
const TASK_SLOT_RESERVED: usize = 1;
const TASK_SLOT_LIVE: usize = 2;
const TASK_SLOT_RETIRED: usize = 3;
const TASK_SLOT_REAPING: usize = 4;

struct TaskSlot {
    generation: AtomicU64,
    readers: AtomicUsize,
    retired_next: AtomicUsize,
    ptr: AtomicPtr<TaskRef>,
    state: AtomicUsize,
}

pub(crate) struct TaskTable {
    slots: Box<[TaskSlot]>,
    free_hint: AtomicUsize,
    retired_head: AtomicUsize,
    reap_lock: Mutex<()>,
}

impl TaskSlot {
    #[inline(always)]
    fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            readers: AtomicUsize::new(0),
            retired_next: AtomicUsize::new(0),
            ptr: AtomicPtr::new(null_mut()),
            state: AtomicUsize::new(TASK_SLOT_EMPTY),
        }
    }
}

impl TaskTable {
    pub(crate) fn new(initial_slots: usize) -> Self {
        if initial_slots == 0 || initial_slots as u64 > TASK_ID_INDEX_MASK {
            panic!("bad fixed task table capacity");
        }

        let slot_count = initial_slots
            .checked_add(1)
            .expect("fixed task table capacity overflow");
        let mut slots = Vec::with_capacity(slot_count);

        for _ in 0..slot_count {
            slots.push(TaskSlot::new());
        }

        Self {
            slots: slots.into_boxed_slice(),
            free_hint: AtomicUsize::new(0),
            retired_head: AtomicUsize::new(0),
            reap_lock: Mutex::new(()),
        }
    }

    #[inline(always)]
    fn readable_state(state: usize) -> bool {
        state == TASK_SLOT_LIVE
    }

    #[inline(always)]
    fn make_id(idx: usize, generation: u64) -> u64 {
        if idx == 0 || idx as u64 > TASK_ID_INDEX_MASK {
            panic!("task id index overflow");
        }
        if generation >= TASK_ID_MAX_GENERATION {
            panic!("task id generation overflow");
        }

        (generation << TASK_ID_INDEX_BITS) | idx as u64
    }

    #[inline(always)]
    fn decode_id(id: u64) -> Option<(usize, u64)> {
        let idx = (id & TASK_ID_INDEX_MASK) as usize;
        let generation = id >> TASK_ID_INDEX_BITS;

        if idx == 0 {
            return None;
        }

        Some((idx, generation))
    }

    #[inline(always)]
    fn slot(&self, idx: usize) -> Option<&TaskSlot> {
        if idx == 0 {
            return None;
        }

        self.slots.get(idx)
    }

    #[inline(always)]
    fn try_insert_at(&self, idx: usize, task: &TaskHandle) -> Option<u64> {
        let slot = self.slot(idx)?;
        if slot
            .state
            .compare_exchange(
                TASK_SLOT_EMPTY,
                TASK_SLOT_RESERVED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return None;
        }

        let generation = slot.generation.load(Ordering::Acquire);
        let id = Self::make_id(idx, generation);
        task.set_task_id(id);

        let retained = task.clone();
        let raw = retained.ptr.as_ptr();
        forget(retained);
        slot.retired_next.store(0, Ordering::Release);
        slot.ptr.store(raw, Ordering::Release);
        slot.state.store(TASK_SLOT_LIVE, Ordering::Release);
        Some(id)
    }

    pub(crate) fn insert(&self, task: &TaskHandle) -> Option<u64> {
        let hinted = self.free_hint.swap(0, Ordering::AcqRel);

        if hinted != 0 && hinted < self.slots.len() {
            if let Some(id) = self.try_insert_at(hinted, task) {
                return Some(id);
            }
        }

        for idx in 1..self.slots.len() {
            if let Some(id) = self.try_insert_at(idx, task) {
                return Some(id);
            }
        }

        None
    }

    #[inline(always)]
    pub(crate) fn get(&self, id: u64) -> Option<TaskHandle> {
        let (idx, generation) = Self::decode_id(id)?;
        let slot = self.slot(idx)?;

        let state = slot.state.load(Ordering::SeqCst);
        if !Self::readable_state(state) {
            return None;
        }

        if slot.generation.load(Ordering::Acquire) != generation {
            return None;
        }

        slot.readers.fetch_add(1, Ordering::SeqCst);

        let state = slot.state.load(Ordering::SeqCst);
        if !Self::readable_state(state) || slot.generation.load(Ordering::Acquire) != generation {
            slot.readers.fetch_sub(1, Ordering::SeqCst);
            return None;
        }

        let p = slot.ptr.load(Ordering::Acquire);
        if p.is_null() {
            slot.readers.fetch_sub(1, Ordering::SeqCst);
            return None;
        }

        let table_ref = ManuallyDrop::new(TaskHandle {
            ptr: unsafe { NonNull::new_unchecked(p) },
        });
        let task = TaskHandle::clone(&table_ref);
        slot.readers.fetch_sub(1, Ordering::SeqCst);
        Some(task)
    }

    #[inline(always)]
    fn push_retired_idx(&self, idx: usize) -> bool {
        let Some(slot) = self.slot(idx) else {
            return false;
        };

        let mut head = self.retired_head.load(Ordering::Acquire);
        loop {
            slot.retired_next.store(head, Ordering::Relaxed);
            match self.retired_head.compare_exchange_weak(
                head,
                idx,
                Ordering::Release,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(new_head) => head = new_head,
            }
        }
    }

    #[inline(always)]
    pub(crate) fn retire(&self, id: u64, task: &TaskHandle) -> bool {
        let Some((idx, generation)) = Self::decode_id(id) else {
            return false;
        };

        let Some(slot) = self.slot(idx) else {
            return false;
        };

        if slot.generation.load(Ordering::Acquire) != generation {
            return false;
        }

        let expected = task.ptr.as_ptr();
        if slot.ptr.load(Ordering::Acquire) != expected {
            return false;
        }

        if slot
            .state
            .compare_exchange(
                TASK_SLOT_LIVE,
                TASK_SLOT_RETIRED,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
        {
            return false;
        }

        if !self.push_retired_idx(idx) {
            panic!("failed to enqueue retired task slot");
        }

        true
    }

    fn reap_one_retired_idx(&self, idx: usize) -> Option<*mut TaskRef> {
        let Some(slot) = self.slot(idx) else {
            return None;
        };

        if slot.state.load(Ordering::SeqCst) != TASK_SLOT_RETIRED {
            return None;
        }

        if slot.readers.load(Ordering::SeqCst) != 0 {
            if !self.push_retired_idx(idx) {
                panic!("failed to requeue retired task slot");
            }
            return None;
        }

        if slot
            .state
            .compare_exchange(
                TASK_SLOT_RETIRED,
                TASK_SLOT_REAPING,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_err()
        {
            return None;
        }

        if slot.readers.load(Ordering::SeqCst) != 0 {
            slot.state.store(TASK_SLOT_RETIRED, Ordering::SeqCst);
            if !self.push_retired_idx(idx) {
                panic!("failed to requeue retired task slot");
            }
            return None;
        }

        let p = slot.ptr.swap(null_mut(), Ordering::AcqRel);

        if slot
            .generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |g| {
                let next = g.checked_add(1)?;
                if next >= TASK_ID_MAX_GENERATION {
                    None
                } else {
                    Some(next)
                }
            })
            .is_err()
        {
            panic!("task slot generation exhausted");
        }

        slot.retired_next.store(0, Ordering::Release);
        slot.state.store(TASK_SLOT_EMPTY, Ordering::Release);
        self.free_hint.store(idx, Ordering::Release);

        if p.is_null() { None } else { Some(p) }
    }

    pub(crate) fn has_retired(&self) -> bool {
        self.retired_head.load(Ordering::Acquire) != 0
    }

    pub(crate) fn reap_retired(&self) {
        if current_is_in_interrupt() {
            return;
        }

        let Some(_guard) = self.reap_lock.try_lock() else {
            return;
        };

        let mut curr = self.retired_head.swap(0, Ordering::AcqRel);
        let mut checked = 0usize;

        while curr != 0 {
            checked += 1;

            let idx = curr;
            let next = match self.slot(curr) {
                Some(slot) => slot.retired_next.swap(0, Ordering::AcqRel),
                None => 0,
            };

            if let Some(p) = self.reap_one_retired_idx(idx) {
                let task = TaskHandle { ptr: unsafe { NonNull::new_unchecked(p) } };
                if let TaskStack::User(stack) = &task.stack {
                    drop(unsafe { (*stack.syscall.transfer.get()).take() });
                    stack.tls.storage.lock().take();
                    let pid = task.inner.read().parent_pid;
                    let path = resource_path(pid, "Threads", task.task_id());
                    if let Ok(object) = OBJECT_MANAGER.open_kernel(path) {
                        let _ = OBJECT_MANAGER.unlink_object(&object);
                    }
                    let exit = if let Some(fault) = stack.fault.get() {
                        let status = stack.process_exit.fault.call_once(|| ProcessExitStatus {
                            code: fault.record.code, reason: ExitReason::Fault,
                        });
                        println!(
                            "Fatal user fault: pid={} tid={} code={:#x} ip={:#x} address={:x?} cause={:#x} syndrome={:#x}",
                            pid, task.task_id(), fault.record.code, fault.record.instruction,
                            (fault.record.parameter_count >= 2).then_some(fault.record.parameters[1]),
                            fault.cause, fault.syndrome,
                        );
                        Some(*status)
                    } else if stack.last.load(Ordering::Acquire) {
                        Some(match stack.thread.exit_code.get() {
                            Some(&code) => ProcessExitStatus { code, reason: ExitReason::Exited },
                            None => ProcessExitStatus { code: 0, reason: ExitReason::Terminated },
                        })
                    } else {
                        None
                    };
                    if let Some(threads) = stack.threads.upgrade() {
                        let mut threads = threads.lock();
                        if let Some(index) = threads.iter().position(|thread| TaskHandle::ptr_eq(thread, &task)) {
                            threads.swap_remove(index);
                        }
                    }
                    stack.thread.retired.store(true, Ordering::Release);
                    stack.thread.waiters.notify_all();
                    if let Some(status) = exit
                        && !stack.process_exit.requested.swap(true, Ordering::AcqRel)
                    {
                        drop(PROGRAM_MANAGER.kill_program(pid, status));
                    }
                }
            }

            curr = next;

            if checked > self.slots.len() {
                panic!("retired task slot list cycle detected");
            }
        }
    }
}
