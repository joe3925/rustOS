use alloc::string::String;
use core::hint;

pub type ThreadEntry = extern "C" fn(usize);

/// Static platform binding used by the sync primitives.
///
/// The primitives are generic over this trait and never store `dyn Platform`,
/// so platform calls are monomorphized by the compiler.
pub trait Platform: Sized + 'static {
    type Task: Clone + Send + Sync + 'static;

    fn current_task() -> Option<Self::Task>;
    fn task_id(task: &Self::Task) -> u64;
    fn same_task(a: &Self::Task, b: &Self::Task) -> bool;

    fn current_cpu_id() -> usize {
        0
    }

    fn processor_count() -> usize {
        1
    }

    fn mark_waiting(task: &Self::Task, wait_queue_id: u64) -> bool;
    fn clear_waiting(task: &Self::Task, wait_queue_id: u64) -> bool;
    fn is_waiting(task: &Self::Task, wait_queue_id: u64) -> bool;

    fn unpark(task: &Self::Task);
    #[cfg_attr(irq_check, irq::forbidden)]
    fn park_current();

    fn interrupts_enabled() -> bool;
    fn disable_interrupts();
    fn enable_interrupts();

    fn spawn_thread(name: String, entry: ThreadEntry, context: usize, cpu: usize);

    #[inline]
    fn prepare_blocking_worker() {}

    #[inline]
    fn spin_loop() {
        hint::spin_loop();
    }
}
