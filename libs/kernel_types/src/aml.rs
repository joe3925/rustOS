use acpi::Handle;
use acpi::aml::AmlError;
use alloc::vec::Vec;
use spin::Mutex;

#[derive(Default)]
pub struct AmlMutexes {
    entries: Mutex<Vec<AmlMutex>>,
}

struct AmlMutex {
    owner: Option<u64>,
    depth: u32,
}

impl AmlMutexes {
    pub fn create(&self) -> Handle {
        let mut entries = self.entries.lock();
        let handle = u32::try_from(entries.len() + 1).expect("AML mutex handles exhausted");
        entries.push(AmlMutex { owner: None, depth: 0 });
        Handle(handle)
    }

    pub fn acquire(
        &self,
        handle: Handle,
        timeout: u16,
        task: Option<u64>,
        nanos: impl Fn() -> u64,
        yield_now: impl Fn(),
    ) -> Result<(), AmlError> {
        let task = task.ok_or_else(|| AmlError::HostError("AML requires a preemptible task".into()))?;
        let start = (timeout != 0 && timeout != u16::MAX).then(&nanos);
        loop {
            {
                let mut entries = self.entries.lock();
                let mutex = entries.get_mut(handle.0.wrapping_sub(1) as usize)
                    .ok_or_else(|| AmlError::HostError("Invalid AML mutex handle".into()))?;
                if mutex.owner.is_none_or(|id| id == task) {
                    mutex.depth = mutex.depth.checked_add(1)
                        .ok_or_else(|| AmlError::HostError("AML recursion limit exceeded".into()))?;
                    mutex.owner = Some(task);
                    return Ok(());
                }
            }
            if timeout == 0 || start.is_some_and(|start| {
                nanos().saturating_sub(start) >= u64::from(timeout) * 1_000_000
            }) {
                return Err(AmlError::MutexAcquireTimeout);
            }
            yield_now();
        }
    }

    pub fn release(&self, handle: Handle, task: Option<u64>) {
        let task = task.expect("AML requires a preemptible task");
        let mut entries = self.entries.lock();
        let mutex = entries.get_mut(handle.0.wrapping_sub(1) as usize).expect("Invalid AML mutex handle");
        assert_eq!(mutex.owner, Some(task), "AML mutex release by a non-owner");
        mutex.depth -= 1;
        if mutex.depth == 0 {
            mutex.owner = None;
        }
    }
}
