use bitflags::bitflags;
use core::fmt;
use core::fmt::{Formatter, Result};
use core::slice::Iter;
use core::sync::atomic::Ordering;
use crate::arch::unwind::{PeUnwindModule, unwind_next};
use crate::executable::program::PROGRAM_MANAGER;
use crate::memory::paging::address_space::current_address_space_root;
use crate::memory::paging::layout::kernel_space_base;
use crate::platform::{ActivePlatform, CpuPlatform, UnwindPlatform};
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::state::State;
use crate::scheduling::task::TaskRef;
use crate::util::boot_info;
use kernel_types::arch::VirtAddr;
use pe_unwind::control_pc;
use user_types::exception::{ExceptionContext, UnwindCursor};

pub const MAX_BACKTRACE_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BacktraceFrame {
    ip: VirtAddr,
}

impl BacktraceFrame {
    pub const fn instruction_pointer(self) -> VirtAddr {
        self.ip
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct BacktraceStatus: u16 {
        const TRUNCATED = 1 << 0;
        const NO_UNWIND_INFO = 1 << 1;
        const BAD_STACK_READ = 1 << 2;
        const BAD_UNWIND_INFO = 1 << 3;
        const UNSUPPORTED_OPERATION = 1 << 4;
        const LEAF_FALLBACK = 1 << 5;
        const PE_UNWIND = 1 << 6;
        const UNKNOWN_FRAME = 1 << 7;
        const STACK_BOUNDS_MISSING = 1 << 8;
        const MODULE_LOOKUP_UNAVAILABLE = 1 << 9;
    }
}

#[derive(Clone, Copy, Debug)]
pub struct StackBounds {
    pub low: VirtAddr,
    pub high: VirtAddr,
}

pub struct UnwindStep {
    pub pc: Option<VirtAddr>,
    pub status: BacktraceStatus,
}

#[derive(Clone, Copy)]
pub struct Backtrace {
    frames: [BacktraceFrame; MAX_BACKTRACE_DEPTH],
    depth: u8,
    status: BacktraceStatus,
    stack_bounds: Option<StackBounds>,
}

impl fmt::Debug for Backtrace {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> Result {
        formatter
            .debug_struct("Backtrace")
            .field("frames", &self.frames())
            .field("depth", &self.depth)
            .field("status", &self.status)
            .field("stack_bounds", &self.stack_bounds)
            .finish()
    }
}

impl Backtrace {
    pub fn capture() -> Self {
        let task = scheduler().get_current_task(ActivePlatform::current_cpu_id());
        Self::capture_with_task(task.as_deref())
    }

    pub fn capture_with_task(task: Option<&TaskRef>) -> Self {
        let start = <ActivePlatform as UnwindPlatform>::begin_current_unwind();
        Self::from_start(start, task, MAX_BACKTRACE_DEPTH)
    }

    pub fn from_state(state: &State, task: Option<&TaskRef>) -> Self {
        Self::from_state_limited(state, task, MAX_BACKTRACE_DEPTH)
    }

    pub fn from_state_limited(state: &State, task: Option<&TaskRef>, max_depth: usize) -> Self {
        let start = <ActivePlatform as UnwindPlatform>::begin_unwind(state);
        Self::from_start(start, task, max_depth)
    }

    fn from_start(
        start: ExceptionContext,
        task: Option<&TaskRef>,
        max_depth: usize,
    ) -> Self {
        let stack_bounds = task.and_then(|task| stack_bounds_for_task(task, start.sp()));

        let mut trace = Self {
            frames: [BacktraceFrame::default(); MAX_BACKTRACE_DEPTH],
            depth: 0,
            status: BacktraceStatus::empty(),
            stack_bounds,
        };

        let max_depth = max_depth.clamp(1, MAX_BACKTRACE_DEPTH);
        let mut cursor = UnwindCursor { context: start, return_address: 0, reserved: 0 };
        trace.push(VirtAddr::new(cursor.context.pc()));

        let Some(bounds) = stack_bounds else {
            trace.status |= BacktraceStatus::STACK_BOUNDS_MISSING;
            return trace;
        };

        let kernel_module = PeUnwindModule::kernel();

        let boot = boot_info();

        let kernel_start = boot.kernel_image_base;
        let kernel_end = kernel_start
            .checked_add(boot.kernel_image_size)
            .unwrap_or(kernel_start);

        while trace.frames().len() < max_depth {
            let pc = cursor.context.pc();
            if cursor.return_address != 0
                && pc == <ActivePlatform as UnwindPlatform>::TASK_RETURN_TRAMPOLINE as *const () as u64
            {
                break;
            }
            let current_address = control_pc(pc, cursor.return_address != 0);

            let step = if current_address >= kernel_start && current_address < kernel_end {
                unwind_next(&mut cursor, kernel_module, bounds)
            } else {
                let pid = if current_address >= kernel_space_base().as_u64() {
                    0
                } else {
                    task.and_then(|task| task.inner.try_read().map(|inner| inner.parent_pid))
                        .unwrap_or(0)
                };

                let result = PROGRAM_MANAGER.try_with(pid, |program| {
                    let program = program.ok_or(BacktraceStatus::UNKNOWN_FRAME)?;
                    if pid != 0 {
                        if program.address_space_root != current_address_space_root() {
                            return Err(BacktraceStatus::MODULE_LOOKUP_UNAVAILABLE);
                        }
                        if let Some(pe) = program.pe_info.as_ref()
                            && current_address.checked_sub(pe.loaded_image_base.as_u64())
                                .is_some_and(|rva| rva < u64::from(pe.size_of_image))
                        {
                            return Ok(unwind_next(
                                &mut cursor,
                                unsafe { PeUnwindModule::from_image(pe) },
                                bounds,
                            ));
                        }
                    }
                    let modules = program
                        .modules
                        .try_read()
                        .ok_or(BacktraceStatus::MODULE_LOOKUP_UNAVAILABLE)?;
                    for module in modules.iter() {
                        let module = module
                            .try_read()
                            .ok_or(BacktraceStatus::MODULE_LOOKUP_UNAVAILABLE)?;
                        let start = module.image_base.as_u64();
                        let Some(end) = start.checked_add(module.image_size) else {
                            continue;
                        };
                        if current_address >= start && current_address < end {
                            return Ok(unwind_next(
                                &mut cursor,
                                module.pe_info.as_ref().and_then(|pe| unsafe { PeUnwindModule::from_image(pe) }),
                                bounds,
                            ));
                        }
                    }
                    Err(BacktraceStatus::UNKNOWN_FRAME)
                });
                match result.unwrap_or(Err(BacktraceStatus::MODULE_LOOKUP_UNAVAILABLE)) {
                    Ok(step) => step,
                    Err(status) => {
                        trace.status |= status;
                        unwind_next(&mut cursor, None, bounds)
                    }
                }
            };

            trace.status |= step.status;

            let Some(pc) = step.pc else {
                break;
            };

            trace.push(pc);

            if step.status.intersects(
                BacktraceStatus::BAD_STACK_READ
                    | BacktraceStatus::BAD_UNWIND_INFO
                    | BacktraceStatus::UNSUPPORTED_OPERATION,
            ) {
                break;
            }
        }

        if trace.frames().len() == max_depth {
            trace.status |= BacktraceStatus::TRUNCATED;
        }

        trace
    }

    pub fn frames(&self) -> &[BacktraceFrame] {
        &self.frames[..self.depth as usize]
    }

    pub fn iter(&self) -> Iter<'_, BacktraceFrame> {
        self.frames().iter()
    }

    pub const fn status(&self) -> BacktraceStatus {
        self.status
    }

    pub const fn stack_bounds(&self) -> Option<StackBounds> {
        self.stack_bounds
    }

    fn push(&mut self, ip: VirtAddr) {
        if self.depth as usize == MAX_BACKTRACE_DEPTH {
            self.status |= BacktraceStatus::TRUNCATED;
            return;
        }

        self.frames[self.depth as usize] = BacktraceFrame { ip };
        self.depth += 1;
    }
}

impl<'a> IntoIterator for &'a Backtrace {
    type Item = &'a BacktraceFrame;
    type IntoIter = Iter<'a, BacktraceFrame>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

fn stack_bounds_for_task(task: &TaskRef, sp: u64) -> Option<StackBounds> {
    if let Some(user) = task.user_stack() {
        let low = user.syscall_stack.mapped_start.load(Ordering::Acquire);
        let high = user.syscall_stack.top();
        if (low..=high.as_u64()).contains(&sp) {
            return Some(StackBounds { low: VirtAddr::new(low), high });
        }
        if user.memory.address_space_root() != current_address_space_root() {
            return None;
        }
    }
    let high = task.stack_start.load(Ordering::Acquire);
    let size = task.stack_size.load(Ordering::Acquire);
    let low = high.checked_sub(size)?;

    (size != 0 && (low..=high).contains(&sp)).then_some(StackBounds {
        low: VirtAddr::new(low),
        high: VirtAddr::new(high),
    })
}
