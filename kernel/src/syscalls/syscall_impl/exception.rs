use super::{INVALID_POINTER, UserWire, pin_user_buffer, read_wire, write_wire};
use crate::arch::exception_handlers::{capture_context, restore_context};
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::state::FpuState;
use crate::scheduling::task::{UserExceptions, UserFault, UserStack};
use core::sync::atomic::Ordering;
use spin::MutexGuard;
#[cfg(target_arch = "aarch64")]
use user_types::exception::EXCEPTION_ARCH_ARM64;
#[cfg(target_arch = "x86_64")]
use user_types::exception::EXCEPTION_ARCH_X64;
use user_types::exception::{
    CONTEXT_FULL, EXCEPTION_CURRENT, EXCEPTION_NONCONTINUABLE, EXCEPTION_SOFTWARE, EXCEPTION_VERSION,
    ExceptionContext, ExceptionFrame, ExceptionRecord,
};
use user_types::status::{CommonErr, ExceptionErr, SyscallError};

unsafe impl UserWire for ExceptionRecord {}
unsafe impl UserWire for ExceptionContext {}
unsafe impl UserWire for ExceptionFrame {}

const INACTIVE: SyscallError = SyscallError::Exception(ExceptionErr::Inactive, 0);
const INVALID_CONTEXT: SyscallError = SyscallError::Exception(ExceptionErr::InvalidContext, 0);

fn active(stack: &UserStack, id: Option<u64>) -> Result<MutexGuard<'_, UserExceptions>, SyscallError> {
    let slots = stack.exceptions.as_ref().ok_or(INACTIVE)?.lock();
    if slots.depth == 0 || id.is_some_and(|id| slots.slots[slots.depth - 1].id != id) {
        return Err(INACTIVE);
    }
    Ok(slots)
}

fn read_context(stack: &UserStack, input: *const ExceptionContext) -> Result<ExceptionContext, SyscallError> {
    let context = read_wire(&stack.memory, input)?;
    if context.version != EXCEPTION_VERSION {
        return Err(SyscallError::Exception(ExceptionErr::UnsupportedVersion, context.version));
    }
    #[cfg(target_arch = "x86_64")]
    let arch = EXCEPTION_ARCH_X64;
    #[cfg(target_arch = "aarch64")]
    let arch = EXCEPTION_ARCH_ARM64;
    if context.size as usize != size_of::<ExceptionContext>()
        || context.architecture != arch || context.groups != CONTEXT_FULL
    {
        return Err(INVALID_CONTEXT);
    }
    Ok(context)
}

pub(crate) fn sys_exception_continue(
    stack: &UserStack,
    saved_fpu: Option<&mut FpuState>,
    id: u64,
    input: *const ExceptionContext,
) -> Result<u64, SyscallError> {
    let saved_fpu = saved_fpu.ok_or(INVALID_CONTEXT)?;
    let context = read_context(stack, input)?;
    let mut slots = active(stack, Some(id))?;
    let index = slots.depth - 1;
    let slot = &mut slots.slots[index];
    if !slot.fault.record.is_continuable() {
        return Err(SyscallError::Exception(ExceptionErr::Noncontinuable, slot.fault.record.code));
    }
    if !restore_context(&context, &mut slot.state, &mut slot.fpu, stack.tls.thread_pointer) {
        return Err(INVALID_CONTEXT);
    }
    saved_fpu.clone_from(&slot.fpu);
    slots.pending = Some(slot.state);
    slots.depth = index;
    Ok(0)
}

pub(crate) fn sys_exception_unhandled(stack: &UserStack, id: u64) -> Result<u64, SyscallError> {
    let slots = active(stack, Some(id))?;
    stack.fault.call_once(|| slots.slots[0].fault);
    stack.syscall.exit.store(true, Ordering::Release);
    Ok(0)
}

pub(crate) fn sys_exception_raise(
    stack: &UserStack,
    saved_fpu: Option<&mut FpuState>,
    record: *const ExceptionRecord,
    input: *const ExceptionContext,
) -> Result<u64, SyscallError> {
    let exceptions = stack.exceptions.as_ref().ok_or(SyscallError::Common(CommonErr::Unavailable, 0))?;
    let mut record = read_wire(&stack.memory, record)?;
    if record.flags & !EXCEPTION_NONCONTINUABLE != 0 || record.reserved != 0
        || record.parameter_count as usize > record.parameters.len()
    {
        return Err(SyscallError::Exception(ExceptionErr::InvalidRecord, 0));
    }
    let context = read_context(stack, input)?;
    record.instruction = context.pc();
    record.flags |= EXCEPTION_SOFTWARE;
    record.parameters[record.parameter_count as usize..].fill(0);

    let task = scheduler().get_local_current_task().ok_or(INACTIVE)?;
    let mut slots = exceptions.lock();
    let index = slots.depth;
    let slot = slots.slots.get_mut(index).ok_or(SyscallError::Common(CommonErr::ResourceExhausted, 0))?;
    let saved_fpu = saved_fpu.ok_or(INVALID_CONTEXT)?;
    slot.fpu.clone_from(saved_fpu);
    if !restore_context(&context, &mut slot.state, &mut slot.fpu, stack.tls.thread_pointer) {
        return Err(INVALID_CONTEXT);
    }
    let fault = UserFault { record, cause: 0, syndrome: 0 };
    let state = slots.dispatch(&task, fault, stack.tls.thread_pointer);
    *saved_fpu = FpuState::default();
    slots.pending = Some(state);
    Ok(0)
}

pub(crate) fn sys_exception_read(
    stack: &UserStack,
    id: u64,
    output: *mut ExceptionFrame,
    capacity: usize,
) -> Result<u64, SyscallError> {
    let size = size_of::<ExceptionFrame>() as u32;
    if capacity < size as usize {
        return Err(SyscallError::Common(CommonErr::BufferTooSmall, size));
    }
    let frame = {
        let slots = active(stack, (id != EXCEPTION_CURRENT).then_some(id))?;
        let index = slots.depth - 1;
        let slot = &slots.slots[index];
        ExceptionFrame {
            version: EXCEPTION_VERSION,
            size,
            id: slot.id,
            parent_id: if index == 0 { 0 } else { slots.slots[index - 1].id },
            record: slot.fault.record,
            cause: slot.fault.cause,
            syndrome: slot.fault.syndrome,
            stack: slot.stack,
            context: capture_context(&slot.state, &slot.fpu),
        }
    };
    if output.is_null() {
        return Err(INVALID_POINTER);
    }
    let pin = pin_user_buffer(&mut stack.memory.lock(), output, 1, true)?;
    write_wire(&pin, &frame)?;
    Ok(0)
}
