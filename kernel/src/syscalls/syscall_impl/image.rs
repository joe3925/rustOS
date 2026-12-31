use super::{NO_MEMORY, UserWire, checked_handle, current_process, pin_user_buffer, write_wire};
use crate::executable::pe_loadable::executable_address;
use crate::object_manager::manager::{Object, ObjectPayload};
use alloc::sync::Arc;
use kernel_types::memory::PeInfo;
use user_types::exception::ImageInfo;
use user_types::object::ObjectRights;
use user_types::status::{CommonErr, ProgErr, SyscallError};

unsafe impl UserWire for ImageInfo {}

pub(crate) fn sys_image_acquire(pc: u64, out: *mut ImageInfo) -> Result<u64, SyscallError> {
    let (_, caller) = current_process()?;
    let program = caller.read();
    if program.terminating {
        return Err(SyscallError::Common(CommonErr::Closed, 0));
    }

    let image = |pe: &PeInfo| {
        executable_address(pe, pc).then_some(ImageInfo {
            base: pe.loaded_image_base.as_u64(),
            size: u64::from(pe.size_of_image),
            exception_rva: pe.exception_rva,
            exception_size: pe.exception_size,
        })
    };
    let info = program.pe_info.as_ref().and_then(image)
        .or_else(|| {
            program.modules.read().iter().find_map(|module| {
                module.read().pe_info.as_ref().and_then(image)
            })
        })
        .ok_or(SyscallError::Program(ProgErr::NotFound, 0))?;

    let output = pin_user_buffer(&mut program.user_memory.lock(), out, 1, true)?;
    let lease = program.user_memory.lock().pin(pc, 1, false)?;
    let lease = Arc::try_new(lease).map_err(|_| NO_MEMORY)?;
    write_wire(&output, &info)?;
    checked_handle(program.create_user_handle(
        Object::new(ObjectPayload::Generic(lease)),
        ObjectRights::OBSERVE,
    ))
}
