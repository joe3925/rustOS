use super::program::Program;
use crate::platform::{ActivePlatform, PagingPlatform};
use crate::arch::tls::USER_TLS_ENTRY_BYTES;
use core::ptr::copy_nonoverlapping;
use kernel_types::arch::{PageFlags, VirtAddr};
use kernel_types::status::PageMapError;

unsafe extern "C" {
    static user_tls_entry: [u8; USER_TLS_ENTRY_BYTES];
}

pub(super) fn map(program: &Program) -> Result<Option<usize>, PageMapError> {
    let mut callbacks = program.tls_templates.iter().flatten().flat_map(|template| {
        template
            .callbacks
            .iter()
            .map(move |&callback| [template.image_base.as_u64(), callback])
    });
    let count = callbacks.clone().count();
    if count == 0 {
        return Ok(None);
    }
    let len = count
        .checked_add(1)
        .and_then(|n| n.checked_mul(size_of::<[u64; 2]>()))
        .and_then(|n| n.checked_add(USER_TLS_ENTRY_BYTES))
        .ok_or(PageMapError::NoMemory)?;
    let range = program
        .tracker
        .reserve_auto(len as u64)
        .map_err(|_| PageMapError::NoMemory)?;
    let mut memory = program.user_memory.lock();
    unsafe {
        memory.map_range(
            range.start(),
            range.size(),
            PageFlags::PRESENT | PageFlags::USER_ACCESSIBLE,
        )?;
    }
    let entry = range.into_allocated_range();
    unsafe {
        memory
            .access_bytes(entry, len, false, true, |dst, offset, bytes| {
                let start = if offset == 0 {
                    copy_nonoverlapping(user_tls_entry.as_ptr(), dst, USER_TLS_ENTRY_BYTES);
                    USER_TLS_ENTRY_BYTES
                } else {
                    0
                };
                let records = dst.add(start).cast::<[u64; 2]>();
                for index in 0..(bytes - start) / size_of::<[u64; 2]>() {
                    records.add(index).write(callbacks.next().unwrap_or([0, 0]));
                }
                ActivePlatform::clean_executable_mapping_write(VirtAddr::new(dst as u64), bytes);
            })
            .map_err(|_| PageMapError::TranslationFailed)?;
    }
    ActivePlatform::finish_executable_mapping_writes();
    Ok(Some(entry.as_u64() as usize))
}
