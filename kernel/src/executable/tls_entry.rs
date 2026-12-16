use super::program::Program;
use crate::platform::{ActivePlatform, PagingPlatform};
use core::arch::global_asm;
use core::ptr::copy_nonoverlapping;
use kernel_types::arch::{PageFlags, VirtAddr};
use kernel_types::status::PageMapError;

const CODE_SIZE: usize = 96;

#[cfg(target_arch = "x86_64")]
global_asm!(
    r#"
    .section .rdata$user_tls, "dr"
    .balign 8
    .globl user_tls_entry
user_tls_entry:
    push r12
    push r13
    sub rsp, 40
    mov r12, rcx
    lea r13, [rip + .Luser_tls_table]
2:
    mov rax, [r13 + 8]
    test rax, rax
    jz 3f
    mov rcx, [r13]
    mov edx, [r12 + 16]
    xor r8d, r8d
    call rax
    add r13, 16
    jmp 2b
3:
    mov rax, [r12]
    mov rcx, [r12 + 8]
    add rsp, 40
    pop r13
    pop r12
    jmp rax
    .fill {size} - (. - user_tls_entry), 1, 0
.Luser_tls_table:
    .text
"#,
    size = const CODE_SIZE,
);

#[cfg(target_arch = "aarch64")]
global_asm!(
    r#"
    .section .rdata$user_tls, "dr"
    .balign 8
    .globl user_tls_entry
user_tls_entry:
    stp x19, x20, [sp, #-32]!
    stp x18, x30, [sp, #16]
    mov x19, x0
    adr x20, .Luser_tls_table
2:
    ldp x0, x16, [x20], #16
    cbz x16, 3f
    ldr w1, [x19, #16]
    mov x2, xzr
    blr x16
    b 2b
3:
    ldp x16, x0, [x19]
    ldp x18, x30, [sp, #16]
    ldp x19, x20, [sp], #32
    br x16
    .fill {size} - (. - user_tls_entry), 1, 0
.Luser_tls_table:
    .text
"#,
    size = const CODE_SIZE,
);

unsafe extern "C" {
    static user_tls_entry: [u8; CODE_SIZE];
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
        .and_then(|n| n.checked_add(CODE_SIZE))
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
                    copy_nonoverlapping(user_tls_entry.as_ptr(), dst, CODE_SIZE);
                    CODE_SIZE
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
