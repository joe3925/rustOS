use core::arch::global_asm;

global_asm!(
    r#"
    .text
    .p2align 4
    .globl leeward_user_copy
leeward_user_copy:
    mov r10, rdi
    mov r11, rsi
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    cld
    lfence
    .globl leeward_user_copy_access
leeward_user_copy_access:
    rep movsb
    .globl leeward_user_copy_finish
leeward_user_copy_finish:
    mov rax, rcx
    mov rsi, r11
    mov rdi, r10
    ret
"#,
);

unsafe extern "win64" {
    pub(super) fn leeward_user_copy(dst: *mut u8, src: *const u8, len: usize) -> usize;
    pub(crate) static leeward_user_copy_access: u8;
    pub(crate) static leeward_user_copy_finish: u8;
}
