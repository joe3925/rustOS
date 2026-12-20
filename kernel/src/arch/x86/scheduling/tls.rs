use core::arch::global_asm;
use crate::arch::tls::USER_TLS_ENTRY_BYTES;
pub use crate::arch::tls::KernelTls;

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
    size = const USER_TLS_ENTRY_BYTES,
);
