use core::arch::global_asm;
use core::sync::atomic::Ordering;
use crate::arch::tls::{USER_TLS_ENTRY_BYTES, mimalloc_heap_for_thread};
use crate::platform::CpuPlatform;
use super::super::platform::Aarch64Platform;

pub use crate::arch::tls::KernelTls;

pub(crate) unsafe fn activate(tls_array_pointer: u64) {
    let percpu = Aarch64Platform::current_percpu();
    let heap = unsafe { mimalloc_heap_for_thread(tls_array_pointer) };
    percpu.tls_array_pointer.store(tls_array_pointer, Ordering::Release);
    percpu.mimalloc_heap.store(heap, Ordering::Release);
}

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
    size = const USER_TLS_ENTRY_BYTES,
);
