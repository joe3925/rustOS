#[cfg(any(leeward, target_os = "leeward"))]
use core::arch::global_asm;
#[cfg(any(leeward, target_os = "leeward"))]
use core::mem::offset_of;
#[cfg(all(any(leeward, target_os = "leeward"), target_arch = "aarch64"))]
use user_types::exception::EXCEPTION_ARCH_ARM64;
#[cfg(any(leeward, target_os = "leeward"))]
use user_types::exception::{CONTEXT_FULL, EXCEPTION_VERSION};
#[cfg(all(any(leeward, target_os = "leeward"), target_arch = "x86_64"))]
use user_types::exception::{EXCEPTION_ARCH_X64, X64FloatState};
use user_types::exception::{ExceptionContext, ExceptionRecord};
use user_types::status::{CommonErr, SyscallError};
use user_types::syscall::SYS_EXCEPTION_RAISE;

#[cfg(any(leeward, target_os = "leeward"))]
const INVALID_PTR: u64 = SyscallError::Common(CommonErr::InvalidPtr, 0).encode();

#[cfg(any(leeward, target_os = "leeward"))]
unsafe extern "C" {
    #[link_name = "exception_capture"]
    pub fn capture(out: *mut ExceptionContext) -> u64;
    #[link_name = "exception_raise"]
    pub fn raise(record: *const ExceptionRecord) -> u64;
}

#[cfg(all(any(leeward, target_os = "leeward"), target_arch = "x86_64"))]
global_asm!(
    r#"
    .section .text,"xr",one_only,exception_capture
    .globl exception_capture
    .def exception_capture
    .scl 2
    .type 32
    .endef
    .p2align 4
    .seh_proc exception_capture
exception_capture:
    pushfq
    .seh_stackalloc 8
    sub rsp, 512
    .seh_stackalloc 512
    .seh_endprologue
    test rcx, rcx
    jz 4f
    test cl, {mask}
    jnz 4f
    mov dword ptr [rcx], {version}
    mov dword ptr [rcx + 4], {size}
    mov dword ptr [rcx + 8], {arch}
    mov dword ptr [rcx + 12], {groups}
    mov qword ptr [rcx + {rax}], 0
    mov [rcx + {rcx}], rcx
    mov [rcx + {rdx}], rdx
    mov [rcx + {rbx}], rbx
    mov [rcx + {rbp}], rbp
    mov [rcx + {rsi}], rsi
    mov [rcx + {rdi}], rdi
    mov [rcx + {r8}], r8
    mov [rcx + {r9}], r9
    mov [rcx + {r10}], r10
    mov [rcx + {r11}], r11
    mov [rcx + {r12}], r12
    mov [rcx + {r13}], r13
    mov [rcx + {r14}], r14
    mov [rcx + {r15}], r15
    mov rax, [rsp + 520]
    mov [rcx + {rip}], rax
    lea rax, [rsp + 528]
    mov [rcx + {rsp}], rax
    mov rax, [rsp + 512]
    mov [rcx + {rflags}], rax
    fxsave64 [rsp]
    mov byte ptr [rsp + 5], 0
    and word ptr [rsp + 6], 0x7ff
    .irp slot, 32, 48, 64, 80, 96, 112, 128, 144
    mov dword ptr [rsp + \slot + 10], 0
    mov word ptr [rsp + \slot + 14], 0
    .endr
    xor eax, eax
    2:
    mov rdx, [rsp + rax]
    mov [rcx + {fp} + rax], rdx
    add eax, 8
    cmp eax, {fp_size}
    jb 2b
    3:
    mov qword ptr [rcx + {fp} + rax], 0
    add eax, 8
    cmp eax, {size} - {fp}
    jb 3b
    xor eax, eax
    jmp 5f
    4:
    mov rax, {invalid}
    5:
    add rsp, 520
    ret
    .seh_endproc
    "#,
    version = const EXCEPTION_VERSION,
    size = const size_of::<ExceptionContext>(),
    mask = const align_of::<ExceptionContext>() - 1,
    arch = const EXCEPTION_ARCH_X64,
    groups = const CONTEXT_FULL,
    rax = const offset_of!(ExceptionContext, registers.x64.rax),
    rcx = const offset_of!(ExceptionContext, registers.x64.rcx),
    rdx = const offset_of!(ExceptionContext, registers.x64.rdx),
    rbx = const offset_of!(ExceptionContext, registers.x64.rbx),
    rbp = const offset_of!(ExceptionContext, registers.x64.rbp),
    rsi = const offset_of!(ExceptionContext, registers.x64.rsi),
    rdi = const offset_of!(ExceptionContext, registers.x64.rdi),
    r8 = const offset_of!(ExceptionContext, registers.x64.r8),
    r9 = const offset_of!(ExceptionContext, registers.x64.r9),
    r10 = const offset_of!(ExceptionContext, registers.x64.r10),
    r11 = const offset_of!(ExceptionContext, registers.x64.r11),
    r12 = const offset_of!(ExceptionContext, registers.x64.r12),
    r13 = const offset_of!(ExceptionContext, registers.x64.r13),
    r14 = const offset_of!(ExceptionContext, registers.x64.r14),
    r15 = const offset_of!(ExceptionContext, registers.x64.r15),
    rip = const offset_of!(ExceptionContext, registers.x64.rip),
    rsp = const offset_of!(ExceptionContext, registers.x64.rsp),
    rflags = const offset_of!(ExceptionContext, registers.x64.rflags),
    fp = const offset_of!(ExceptionContext, registers.x64.fp),
    fp_size = const size_of::<X64FloatState>(),
    invalid = const INVALID_PTR,
);

#[cfg(all(any(leeward, target_os = "leeward"), target_arch = "x86_64"))]
global_asm!(
    r#"
    .section .text,"xr",one_only,exception_raise
    .globl exception_raise
    .def exception_raise
    .scl 2
    .type 32
    .endef
    .p2align 4
    .seh_proc exception_raise
exception_raise:
    pushfq
    .seh_stackalloc 8
    sub rsp, {frame}
    .seh_stackalloc {frame}
    .seh_endprologue
    mov [rsp + 32], rcx
    lea rcx, [rsp + 48]
    call {capture}
    mov r10, [rsp + 32]
    lea rdx, [rsp + 48]
    mov [rdx + {rcx}], r10
    mov rax, [rsp + {frame} + 8]
    mov [rdx + {rip}], rax
    lea rax, [rsp + {frame} + 16]
    mov [rdx + {rsp}], rax
    mov rax, [rsp + {frame}]
    mov [rdx + {rflags}], rax
    mov eax, {number}
    syscall
    add rsp, {frame} + 8
    ret
    .seh_endproc
    "#,
    frame = const size_of::<ExceptionContext>().next_multiple_of(16) + 48,
    capture = sym capture,
    rcx = const offset_of!(ExceptionContext, registers.x64.rcx),
    rip = const offset_of!(ExceptionContext, registers.x64.rip),
    rsp = const offset_of!(ExceptionContext, registers.x64.rsp),
    rflags = const offset_of!(ExceptionContext, registers.x64.rflags),
    number = const SYS_EXCEPTION_RAISE,
);

#[cfg(all(any(leeward, target_os = "leeward"), target_arch = "aarch64"))]
global_asm!(
    r#"
    .section .text,"xr",one_only,exception_capture
    .globl exception_capture
    .def exception_capture
    .scl 2
    .type 32
    .endef
    .p2align 4
    .seh_proc exception_capture
exception_capture:
    .seh_endprologue
    cbz x0, 2f
    tbnz x0, #0, 2f
    tbnz x0, #1, 2f
    tbnz x0, #2, 2f
    stp xzr, x1, [x0, #{x}]
    stp x2, x3, [x0, #{x} + 16]
    stp x4, x5, [x0, #{x} + 32]
    stp x6, x7, [x0, #{x} + 48]
    stp x8, x9, [x0, #{x} + 64]
    stp x10, x11, [x0, #{x} + 80]
    stp x12, x13, [x0, #{x} + 96]
    stp x14, x15, [x0, #{x} + 112]
    stp x16, x17, [x0, #{x} + 128]
    stp x18, x19, [x0, #{x} + 144]
    stp x20, x21, [x0, #{x} + 160]
    stp x22, x23, [x0, #{x} + 176]
    stp x24, x25, [x0, #{x} + 192]
    stp x26, x27, [x0, #{x} + 208]
    stp x28, x29, [x0, #{x} + 224]
    str x30, [x0, #{x} + 240]
    mov x16, sp
    mrs x17, nzcv
    str x16, [x0, #{sp}]
    str x30, [x0, #{pc}]
    str x17, [x0, #{pstate}]
    stp q0, q1, [x0, #{q}]
    stp q2, q3, [x0, #{q} + 32]
    stp q4, q5, [x0, #{q} + 64]
    stp q6, q7, [x0, #{q} + 96]
    stp q8, q9, [x0, #{q} + 128]
    stp q10, q11, [x0, #{q} + 160]
    stp q12, q13, [x0, #{q} + 192]
    stp q14, q15, [x0, #{q} + 224]
    stp q16, q17, [x0, #{q} + 256]
    stp q18, q19, [x0, #{q} + 288]
    stp q20, q21, [x0, #{q} + 320]
    stp q22, q23, [x0, #{q} + 352]
    stp q24, q25, [x0, #{q} + 384]
    stp q26, q27, [x0, #{q} + 416]
    stp q28, q29, [x0, #{q} + 448]
    stp q30, q31, [x0, #{q} + 480]
    mrs x16, fpcr
    mrs x17, fpsr
    str x16, [x0, #{fpcr}]
    str x17, [x0, #{fpsr}]
    mov w16, #{version}
    mov w17, #{size}
    stp w16, w17, [x0]
    mov w16, #{arch}
    mov w17, #{groups}
    stp w16, w17, [x0, #8]
    mov x0, xzr
    ret
    2:
    movz x0, #{invalid_code}, lsl #32
    movk x0, #{invalid_class}, lsl #48
    ret
    .seh_endproc
    "#,
    version = const EXCEPTION_VERSION,
    size = const size_of::<ExceptionContext>(),
    arch = const EXCEPTION_ARCH_ARM64,
    groups = const CONTEXT_FULL,
    x = const offset_of!(ExceptionContext, registers.arm64.x),
    sp = const offset_of!(ExceptionContext, registers.arm64.sp),
    pc = const offset_of!(ExceptionContext, registers.arm64.pc),
    pstate = const offset_of!(ExceptionContext, registers.arm64.pstate),
    q = const offset_of!(ExceptionContext, registers.arm64.q),
    fpcr = const offset_of!(ExceptionContext, registers.arm64.fpcr),
    fpsr = const offset_of!(ExceptionContext, registers.arm64.fpsr),
    invalid_code = const (INVALID_PTR >> 32) as u16,
    invalid_class = const INVALID_PTR >> 48,
);

#[cfg(all(any(leeward, target_os = "leeward"), target_arch = "aarch64"))]
global_asm!(
    r#"
    .section .text,"xr",one_only,exception_raise
    .globl exception_raise
    .def exception_raise
    .scl 2
    .type 32
    .endef
    .p2align 4
    .seh_proc exception_raise
exception_raise:
    sub sp, sp, #{frame}
    .seh_stackalloc {frame}
    stp x29, x30, [sp]
    .seh_save_fplr 0
    .seh_endprologue
    str x0, [sp, #16]
    add x0, sp, #32
    bl {capture}
    ldr x0, [sp, #16]
    add x1, sp, #32
    ldr x30, [sp, #8]
    str x30, [x1, #{x} + 240]
    str x30, [x1, #{pc}]
    add x16, sp, #{frame}
    str x16, [x1, #{sp}]
    mov x8, #{number}
    svc #0
    .seh_startepilogue
    ldp x29, x30, [sp]
    .seh_save_fplr 0
    add sp, sp, #{frame}
    .seh_stackalloc {frame}
    .seh_endepilogue
    ret
    .seh_endproc
    "#,
    frame = const size_of::<ExceptionContext>().next_multiple_of(16) + 32,
    capture = sym capture,
    x = const offset_of!(ExceptionContext, registers.arm64.x),
    sp = const offset_of!(ExceptionContext, registers.arm64.sp),
    pc = const offset_of!(ExceptionContext, registers.arm64.pc),
    number = const SYS_EXCEPTION_RAISE,
);

#[cfg(not(any(leeward, target_os = "leeward")))]
pub unsafe extern "C" fn capture(_: *mut ExceptionContext) -> u64 {
    SyscallError::Common(CommonErr::NotImplemented, 0).encode()
}

#[cfg(not(any(leeward, target_os = "leeward")))]
pub unsafe extern "C" fn raise(_: *const ExceptionRecord) -> u64 {
    SyscallError::Common(CommonErr::NotImplemented, SYS_EXCEPTION_RAISE as u32).encode()
}
