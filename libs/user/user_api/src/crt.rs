#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", not(target_os = "uefi"))
))]
use core::arch::global_asm;

#[cfg(not(all(target_arch = "x86_64", target_os = "uefi")))]
#[unsafe(export_name = "_fltused")]
static FLOAT_USED: i32 = 0x9875;

#[unsafe(no_mangle)]
pub extern "C" fn fmodf(x: f32, y: f32) -> f32 {
    libm::fmodf(x, y)
}

#[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
global_asm!(".text", ".globl __chkstk", "__chkstk:", "jmp ___chkstk_ms");

#[cfg(all(target_arch = "x86_64", not(target_os = "uefi")))]
global_asm!(
    ".text",
    ".globl __chkstk",
    "__chkstk:",
    "lea r11, [rsp + 8]",
    "mov r10, rax",
    "2:",
    "cmp r10, 4096",
    "jbe 3f",
    "sub r11, 4096",
    "test byte ptr [r11], 0",
    "sub r10, 4096",
    "jmp 2b",
    "3:",
    "sub r11, r10",
    "test byte ptr [r11], 0",
    "ret",
);

#[cfg(all(target_arch = "aarch64", not(target_os = "uefi")))]
global_asm!(
    ".text",
    ".p2align 2",
    ".globl __chkstk",
    "__chkstk:",
    "mov x16, sp",
    "lsl x17, x15, #4",
    "2:",
    "cmp x17, #4096",
    "b.ls 3f",
    "sub x16, x16, #4096",
    "ldr xzr, [x16]",
    "sub x17, x17, #4096",
    "b 2b",
    "3:",
    "sub x16, x16, x17",
    "ldr xzr, [x16]",
    "ret",
);
