use core::arch::naked_asm;

use crate::scheduling::scheduler::{kernel_task_end};

#[unsafe(naked)]
pub extern "C" fn task_return_trampoline() -> ! {
    naked_asm!(
        "cld",
        "sub rsp, 8",
        "mov qword ptr [rsp], 0",
        "jmp {task_end}",
        task_end = sym kernel_task_end,
    );
}

#[unsafe(naked)]
pub(crate) extern "C" fn idle_task(_ctx: usize) {
    naked_asm!("3:", "hlt", "jmp 3b",);
}
