use core::mem::{align_of, size_of};
use super::super::scheduling::state::FpuState;
#[cfg(feature = "kernel-bench")]
use crate::scheduling::state::State;

#[derive(Clone, Copy, Default)]
pub enum EntryStack {
    #[default]
    Current,
    Ist(u16),
}

#[derive(Clone, Copy, Default)]
pub enum InterruptCompletion {
    #[default]
    LocalApic,
    None,
}

#[derive(Clone, Copy, Default)]
pub struct EntryOptions {
    pub(crate) stack: EntryStack,
    pub(crate) completion: InterruptCompletion,
    #[cfg(feature = "kernel-bench")]
    pub(crate) before_dispatch: Option<unsafe extern "C" fn(*mut State)>,
}

#[repr(C)]
pub struct DispatchHook {
    #[cfg(feature = "kernel-bench")]
    before_dispatch: Option<unsafe extern "C" fn(*mut State)>,
}

impl From<EntryOptions> for DispatchHook {
    fn from(_options: EntryOptions) -> Self {
        Self {
            #[cfg(feature = "kernel-bench")]
            before_dispatch: _options.before_dispatch,
        }
    }
}

#[macro_export]
macro_rules! x86_entry_push_registers {
    () => {
        concat!(
            "cli\n",
            "push r15\npush r14\npush r13\npush r12\n",
            "push r11\npush r10\npush r9\npush r8\n",
            "push rdi\npush rsi\npush rbp\npush rbx\n",
            "push rdx\npush rcx\npush rax\n",
        )
    };
}

pub(crate) const FPU_ALIGNMENT: usize = align_of::<FpuState>();
pub(crate) const FPU_STATE_OFFSET: usize = 32usize.next_multiple_of(FPU_ALIGNMENT);
pub(crate) const PREVIOUS_FPU_FRAME_OFFSET: usize = FPU_STATE_OFFSET + size_of::<FpuState>();
pub(crate) const ENTRY_FRAME_SIZE: usize = (PREVIOUS_FPU_FRAME_OFFSET + 8).next_multiple_of(FPU_ALIGNMENT);

#[macro_export]
macro_rules! x86_stack_fpu_save {
    () => {
        r#"
        and rsp, -{fpu_alignment}
        sub rsp, {entry_frame_size}
        .if {xstate_mask}
        xor edx, edx
        .irp offset, 512, 520, 528, 536, 544, 552, 560, 568
        mov [rsp + {fpu_state_offset} + \offset], rdx
        .endr
        mov eax, {xstate_mask}
        xsave64 [rsp + {fpu_state_offset}]
        .else
        fxsave64 [rsp + {fpu_state_offset}]
        .endif
        "#
    };
}

#[macro_export]
macro_rules! x86_stack_fpu_restore {
    () => {
        r#"
        .if {xstate_mask}
        xor edx, edx
        mov eax, {xstate_mask}
        xrstor64 [rsp + {fpu_state_offset}]
        .else
        fxrstor64 [rsp + {fpu_state_offset}]
        .endif
        mov rsp, rbx
        "#
    };
}

#[macro_export]
macro_rules! x86_entry_fpu_save {
    ($publish:literal, $early:literal) => {
        concat!(
            r#"
            mov rbx, rsp
            cld
            "#,
            $crate::x86_stack_fpu_save!(),
            r#"
            xor r12d, r12d
            "#,
            ".if ", stringify!($publish), "\n",
            ".if ", stringify!($early), "\n",
            r#"
            xor r14d, r14d
            mov ecx, 0xc0000101
            rdmsr
            test edx, edx
            js 4f
            mov ecx, 0xc0000102
            rdmsr
            test edx, edx
            jns 2f
            swapgs
            test byte ptr [rbx + {cs_offset}], 3
            setz r14b
            4:
            lfence
            shl rdx, 32
            or rax, rdx
            mov r12, rax
            .else
            test byte ptr [rbx + {cs_offset}], 3
            jz 4f
            swapgs
            4:
            lfence
            mov r12, qword ptr gs:[{percpu_self_offset}]
            .endif
            .endif
            mov qword ptr [rsp + {previous_fpu_frame_offset}], 0
            test r12, r12
            jz 2f
            mov rax, [r12 + {active_fpu_offset}]
            mov [rsp + {previous_fpu_frame_offset}], rax
            lea rax, [rsp + {fpu_state_offset}]
            mov [r12 + {active_fpu_offset}], rax
            2:
            "#
        )
    };
}

#[macro_export]
macro_rules! x86_entry_fpu_restore {
    () => {
        concat!(
            r#"
            test r12, r12
            jz 3f
            mov rax, [rsp + {previous_fpu_frame_offset}]
            mov [r12 + {active_fpu_offset}], rax
            3:
            "#,
            $crate::x86_stack_fpu_restore!()
        )
    };
}

#[macro_export]
macro_rules! x86_interrupt_entry {
    (@irq [$($attr:tt)*] $vis:vis $entry:ident, $handler:path, $ist:literal, $eoi:literal) => {
        $crate::x86_interrupt_entry!(
            @entry [$($attr)*] $vis $entry, $handler, 0, 0, 1, $ist, "mov r13d, ecx\n",
            r#"
            lea rax, [rip + {vectors}]
            imul ecx, r13d, {vector_slot_size}
            add rax, rcx
            mov r14, [rax + {vector_local_offset}]
            test r14, r14
            jz 20f
            mov eax, [r12 + {cpu_id_offset}]
            mov r14, [r14 + rax * 8]
            xor r15d, r15d
            jmp 21f
            20:
            mov r14, [rax + {vector_single_offset}]
            test r14, r14
            jz 29f
            lock inc qword ptr [r14 + {entry_access_offset}]
            js 28f
            mov r15d, 1
            21:
            test r14, r14
            jz 29f
            .if {bench_enabled}
            mov rax, [r14 + {entry_hook_offset}]
            test rax, rax
            jz 22f
            mov rcx, rbx
            call rax
            22:
            .endif
            movzx r13d, byte ptr [r12 + {interrupt_context_offset}]
            mov byte ptr [r12 + {interrupt_context_offset}], 1
            cmp dword ptr [r14 + {entry_kind_offset}], 2
            je 25f
            sub rsp, 16
            mov ecx, [r14 + {entry_vector_offset}]
            mov edx, [r12 + {cpu_id_offset}]
            lea r8, [rbx + {irq_frame_offset}]
            mov r9, [r14 + {entry_inner_offset}]
            mov rax, [r14 + {entry_context_offset}]
            mov [rsp + 32], rax
            cmp dword ptr [r14 + {entry_kind_offset}], 1
            jne 23f
            call qword ptr [r14 + {entry_hard_offset}]
            cli
            add rsp, 16
            jmp 26f
            23:
            call qword ptr [r14 + {entry_top_offset}]
            cli
            add rsp, 16
            cmp al, {run_soft}
            jne 26f
            25:
            test r15d, r15d
            jnz 24f
            lock inc qword ptr [r14 + {entry_access_offset}]
            24:
            mov rcx, r14
            call {queue_soft}
            xor r15d, r15d
            26:
            test r15d, r15d
            jz 27f
            lock dec qword ptr [r14 + {entry_access_offset}]
            27:
            mov [r12 + {interrupt_context_offset}], r13b
            jmp 30f
            28:
            lock dec qword ptr [r14 + {entry_access_offset}]
            29:
            mov ecx, r13d
            mov rdx, rbx
            call {handler}
            30:
            xor r15d, r15d
            .if {send_eoi}
            cmp qword ptr [r12 + {soft_queue_head_offset}], 0
            je 31f
            call {eoi}
            mov r15d, 1
            31:
            .endif
            "#,
            r#"
            .if {send_eoi}
            test r15d, r15d
            jnz 32f
            call {eoi}
            32:
            .endif
            "#,
            [
                send_eoi = const $eoi,
                vector_slot_size = const $crate::idt::interrupt_impl::IRQ_VECTOR_SIZE,
                vector_single_offset = const $crate::idt::interrupt_impl::IRQ_VECTOR_SINGLE_OFF,
                vector_local_offset = const $crate::idt::interrupt_impl::IRQ_VECTOR_LOCAL_OFF,
                entry_access_offset = const $crate::idt::interrupt_impl::IRQ_ACCESS_OFF,
                entry_vector_offset = const $crate::idt::interrupt_impl::IRQ_VECTOR_OFF,
                entry_hook_offset = const $crate::idt::interrupt_impl::IRQ_DISPATCH_HOOK_OFF,
                entry_kind_offset = const $crate::idt::interrupt_impl::IRQ_KIND_OFF,
                entry_hard_offset = const $crate::idt::interrupt_impl::IRQ_HARD_OFF,
                entry_top_offset = const $crate::idt::interrupt_impl::IRQ_TOP_OFF,
                entry_inner_offset = const $crate::idt::interrupt_impl::IRQ_INNER_OFF,
                entry_context_offset = const $crate::idt::interrupt_impl::IRQ_CONTEXT_OFF,
                cpu_id_offset = const $crate::structs::per_cpu::PERCPU_CPU_ID_OFF,
                irq_frame_offset = const core::mem::offset_of!($crate::arch::x86::scheduling::state::State, rip),
                vectors = sym $crate::idt::interrupt_impl::IRQ_VECTORS,
                queue_soft = sym $crate::idt::interrupt_impl::queue_softirq,
                eoi = sym $crate::arch::x86::interrupts::apic::local::send_eoi,
                run_soft = const kernel_types::irq::IrqAction::RunSoft as u8,
                bench_enabled = const cfg!(feature = "kernel-bench") as u8,
            ]
        );
    };
    ($(#[$attr:meta])* $vis:vis $entry:ident, $handler:path, no_error_code $(,)?) => {
        $crate::x86_interrupt_entry!(
            @entry [$(#[$attr])*] $vis $entry, $handler, 1, 1, 0, 0, "",
            "mov rcx, rbx\ncall {handler}\n", "", []
        );
    };
    ($(#[$attr:meta])* $vis:vis $entry:ident, $handler:path, error_code $(,)?) => {
        $crate::x86_interrupt_entry!(
            @entry [$(#[$attr])*] $vis $entry, $handler, 1, 1, 0, 0,
            r#"
            mov r13, [rsp + {hardware_frame_offset}]
            mov rax, [rsp + {hardware_frame_offset} + 8]
            mov [rsp + {hardware_frame_offset}], rax
            mov rax, [rsp + {hardware_frame_offset} + 16]
            mov [rsp + {hardware_frame_offset} + 8], rax
            mov rax, [rsp + {hardware_frame_offset} + 24]
            mov [rsp + {hardware_frame_offset} + 16], rax
            mov rax, [rsp + {hardware_frame_offset} + 32]
            mov [rsp + {hardware_frame_offset} + 24], rax
            mov rax, [rsp + {hardware_frame_offset} + 40]
            mov [rsp + {hardware_frame_offset} + 32], rax
            "#,
            "mov rcx, rbx\nmov rdx, r13\ncall {handler}\n", "",
            [
                hardware_frame_offset = const core::mem::offset_of!(
                    $crate::arch::x86::scheduling::state::State, rip
                ),
            ]
        );
    };
    (@entry [$($attr:tt)*] $vis:vis $entry:ident, $handler:path, $early:literal, $mask_on_return:literal,
        $irq:literal, $ist:literal,
        $normalize:literal, $call:literal, $complete:literal, [$($operands:tt)*]) => {
        $($attr)*
        #[unsafe(naked)]
        $vis extern "C" fn $entry() {
            core::arch::naked_asm!(
                concat!(".if ", stringify!($irq), " == 0\n"),
                $crate::x86_entry_push_registers!(),
                ".endif",
                $normalize,
                $crate::x86_entry_fpu_save!(1, $early),
                concat!(
                    ".if ", stringify!($irq), "\n",
                    "inc qword ptr [r12 + {irq_depth_offset}]\n",
                    ".endif\n"
                ),
                $call,
                concat!(".if ", stringify!($mask_on_return), "\ncli\n.endif"),
                concat!(
                    ".if ", stringify!($irq), "\n",
                    r#"
                    cmp qword ptr [r12 + {soft_queue_head_offset}], 0
                    jne 7f
                    mov al, [r12 + {local_schedule_pending_offset}]
                    or al, [r12 + {timer_reschedule_pending_offset}]
                    or al, [r12 + {yield_reschedule_pending_offset}]
                    jz 8f
                    7:
                    cmp qword ptr [r12 + {irq_depth_offset}], 1
                    jne 8f
                    cmp byte ptr [r12 + {interrupt_context_offset}], 0
                    jne 8f
                    "#,
                    ".if ", stringify!($ist), "\n",
                    r#"
                    cmp qword ptr [r12 + {soft_queue_head_offset}], 0
                    je 6f
                    call {softirq_eligible}
                    test al, al
                    jz 6f
                    "#,
                    ".endif\n",
                    r#"
                    mov rdi, [r12 + {soft_stack_offset}]
                    mov rdx, rbx
                    sub rdx, rsp
                    lea rcx, [rdx + {state_size}]
                    sub rdi, rcx
                    and rdi, -{fpu_alignment}
                    mov rsi, rsp
                    mov rsp, rdi
                    lea rbx, [rdi + rdx]
                    rep movsb
                    lea rax, [rsp + {fpu_state_offset}]
                    mov [r12 + {active_fpu_offset}], rax
                    "#,
                    "6:\n",
                    "mov rcx, rbx\nmov rdx, r12\ncall {irq_tail}\n",
                    "8:\n",
                    "dec qword ptr [r12 + {irq_depth_offset}]\n",
                    ".endif\n"
                ),
                $complete,
                $crate::x86_entry_fpu_restore!(),
                concat!(".if ", stringify!($early), "\ntest r14d, r14d\njnz 9f\n.endif"),
                "test byte ptr [rsp + {cs_offset}], 3",
                "jz 5f",
                "9:",
                "swapgs",
                "5:",
                "pop rax", "pop rcx", "pop rdx", "pop rbx",
                "pop rbp", "pop rsi", "pop rdi", "pop r8",
                "pop r9", "pop r10", "pop r11", "pop r12",
                "pop r13", "pop r14", "pop r15",
                "iretq",
                cs_offset = const core::mem::offset_of!($crate::arch::x86::scheduling::state::State, cs),
                entry_frame_size = const $crate::arch::x86::interrupts::entry::ENTRY_FRAME_SIZE,
                fpu_alignment = const $crate::arch::x86::interrupts::entry::FPU_ALIGNMENT,
                xstate_mask = const $crate::arch::x86::scheduling::state::XSTATE_MASK,
                fpu_state_offset = const $crate::arch::x86::interrupts::entry::FPU_STATE_OFFSET,
                previous_fpu_frame_offset = const $crate::arch::x86::interrupts::entry::PREVIOUS_FPU_FRAME_OFFSET,
                percpu_self_offset = const $crate::structs::per_cpu::PERCPU_SELF_POINTER_OFF,
                active_fpu_offset = const $crate::structs::per_cpu::PERCPU_ACTIVE_EXCEPTION_FPU_OFF,
                interrupt_context_offset = const $crate::structs::per_cpu::PERCPU_IS_IN_INTERRUPT_OFF,
                irq_depth_offset = const $crate::structs::per_cpu::PERCPU_IRQ_DEPTH_OFF,
                soft_stack_offset = const $crate::structs::per_cpu::PERCPU_SOFT_IRQ_STACK_TOP_OFF,
                soft_queue_head_offset = const $crate::structs::per_cpu::PERCPU_SOFT_IRQ_QUEUE_HEAD_OFF,
                local_schedule_pending_offset = const $crate::structs::per_cpu::PERCPU_LOCAL_SCHEDULE_PENDING_OFF,
                timer_reschedule_pending_offset = const $crate::structs::per_cpu::PERCPU_TIMER_RESCHEDULE_PENDING_OFF,
                yield_reschedule_pending_offset = const $crate::structs::per_cpu::PERCPU_YIELD_RESCHEDULE_PENDING_OFF,
                state_size = const core::mem::size_of::<$crate::arch::x86::scheduling::state::State>(),
                softirq_eligible = sym $crate::idt::interrupt_impl::softirq_eligible,
                irq_tail = sym $crate::scheduling::scheduler::irq_return_tail,
                handler = sym $handler,
                $($operands)*
            );
        }
    };
}
