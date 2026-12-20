use alloc::boxed::Box;
use core::arch::asm;
use core::ptr::copy_nonoverlapping;
use core::sync::atomic::{AtomicPtr, Ordering};
use crate::arch::x86::cpu::{
    current_is_in_interrupt, current_is_in_interrupt_atomic, current_percpu, platform_cpu_id,
};
use crate::arch::x86::idt::table::{IDT, IRQ_VECTOR_STUBS};
use crate::arch::x86::interrupts::vectors;
use crate::arch::x86::interrupts::vectors::{
    SCHED_IPI_VECTOR, SYSCALL_VECTOR, TIMER_VECTOR, TLB_FLUSH_VECTOR,
};
use crate::arch::x86::platform::X86Platform;
use crate::platform::InterruptPlatform;
use crate::structs::per_cpu::PERCPU_IS_IN_INTERRUPT_OFF;
use kernel_types::irq::{
    HardwareInterruptId, InterruptTrigger, MSI_KIND_MSI, MSI_KIND_MSIX, MSI_TARGET_ANY, MSI_TARGET_PLATFORM_CPU,
    MsiBindError, MsiBindingRequest, MsiMessage, PlatformCpuId,
};
use super::apic::controller::APIC;
use super::apic::local::{IpiDest, IpiKind, LAPIC};
use super::entry::{DispatchHook, EntryOptions, EntryStack, InterruptCompletion};
use x86_64::VirtAddr;
use x86_64::instructions::interrupts::{are_enabled, disable, enable, enable_and_hlt};
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame};

impl InterruptPlatform for X86Platform {
    type LocalInterruptState = AtomicPtr<InterruptDescriptorTable>;
    type DispatchHook = DispatchHook;
    type InterruptFrame = InterruptStackFrame;
    type InterruptEntryOptions = EntryOptions;

    fn soft_irq_ready(cpu: &Self::PerCpuState) -> bool {
        cpu.soft_irq_stack_top.load(Ordering::Acquire) != 0
    }

    #[inline(never)]
    fn configure_local_interrupt_entry(interrupt_id: u32, options: &EntryOptions) {

        let vector = u8::try_from(interrupt_id).expect("invalid x86 interrupt vector");
        assert!(vector >= 32, "cannot register an IRQ on an exception vector");
        if let EntryStack::Ist(index) = options.stack {
            assert!(index < 7, "invalid interrupt stack index");
        }
        let variant = usize::from(matches!(options.stack, EntryStack::Ist(_)))
            + 2 * usize::from(matches!(options.completion, InterruptCompletion::None));
        let stub = IRQ_VECTOR_STUBS[vector as usize - 32][variant];
        assert!(!Self::interrupts_enabled());
        let cpu = current_percpu();
        let mut table = cpu.local_interrupts.load(Ordering::Relaxed);
        let first = table.is_null();
        unsafe {
            if first {
                let mut allocation = Box::<InterruptDescriptorTable>::new_uninit();
                copy_nonoverlapping(
                    IDT.get().expect("IDT is not initialized"),
                    allocation.as_mut_ptr(),
                    1,
                );
                table = Box::into_raw(allocation.assume_init());
                cpu.local_interrupts.store(table, Ordering::Release);
            }
            let gate = (&mut *table)[vector]
                .set_handler_addr(VirtAddr::new(stub as *const () as u64));
            if let EntryStack::Ist(index) = options.stack {
                gate.set_stack_index(index);
            }
            if first {
                (&*table).load_unsafe();
            }
        }
    }

    const DYNAMIC_VECTOR_START: u8 = vectors::DYNAMIC_VECTOR_START;
    const DYNAMIC_VECTOR_END: u8 = vectors::DYNAMIC_VECTOR_END;

    fn scheduler_ipi_vector() -> u8 {
        SCHED_IPI_VECTOR
    }

    fn timer_interrupt_vector() -> u8 {
        TIMER_VECTOR
    }

    fn tlb_shootdown_vector() -> u8 {
        TLB_FLUSH_VECTOR
    }

    fn interrupts_enabled() -> bool {
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe { are_enabled() }
    }

    fn current_is_in_interrupt() -> bool {
        current_is_in_interrupt()
    }

    fn disable_interrupts() {
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe { disable() };
    }

    fn enable_interrupts() {
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe { enable() };
    }

    fn with_interrupts_disabled<T>(f: impl FnOnce() -> T) -> T {
        let enabled = Self::interrupts_enabled();
        if enabled {
            Self::disable_interrupts();
        }
        let result = f();
        if enabled {
            Self::enable_interrupts();
        }
        result
    }

    fn enable_interrupts_and_halt() {
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe { enable_and_hlt() };
    }

    fn send_ipi(target_platform_cpu_id: PlatformCpuId, vector: u8) -> bool {
        if target_platform_cpu_id > u8::MAX as PlatformCpuId {
            return false;
        }

        unsafe {
            if let Some(lapic) = LAPIC.get() {
                lapic.send_ipi(
                    IpiDest::ApicId(target_platform_cpu_id as u8),
                    IpiKind::Fixed { vector },
                );
                return true;
            }
        }

        false
    }

    fn broadcast_panic_stop() {
        unsafe {
            if let Some(lapic) = LAPIC.get() {
                lapic.send_ipi(IpiDest::AllExcludingSelf, IpiKind::Nmi);
            }
        }
    }

    fn bind_msi(request: &MsiBindingRequest, vector: u8) -> Result<MsiMessage, MsiBindError> {
        match request.kind {
            MSI_KIND_MSI | MSI_KIND_MSIX => {}
            _ => return Err(MsiBindError::InvalidKind),
        }

        let destination = match request.target.mode {
            MSI_TARGET_ANY => platform_cpu_id() as u32,
            MSI_TARGET_PLATFORM_CPU => request.target.platform_cpu_id,
            _ => return Err(MsiBindError::InvalidTargetMode),
        };

        if destination > u8::MAX as u32 {
            return Err(MsiBindError::DestinationOutOfRange);
        }

        let address = 0xFEE0_0000u64 | ((destination as u64) << 12);
        let data = vector as u32;

        Ok(MsiMessage::new(address, data))
    }

    fn unbind_msi(_vector: u8) {}

    fn is_reserved_vector(vector: u8) -> bool {
        vector == SYSCALL_VECTOR
    }

    fn bind_wired_interrupt(
        source: HardwareInterruptId,
        trigger: InterruptTrigger,
        interrupt_id: u32,
        target: PlatformCpuId,
    ) -> bool {
        let Ok(vector) = u8::try_from(interrupt_id) else {
            return false;
        };
        let Ok(destination) = u8::try_from(target) else {
            return false;
        };
        let Some(apic) = APIC.get() else {
            return false;
        };
        apic.bind_wired_interrupt(source.0, vector, destination, trigger == InterruptTrigger::Level)
    }

    fn unbind_wired_interrupt(source: HardwareInterruptId) {
        if let Some(apic) = APIC.get() {
            apic.unbind_wired_interrupt(source.0);
        }
    }

    fn wired_interrupt_id(_source: HardwareInterruptId) -> Option<u32> {
        None
    }

    fn enter_interrupt() -> bool {
        let mut previous = 1u8;
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            asm!(
                "xchg {previous}, byte ptr gs:[{offset}]",
                previous = inout(reg_byte) previous,
                offset = const PERCPU_IS_IN_INTERRUPT_OFF,
                options(nostack, preserves_flags),
            );
        }
        previous != 0
    }

    fn leave_interrupt(was_in_interrupt: bool) {
        if !was_in_interrupt {
            current_is_in_interrupt_atomic().store(false, Ordering::Release);
        }
    }
}
