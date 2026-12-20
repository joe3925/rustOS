use alloc::vec::Vec;
use core::arch::global_asm;
use core::hint::spin_loop;
use core::mem::{offset_of, size_of, size_of_val};
use core::ptr::{addr_of, copy_nonoverlapping, read_unaligned, read_volatile, write_unaligned};
use core::slice::from_raw_parts;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use crate::KERNEL_INITIALIZED;
use crate::machine::machine_info;
use crate::memory::paging::map::{
    identity_map_kernel_page, kernel_virt_to_phys, unmap_kernel_range_keep_frames_unchecked,
};
use crate::memory::paging::stack::{StackSize, allocate_kernel_stack};
use crate::scheduling::scheduler::scheduler;
use crate::util::{CORE_LOCK, CPU_ID, INIT_LOCK, boot_info};
use super::cpu::{current_cpu_id, get_cycles, init_percpu_gs, platform_cpu_id};
use super::drivers::timer_driver::set_num_cores;
use super::gdt::PER_CPU_GDT;
use super::idt::table::load_idt;
use super::interrupts::apic::controller::ApicImpl;
use super::interrupts::apic::local::{IpiDest, IpiKind, LAPIC};
use super::scheduling::state::{FPU_BYTES, XSTATE_MASK};
use super::syscalls::syscall::syscall_init;
use super::timer::{
    APIC_START_PERIOD, apic_calibrate_ticks_per_ns_via_wait, apic_program_period_ns,
    duration_to_tsc_cycles,
};
use x86_64::{PhysAddr, VirtAddr};
use x86_64::instructions::hlt;
use x86_64::instructions::interrupts::enable;
use x86_64::instructions::tables::sgdt;
use x86_64::registers::control::Cr3;
use x86_64::structures::DescriptorTablePointer;
use x86_64::structures::paging::{PageTableFlags, PhysFrame};

static AP_BOOTED: AtomicUsize = AtomicUsize::new(0);

fn wait_for_ap_booted(expected: usize, timeout: Duration) -> bool {
    if AP_BOOTED.load(Ordering::Acquire) >= expected {
        return true;
    }

    let target_delta = duration_to_tsc_cycles(timeout);
    let start = get_cycles() as u128;

    loop {
        if AP_BOOTED.load(Ordering::Acquire) >= expected {
            return true;
        }

        let elapsed = (get_cycles() as u128).saturating_sub(start);
        if elapsed >= target_delta {
            return false;
        }

        spin_loop();
    }
}

const TRAMPOLINE_BASE: u64 = 0x0000_8000;
const TRAMPOLINE_STEP: u64 = 0x1000;
const TRAMPOLINE_EXPECTED_LEN: usize = 0xE4;
const FOUR_GIB: u64 = 0x1_0000_0000;
const PAGE_SIZE: u64 = 0x1000;

const PAGEMAP_OFF: usize = 0x08;
const TRAMPOLINE_DATA_END: usize = 0x38;
global_asm!(include_str!("ap_startup.s"));

global_asm!(
    include_str!("simd_startup.s"),
    bsp = sym crate::kernel_pe_entry,
    ap = sym ap_startup,
    required_ecx = const (1 << 0) | (1 << 13)
        | ((cfg!(target_feature = "ssse3") as u32) << 9)
        | ((cfg!(target_feature = "fma") as u32) << 12)
        | ((cfg!(target_feature = "sse4.1") as u32) << 19)
        | ((cfg!(target_feature = "sse4.2") as u32) << 20)
        | ((cfg!(target_feature = "movbe") as u32) << 22)
        | ((cfg!(target_feature = "popcnt") as u32) << 23)
        | ((cfg!(target_feature = "avx") as u32) * ((1 << 26) | (1 << 28)))
        | ((cfg!(target_feature = "f16c") as u32) << 29),
    required_ext_ecx = const 1 | ((cfg!(target_feature = "lzcnt") as u32) << 5),
    required_ebx = const ((cfg!(target_feature = "bmi1") as u32) << 3)
        | ((cfg!(target_feature = "avx2") as u32) << 5)
        | ((cfg!(target_feature = "bmi2") as u32) << 8)
        | ((cfg!(target_feature = "avx512f") as u32) << 16)
        | ((cfg!(target_feature = "avx512dq") as u32) << 17)
        | ((cfg!(target_feature = "avx512cd") as u32) << 28)
        | ((cfg!(target_feature = "avx512bw") as u32) << 30)
        | ((cfg!(target_feature = "avx512vl") as u32) << 31),
    xstate_mask = const XSTATE_MASK,
    fpu_bytes = const FPU_BYTES,
);

fn virt_to_phys(addr: VirtAddr) -> Option<(u64, PhysAddr)> {
    kernel_virt_to_phys(addr.into())
        .map(|(size, phys)| (size, phys.into()))
}

unsafe extern "C" {
    static trampoline: u8;
    static trampoline_end: u8;
    fn ap_simd_entry() -> !;
}

pub fn trampoline_blob() -> &'static [u8] {
    let start = addr_of!(trampoline) as *const u8;
    let end = addr_of!(trampoline_end) as *const u8;

    let len = unsafe { end.offset_from(start) as usize };
    unsafe { from_raw_parts(start, len) }
}
#[repr(C, packed)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PassedInfo {
    pub pagemap: u64,
    pub gdtr_limit: u16,
    pub gdtr_base: u64,
    pub temp_stack: u32,
    pub start_stack: u64,
    pub start_address: u64,
    pub longmode_gdtr_limit: u16,
    pub longmode_gdtr_base: u64,
}

const _: () = {
    assert!(PAGEMAP_OFF + offset_of!(PassedInfo, pagemap) == 0x08);
    assert!(PAGEMAP_OFF + offset_of!(PassedInfo, gdtr_limit) == 0x10);
    assert!(PAGEMAP_OFF + offset_of!(PassedInfo, gdtr_base) == 0x12);
    assert!(PAGEMAP_OFF + offset_of!(PassedInfo, temp_stack) == 0x1A);
    assert!(PAGEMAP_OFF + offset_of!(PassedInfo, start_stack) == 0x1E);
    assert!(PAGEMAP_OFF + offset_of!(PassedInfo, start_address) == 0x26);
    assert!(PAGEMAP_OFF + offset_of!(PassedInfo, longmode_gdtr_limit) == 0x2E);
    assert!(PAGEMAP_OFF + offset_of!(PassedInfo, longmode_gdtr_base) == 0x30);
    assert!(PAGEMAP_OFF + size_of::<PassedInfo>() == TRAMPOLINE_DATA_END);
};

fn verify_trampoline_installed(code: &[u8]) {
    verify_trampoline_bytes(code, 0, code.len());
}

fn verify_kernel_image_mapped() {
    let boot = boot_info();
    let base = boot.kernel_image_base;
    let size = boot.kernel_image_size;
    let entry = boot.kernel_entry;
    assert!(base != 0, "kernel PE image base is not recorded");
    assert!(size != 0, "kernel PE image size is not recorded");
    let end = base
        .checked_add(size)
        .expect("kernel PE image range overflow");

    assert!(
        entry >= base && entry < end,
        "kernel PE entry address {:#x} is outside mapped image {:#x}..{:#x}",
        entry,
        base,
        end
    );
    assert!(
        virt_to_phys(VirtAddr::new(entry)).is_some(),
        "kernel PE entry address is not mapped in the AP page table"
    );

    let mut addr = base & !(PAGE_SIZE - 1);
    while addr < end {
        assert!(
            virt_to_phys(VirtAddr::new(addr)).is_some(),
            "kernel PE image page {:#x} is not mapped in the AP page table",
            addr
        );
        addr = addr
            .checked_add(PAGE_SIZE)
            .expect("kernel image walk overflow");
    }
}

fn verify_patched_trampoline(code: &[u8], patch: PassedInfo) {
    verify_trampoline_bytes(code, 0, PAGEMAP_OFF);
    verify_trampoline_bytes(code, TRAMPOLINE_DATA_END, code.len());
    let installed = unsafe {
        read_unaligned((TRAMPOLINE_BASE as *const u8).add(PAGEMAP_OFF).cast::<PassedInfo>())
    };
    assert_eq!(installed, patch);
}

fn verify_trampoline_bytes(code: &[u8], start: usize, end: usize) {
    let mut idx = start;
    while idx < end {
        let actual = unsafe { read_volatile((TRAMPOLINE_BASE as *const u8).add(idx)) };
        assert_eq!(
            actual,
            code[idx],
            "AP trampoline byte mismatch at physical {:#x}",
            TRAMPOLINE_BASE + idx as u64
        );
        idx += 1;
    }
}

impl ApicImpl {
    pub fn start_aps(&self) {
        let topology = machine_info().cpu_topology();
        let apics: Vec<_> = topology
            .processors
            .iter()
            .filter(|processor| !processor.is_boot_processor)
            .copied()
            .collect();

        let ap_count = apics.len();
        set_num_cores(ap_count + 1);

        if ap_count == 0 {
            return;
        }

        // Reset boot tracker in case this is invoked again.
        AP_BOOTED.store(0, Ordering::SeqCst);

        let code = trampoline_blob();
        assert_eq!(code.len(), TRAMPOLINE_EXPECTED_LEN, "AP trampoline blob size changed");
        assert!(code.len() <= TRAMPOLINE_STEP as usize);

        const GDT_PHYS: u64 = 0x6000;
        static GDT: [u64; 3] = [0, 0x00AF_9A00_0000_FFFF, 0x00AF_9200_0000_FFFF];

        let map_start = GDT_PHYS;
        // Single trampoline at 0x8000 reused per AP.
        let map_end = TRAMPOLINE_BASE + TRAMPOLINE_STEP;
        let mut map_len = (map_end - map_start) as usize;
        map_len = (map_len + 0x0FFF) & !0x0FFF;

        unsafe {
            identity_map_kernel_page(
                PhysAddr::new(map_start).into(),
                map_len as usize,
                (PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_CACHE)
                    .into(),
            )
            .expect("map low RAM");
        }

        unsafe {
            copy_nonoverlapping(
                GDT.as_ptr() as *const u8,
                GDT_PHYS as *mut u8,
                size_of_val(&GDT),
            );
        }

        let gdtr = DescriptorTablePointer {
            base: VirtAddr::new(GDT_PHYS),
            limit: (size_of::<[u64; 3]>() - 1) as u16,
        };
        let longmode_gdt = sgdt();
        assert!(
            virt_to_phys(longmode_gdt.base).is_some(),
            "AP long-mode GDTR base is not mapped in the AP page table"
        );
        verify_kernel_image_mapped();

        // Install trampoline code once at the fixed address.
        unsafe {
            copy_nonoverlapping(code.as_ptr(), TRAMPOLINE_BASE as *mut u8, code.len());
        }
        verify_trampoline_installed(code);

        for apic in apics.iter() {
            let tramp_u64 = TRAMPOLINE_BASE;
            let tramp_phys = PhysAddr::new(tramp_u64);

            unsafe {
                let info = tramp_u64 as *mut u8;

                let (frame, _flags): (PhysFrame, u16) = Cr3::read_raw();
                let pagemap = frame.start_address().as_u64();
                assert!(
                    pagemap < FOUR_GIB,
                    "AP trampoline CR3 address {:#x} does not fit in mov cr3, eax",
                    pagemap
                );

                let temp_sp = (tramp_u64 + TRAMPOLINE_STEP - 0x10) as u32;
                assert!(
                    temp_sp <= u16::MAX as u32,
                    "AP real-mode temporary stack does not fit in 16-bit SP"
                );

                let stack_top = allocate_kernel_stack(StackSize::Medium).expect("AP stack")
                .into_permanent()
                .as_u64();
                assert!(stack_top != 0, "AP stack top is null");
                assert!(
                    virt_to_phys(VirtAddr::new(stack_top - 1)).is_some(),
                    "AP stack is not mapped in the AP page table"
                );

                let start_address = ap_simd_entry as *const () as u64;
                assert!(
                    virt_to_phys(VirtAddr::new(start_address)).is_some(),
                    "AP entry address is not mapped in the AP page table"
                );

                let patch = PassedInfo {
                    pagemap,
                    gdtr_limit: gdtr.limit,
                    gdtr_base: gdtr.base.as_u64(),
                    temp_stack: temp_sp,
                    start_stack: stack_top,
                    start_address,
                    longmode_gdtr_limit: longmode_gdt.limit,
                    longmode_gdtr_base: longmode_gdt.base.as_u64(),
                };

                write_unaligned(info.add(PAGEMAP_OFF).cast::<PassedInfo>(), patch);

                verify_patched_trampoline(code, patch);
            }

            unsafe {
                let dst = IpiDest::ApicId(apic.platform_cpu_id as u8);
                let expected = AP_BOOTED.load(Ordering::SeqCst) + 1;

                self.lapic.send_ipi(dst, IpiKind::InitAssert);
                self.lapic.wait_for_delivery();

                self.lapic.send_ipi(dst, IpiKind::InitDeassert);
                self.lapic.wait_for_delivery();

                self.lapic.send_ipi(
                    dst,
                    IpiKind::Startup {
                        vector_phys_addr: tramp_phys,
                    },
                );
                self.lapic.wait_for_delivery();

                if !wait_for_ap_booted(expected, Duration::from_millis(1)) {
                    self.lapic.send_ipi(
                        dst,
                        IpiKind::Startup {
                            vector_phys_addr: tramp_phys,
                        },
                    );
                    self.lapic.wait_for_delivery();
                }

                assert!(
                    wait_for_ap_booted(expected, Duration::from_millis(100)),
                    "AP with platform CPU id {} did not reach ap_startup",
                    apic.platform_cpu_id
                );
            }
        }

        unsafe {
            unmap_kernel_range_keep_frames_unchecked(
                VirtAddr::new(map_start).into(),
                map_len as u64,
            )
        };
    }
}

#[unsafe(no_mangle)]
extern "C" fn ap_startup() -> ! {
    CORE_LOCK.fetch_add(1, Ordering::SeqCst);
    // Signal that this AP is past the trampoline and safe to reuse it.
    // CORE_LOCK is already raised so the BSP cannot miss this AP before it
    // finishes serialized core initialization.
    AP_BOOTED.fetch_add(1, Ordering::SeqCst);
    {
        let _g = INIT_LOCK.lock();

        unsafe { PER_CPU_GDT.lock().init_gdt() };
        load_idt();

        let lapic_id = platform_cpu_id() as u32;
        init_percpu_gs(CPU_ID.fetch_add(1, Ordering::Acquire));

        unsafe {
            let lapic = LAPIC.get().expect("LAPIC is not initialized");
            lapic.init(lapic_id as u8);
            lapic.init_timer();
        }

        syscall_init();
        // Register while still holding the lock that assigned this CPU's ID.
        // Scheduler storage requires contiguous insertion order; calibration
        // can finish in a different order on each AP.
        scheduler().init_core(current_cpu_id());
    }
    // Timer storage was allocated for all CPUs before AP startup. Each AP
    // measures its own local timer without holding up the other APs.
    apic_calibrate_ticks_per_ns_via_wait(10);
    apic_program_period_ns(APIC_START_PERIOD);
    CORE_LOCK.fetch_sub(1, Ordering::SeqCst);

    while !KERNEL_INITIALIZED.load(Ordering::SeqCst) {
        spin_loop()
    }
    enable();
    loop {
        hlt();
    }
}
