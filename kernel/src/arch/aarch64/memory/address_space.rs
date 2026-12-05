use aarch64_cpu::asm::barrier::{ISH, ISHST, SY, dsb, isb};
use aarch64_cpu::registers::{Readable, TCR_EL1, TTBR0_EL1, TTBR1_EL1, Writeable};
use core::arch::asm;
use core::mem::size_of;
use crate::memory::paging::mmio::map_physical_pages;
use crate::platform::{AddressSpacePlatform, PageTableFrameAllocator};
use crate::util::boot_info;
use kernel_types::arch::AddressSpaceRoot;
use kernel_types::memory::PhysicalMappingCache;
use kernel_types::status::PageMapError;
use spin::Once;
use super::super::cpu::startup_tcr;
use super::super::platform::Aarch64Platform;

static KERNEL_ROOT: Once<AddressSpaceRoot> = Once::new();

impl AddressSpacePlatform for Aarch64Platform {
    fn init_kernel_root() {
        assert_eq!(boot_info().arch_info.granule_shift, 12);
        assert!(boot_info().arch_info.output_addr_bits <= 48);
        let root = unsafe { AddressSpaceRoot::from_raw(boot_info().arch_info.root_table) };
        assert_eq!(root_from_ttbr(TTBR1_EL1.get()), root);
        let tcr = startup_tcr(TCR_EL1.get());
        let tcr_changed = TCR_EL1.get() != tcr;
        if tcr_changed {
            TCR_EL1.set(tcr);
            isb(SY);
        }
        if tcr_changed || root_from_ttbr(TTBR0_EL1.get()) != root {
            unsafe { Self::switch_root(root) };
        }
        KERNEL_ROOT.call_once(|| root);
    }

    fn kernel_root() -> AddressSpaceRoot {
        *KERNEL_ROOT
            .get()
            .expect("kernel address-space root is not initialized")
    }

    fn current_root() -> AddressSpaceRoot {
        let ttbr = {
            #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
            unsafe { TTBR0_EL1.get() }
        };
        root_from_ttbr(ttbr)
    }

    unsafe fn switch_root(root: AddressSpaceRoot) {
        assert_eq!(root.as_u64() & (root_table_size() - 1), 0);
        let mask = ((1u64 << 48) - 1) & !(root_table_size() - 1);
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe {
            let ttbr0_controls = TTBR0_EL1.get() & !mask;
            let ttbr1_controls = TTBR1_EL1.get() & !mask;
            dsb(ISHST);
            TTBR0_EL1.set(root.as_u64() | ttbr0_controls);
            TTBR1_EL1.set(root.as_u64() | ttbr1_controls);
            isb(SY);
        }
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            asm!("tlbi vmalle1is", options(nostack, preserves_flags));
        }
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe {
            dsb(ISH);
            isb(SY);
        }
    }

    fn create_user_root<A: PageTableFrameAllocator>(
        allocator: &mut A,
    ) -> Result<AddressSpaceRoot, PageMapError> {
        let kernel_table_address = boot_info()
            .arch_info
            .physical_memory_offset
            .checked_add(Self::kernel_root().as_u64())
            .ok_or(PageMapError::TranslationFailed())?;

        let root_phys = allocator
            .allocate_page_table_frame()
            .ok_or(PageMapError::NoMemory())?;
        let table_size = root_table_size();

        if root_phys.as_u64() & (table_size - 1) != 0 {
            allocator.free_page_table_frame(root_phys);
            return Err(PageMapError::TranslationFailed());
        }

        let root_virt = match map_physical_pages(
            root_phys,
            table_size,
            PhysicalMappingCache::Cached,
        ) {
            Ok(root_virt) => root_virt,
            Err(error) => {
                allocator.free_page_table_frame(root_phys);
                return Err(error);
            }
        };

        unsafe {
            root_virt.address()
                .as_mut_ptr::<u8>()
                .write_bytes(0, table_size as usize);
        }

        let entries = table_size as usize / size_of::<u64>();
        let kernel_table = kernel_table_address as *const u64;
        let new_table = root_virt.address().as_mut_ptr::<u64>();
        for index in entries / 2..entries {
            unsafe { new_table.add(index).write(kernel_table.add(index).read()) };
        }

        Ok(unsafe { AddressSpaceRoot::from_raw(root_phys.as_u64()) })
    }

    unsafe fn destroy_user_root<A: PageTableFrameAllocator>(
        root: AddressSpaceRoot,
        allocator: &mut A,
    ) -> Result<(), PageMapError> {
        if root == Self::current_root() || root == Self::kernel_root() {
            return Err(PageMapError::TranslationFailed());
        }
        allocator.free_page_table_frame(root.physical_address());
        Ok(())
    }
}

fn root_from_ttbr(ttbr: u64) -> AddressSpaceRoot {
    unsafe { AddressSpaceRoot::from_raw(ttbr & root_address_mask()) }
}

fn root_table_size() -> u64 {
    1u64 << boot_info().arch_info.granule_shift
}

fn root_address_mask() -> u64 {
    let output_bits = boot_info().arch_info.output_addr_bits;
    let address_mask = if output_bits == 64 {
        u64::MAX
    } else {
        (1u64 << output_bits) - 1
    };
    address_mask & !(root_table_size() - 1)
}
