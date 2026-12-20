use crate::memory::paging::mmio::map_physical_pages;
use kernel_types::memory::{KernelMapping, PhysicalMappingCache};
use x86_64::PhysAddr;
use spin::Mutex;

pub(crate) struct Ioapic {
    mapping: KernelMapping,
    gsi_base: u32,
    entry_count: u32,
    access: Mutex<()>,
}

impl Ioapic {
    pub fn new(phys: PhysAddr, gsi_base: u32) -> Result<Self, ()> {
        let mapping = map_physical_pages(
            phys.into(),
            0x3000,
            PhysicalMappingCache::Uncached,
        )
        .map_err(|_| ())?;
        let mut result = Self {
            mapping,
            gsi_base,
            entry_count: 0,
            access: Mutex::new(()),
        };
        result.entry_count = ((result.read_register(1) >> 16) & 0xff) + 1;
        Ok(result)
    }

    fn ptr(&self) -> *mut u32 {
        self.mapping.address().as_mut_ptr()
    }
    fn read_register(&self, register: u32) -> u32 {
        let _access = self.access.lock();
        unsafe {
            let ioregsel = self.ptr();
            let iowin = (self.mapping.address().as_u64() + 0x10) as *const u32;
            ioregsel.write_volatile(register);
            iowin.read_volatile()
        }
    }

    pub(super) fn owns(&self, source: u32) -> bool {
        source >= self.gsi_base && source < self.gsi_base + self.entry_count
    }

    pub fn unmask_irq(&self, source: u32, vector: u8, destination: u8, level: bool) {
        let _access = self.access.lock();
        let irq = source - self.gsi_base;
        let reg_low = 0x10 + (irq as u32) * 2;
        let reg_high = reg_low + 1;

        let low = u32::from(vector) | (u32::from(level) << 15);
        let high = (destination as u32) << 24;

        unsafe {
            let ioregsel = self.ptr();
            let iowin = (self.mapping.address().as_u64() + 0x10) as *mut u32;

            ioregsel.write_volatile(reg_high);
            iowin.write_volatile(high);

            ioregsel.write_volatile(reg_low);
            iowin.write_volatile(low);
        }
    }

    pub fn mask_irq(&self, source: u32) {
        let _access = self.access.lock();
        let irq = source - self.gsi_base;
        let reg_low = 0x10 + (irq as u32) * 2;
        unsafe {
            let ioregsel = self.ptr();
            let iowin = (self.mapping.address().as_u64() + 0x10) as *mut u32;
            ioregsel.write_volatile(reg_low);
            let low = iowin.read_volatile();
            ioregsel.write_volatile(reg_low);
            iowin.write_volatile(low | (1 << 16));
        }
    }
}
