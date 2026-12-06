use crate::profiling::backtrace::StackBounds;
use crate::util::boot_info;
use core::cmp::{max, min};
use core::marker::PhantomData;
use core::ptr::read_unaligned;
use core::slice::from_raw_parts;
use kernel_types::memory::Module;

#[derive(Copy, Clone)]
pub struct PeUnwindModule<'a> {
    image_base: u64,
    image_end: u64,
    pdata_base: u64,
    pdata_len: usize,
    image_lifetime: PhantomData<&'a [u8]>,
}

impl<'a> PeUnwindModule<'a> {
    pub unsafe fn from_loaded_module(module: &'a Module) -> Option<Self> {
        let pe = module.pe_info.as_ref()?;
        let pdata = pe
            .sections
            .iter()
            .find(|section| section.name == ".pdata")?;

        let image_base = module.image_base.as_u64();
        let image_end = image_base.checked_add(module.image_size)?;
        let pdata_base = image_base.checked_add(pdata.virtual_address as u64)?;
        let pdata_len = min(pdata.virtual_size, pdata.raw_size) as usize;
        let pdata_end = pdata_base.checked_add(pdata_len as u64)?;

        (pdata_end <= image_end).then_some(Self {
            image_base,
            image_end,
            pdata_base,
            pdata_len,
            image_lifetime: PhantomData,
        })
    }
    pub fn kernel() -> Option<Self> {
        let boot = boot_info();

        let image_base = boot.kernel_image_base;
        let image_end = image_base.checked_add(boot.kernel_image_size)?;

        let pdata = boot
            .kernel_sections
            .as_slice()
            .iter()
            .find(|section| section.name == *b".pdata\0\0")?;

        let pdata_len = max(pdata.virtual_size, pdata.raw_size) as usize;

        if pdata_len < 8 {
            return None;
        }

        let pdata_base = pdata.loaded_address;
        let pdata_end = pdata_base.checked_add(pdata_len as u64)?;

        if pdata_base < image_base || pdata_end > image_end {
            return None;
        }

        Some(Self {
            image_base,
            image_end,
            pdata_base,
            pdata_len,
            image_lifetime: PhantomData,
        })
    }
    pub fn image_base(&self) -> u64 {
        self.image_base
    }
    pub fn image_end(&self) -> u64 {
        self.image_end
    }
    pub fn pdata_base(&self) -> u64 {
        self.pdata_base
    }
    pub fn pdata_len(&self) -> usize {
        self.pdata_len
    }
    #[inline]
    pub fn contains(&self, address: u64) -> bool {
        address >= self.image_base && address < self.image_end
    }
}
pub fn read_image_u32(module: &PeUnwindModule, addr: u64) -> Option<u32> {
    let bytes = read_image_bytes(module, addr, 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

pub fn read_image_bytes<'a>(
    module: &'a PeUnwindModule<'_>,
    addr: u64,
    len: usize,
) -> Option<&'a [u8]> {
    let end = addr.checked_add(len as u64)?;
    if addr < module.image_base || end > module.image_end {
        return None;
    }
    Some(unsafe { from_raw_parts(addr as *const u8, len) })
}

pub fn read_stack_u64(bounds: StackBounds, addr: u64) -> Option<u64> {
    let end = addr.checked_add(8)?;
    if addr < bounds.low.as_u64() || end > bounds.high.as_u64() || (addr & 0x7) != 0 {
        return None;
    }
    Some(unsafe { read_unaligned(addr as *const u64) })
}
