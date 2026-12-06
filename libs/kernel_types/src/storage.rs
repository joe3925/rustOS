use core::num::NonZeroU32;

#[derive(Clone, Copy, Debug)]
pub struct PartitionGeometry {
    base_bytes: u64,
    len_bytes: u64,
    block_size: NonZeroU32,
}

impl PartitionGeometry {
    pub fn from_lbas(first: u64, last: u64, block_size: NonZeroU32) -> Option<Self> {
        let blocks = last.checked_sub(first)?.checked_add(1)?;
        Self::from_blocks(first, blocks, block_size)
    }

    pub fn from_blocks(first: u64, blocks: u64, block_size: NonZeroU32) -> Option<Self> {
        let bytes = u64::from(block_size.get());
        let base_bytes = first.checked_mul(bytes)?;
        let len_bytes = blocks.checked_mul(bytes)?;
        base_bytes.checked_add(len_bytes)?;
        Some(Self {
            base_bytes,
            len_bytes,
            block_size,
        })
    }

    pub fn len_bytes(self) -> u64 {
        self.len_bytes
    }
    pub fn blocks(self) -> u64 {
        self.len_bytes / u64::from(self.block_size.get())
    }
    pub fn block_size(self) -> NonZeroU32 {
        self.block_size
    }

    pub fn translate(self, offset: u64, len: u64) -> Option<u64> {
        if offset.checked_add(len)? > self.len_bytes {
            return None;
        }
        self.base_bytes.checked_add(offset)
    }
}

pub const EFI_SYSTEM: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];
pub const BIOS_BOOT: [u8; 16] = [
    0x48, 0x61, 0x68, 0x21, 0x49, 0x64, 0x6F, 0x6E, 0x74, 0x4E, 0x65, 0x66, 0x64, 0x45, 0x46, 0x49,
];
