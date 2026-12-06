use kernel_api::kernel_types::io::{DiskInfo, GptHeader, GptPartitionEntry};

fn word<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

fn crc32(bytes: &[u8], zero_header_crc: bool) -> u32 {
    let mut crc = !0u32;
    for (index, &byte) in bytes.iter().enumerate() {
        crc ^= u32::from(if zero_header_crc && (16..20).contains(&index) {
            0
        } else {
            byte
        });
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

pub struct Header {
    pub raw: GptHeader,
    pub table_offset: u64,
    pub read_bytes: usize,
    table_bytes: usize,
}

impl Header {
    pub fn decode(bytes: &[u8], disk: &DiskInfo) -> Option<Self> {
        let block = u64::from(disk.logical_block_size);
        let header_size = u32::from_le_bytes(word(bytes, 12)?) as usize;
        if block < 512
            || bytes.len() != block as usize
            || !(92..=bytes.len()).contains(&header_size)
        {
            return None;
        }
        let raw = GptHeader {
            signature: word(bytes, 0)?,
            revision: u32::from_le_bytes(word(bytes, 8)?),
            header_size: header_size as u32,
            header_crc32: u32::from_le_bytes(word(bytes, 16)?),
            _reserved: u32::from_le_bytes(word(bytes, 20)?),
            _current_lba: u64::from_le_bytes(word(bytes, 24)?),
            _backup_lba: u64::from_le_bytes(word(bytes, 32)?),
            first_usable_lba: u64::from_le_bytes(word(bytes, 40)?),
            last_usable_lba: u64::from_le_bytes(word(bytes, 48)?),
            disk_guid: word(bytes, 56)?,
            partition_entry_lba: u64::from_le_bytes(word(bytes, 72)?),
            num_partition_entries: u32::from_le_bytes(word(bytes, 80)?),
            partition_entry_size: u32::from_le_bytes(word(bytes, 84)?),
            _partition_crc32: u32::from_le_bytes(word(bytes, 88)?),
            pub_reserved_block: word(bytes, 92)?,
        };
        if raw.signature != *b"EFI PART"
            || raw.revision != 0x0001_0000
            || raw._reserved != 0
            || raw._current_lba != 1
            || raw._backup_lba != disk.total_logical_blocks.checked_sub(1)?
            || raw.partition_entry_size != 128
            || raw.num_partition_entries == 0
            || raw.first_usable_lba > raw.last_usable_lba
            || raw.partition_entry_lba < 2
            || crc32(&bytes[..header_size], true) != raw.header_crc32
        {
            return None;
        }
        disk.total_logical_blocks.checked_mul(block)?;
        let table_bytes = (raw.num_partition_entries as u64).checked_mul(128)?;
        let table_blocks = table_bytes.checked_add(block - 1)? / block;
        if raw.partition_entry_lba.checked_add(table_blocks)? > raw.first_usable_lba
            || raw.last_usable_lba >= raw._backup_lba.checked_sub(table_blocks)?
        {
            return None;
        }
        Some(Self {
            raw,
            table_offset: raw.partition_entry_lba.checked_mul(block)?,
            read_bytes: usize::try_from(table_blocks.checked_mul(block)?).ok()?,
            table_bytes: usize::try_from(table_bytes).ok()?,
        })
    }

    pub fn partitions<'a>(
        &self,
        bytes: &'a [u8],
    ) -> Option<impl Iterator<Item = GptPartitionEntry> + 'a> {
        let bytes = bytes.get(..self.table_bytes)?;
        if crc32(bytes, false) != self.raw._partition_crc32 {
            return None;
        }
        let first = self.raw.first_usable_lba;
        let last = self.raw.last_usable_lba;
        let decode = |entry: &[u8]| {
            let mut name_utf16 = [0u16; 36];
            for (name, bytes) in name_utf16.iter_mut().zip(entry[56..128].chunks_exact(2)) {
                *name = u16::from_le_bytes([bytes[0], bytes[1]]);
            }
            GptPartitionEntry {
                partition_type_guid: word(entry, 0).unwrap(),
                unique_partition_guid: word(entry, 16).unwrap(),
                first_lba: u64::from_le_bytes(word(entry, 32).unwrap()),
                last_lba: u64::from_le_bytes(word(entry, 40).unwrap()),
                _attr: u64::from_le_bytes(word(entry, 48).unwrap()),
                name_utf16,
            }
        };
        if bytes.chunks_exact(128).any(|entry| {
            let first_lba = u64::from_le_bytes(word(entry, 32).unwrap());
            let last_lba = u64::from_le_bytes(word(entry, 40).unwrap());
            entry[..16] != [0; 16] && (first_lba < first || last_lba > last || first_lba > last_lba)
        }) {
            return None;
        }
        Some(bytes.chunks_exact(128).map(decode))
    }
}
