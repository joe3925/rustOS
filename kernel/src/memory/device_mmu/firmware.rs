use super::{DeviceMmuDiscoveryError::MalformedFirmware, DeviceMmuDiscoveryResult};
use core::iter::FusedIterator;
use core::marker::PhantomData;

pub(crate) trait RecordHeader: Sized {
    const SIZE: usize;

    fn decode(bytes: &[u8]) -> (Self, usize);
}

pub(crate) struct Record<'a, H> {
    pub header: H,
    pub bytes: &'a [u8],
    pub offset: usize,
}

pub(crate) struct Records<'a, H> {
    bytes: &'a [u8],
    offset: usize,
    remaining_count: Option<usize>,
    header: PhantomData<H>,
}

impl<'a, H> Records<'a, H> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            offset: 0,
            remaining_count: None,
            header: PhantomData,
        }
    }

    pub fn counted(bytes: &'a [u8], offset: usize, count: usize) -> Self {
        Self {
            offset,
            remaining_count: Some(count),
            ..Self::new(bytes)
        }
    }
}

impl<'a, H: RecordHeader> Iterator for Records<'a, H> {
    type Item = DeviceMmuDiscoveryResult<Record<'a, H>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining_count == Some(0)
            || (self.remaining_count.is_none() && self.offset == self.bytes.len())
        {
            return None;
        }

        let result = (|| {
            let remaining = self.bytes.get(self.offset..).ok_or(MalformedFirmware)?;
            let prefix = remaining.get(..H::SIZE).ok_or(MalformedFirmware)?;
            let (header, length) = H::decode(prefix);
            if length < H::SIZE || length == 0 {
                return Err(MalformedFirmware);
            }
            let bytes = remaining.get(..length).ok_or(MalformedFirmware)?;
            Ok(Record {
                header,
                bytes,
                offset: self.offset,
            })
        })();

        match &result {
            Ok(record) => {
                self.offset += record.bytes.len();
                if let Some(remaining) = &mut self.remaining_count {
                    *remaining -= 1;
                }
            }
            Err(_) => self.remaining_count = Some(0),
        }
        Some(result)
    }
}

impl<H: RecordHeader> FusedIterator for Records<'_, H> {}
