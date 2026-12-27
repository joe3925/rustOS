use core::ops::BitOr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum OpenFlags {
    ReadOnly = 1 << 0,
    WriteOnly = 1 << 1,
    ReadWrite = 1 << 2,
    Create = 1 << 3,
    CreateNew = 1 << 4,
    Open = 1 << 5,
    WriteThrough = 1 << 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct OpenFlagsMask(pub u32);

impl OpenFlagsMask {
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    pub fn validate(self) -> Result<OpenOptions, InvalidOpenOptions> {
        const ACCESS: u32 =
            OpenFlags::ReadOnly as u32 | OpenFlags::WriteOnly as u32 | OpenFlags::ReadWrite as u32;
        const CREATION: u32 =
            OpenFlags::Create as u32 | OpenFlags::CreateNew as u32 | OpenFlags::Open as u32;
        const KNOWN: u32 = ACCESS | CREATION | OpenFlags::WriteThrough as u32;
        if self.0 & !KNOWN != 0 {
            return Err(InvalidOpenOptions::UnknownBits);
        }
        if (self.0 & ACCESS).count_ones() > 1 {
            return Err(InvalidOpenOptions::ConflictingAccess);
        }
        if (self.0 & CREATION).count_ones() > 1 {
            return Err(InvalidOpenOptions::ConflictingCreation);
        }
        Ok(OpenOptions(self))
    }

    pub const fn new() -> Self {
        Self(0)
    }

    pub const fn with(self, flag: OpenFlags) -> Self {
        Self(self.0 | flag as u32)
    }

    pub const fn contains(self, flag: OpenFlags) -> bool {
        (self.0 & flag as u32) != 0
    }

    pub const fn from_flag(flag: OpenFlags) -> Self {
        Self(flag as u32)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidOpenOptions {
    UnknownBits,
    ConflictingAccess,
    ConflictingCreation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct OpenOptions(OpenFlagsMask);

impl OpenOptions {
    pub const fn contains(self, flag: OpenFlags) -> bool {
        self.0.contains(flag)
    }
}

impl From<OpenFlags> for OpenFlagsMask {
    fn from(flag: OpenFlags) -> Self {
        Self::from_flag(flag)
    }
}

impl<T: AsRef<[OpenFlags]> + ?Sized> From<&T> for OpenFlagsMask {
    fn from(flags: &T) -> Self {
        let mut mask = Self::new();
        for &flag in flags.as_ref() {
            mask = mask.with(flag);
        }
        mask
    }
}

impl BitOr for OpenFlags {
    type Output = OpenFlagsMask;
    fn bitor(self, rhs: Self) -> OpenFlagsMask {
        OpenFlagsMask::from_flag(self).with(rhs)
    }
}

impl BitOr<OpenFlags> for OpenFlagsMask {
    type Output = OpenFlagsMask;
    fn bitor(self, rhs: OpenFlags) -> OpenFlagsMask {
        self.with(rhs)
    }
}

pub const SEEK_START: u32 = 0;
pub const SEEK_CURRENT: u32 = 1;
pub const SEEK_END: u32 = 2;
pub const FILE_DIRECTORY: u64 = 1 << 32;
pub const FILE_USE_CURSOR: u32 = 1;
