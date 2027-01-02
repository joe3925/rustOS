pub const ERR_FLAG: u64 = 1u64 << 63;
#[inline]
pub const fn is_err(v: u64) -> bool {
    (v & ERR_FLAG) != 0
}
#[inline]
pub const fn err_class(v: u64) -> u16 {
    ((v >> 48) & 0x7FFF) as u16
}
#[inline]
pub const fn err_code(v: u64) -> u16 {
    ((v >> 32) & 0xFFFF) as u16
}
#[inline]
pub const fn err_arg(v: u64) -> u32 {
    (v & 0xFFFF_FFFF) as u32
}

macro_rules! syscall_errors {
    ($($class:ident = $id:literal => $ty:ident { $($code:ident = $value:literal,)* })*) => {
        #[repr(u16)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ErrClass {
            $($class = $id,)*
        }

        $(
            #[repr(u16)]
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            pub enum $ty {
                $($code = $value,)*
            }
        )*

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum SyscallError {
            $($class($ty, u32),)*
        }

        impl SyscallError {
            pub const fn encode(self) -> u64 {
                let (class, code, arg) = match self {
                    $(Self::$class(code, arg) => (ErrClass::$class, code as u16, arg),)*
                };
                ERR_FLAG | ((class as u64) << 48) | ((code as u64) << 32) | arg as u64
            }

            pub const fn decode(raw: u64) -> Option<Self> {
                if !is_err(raw) {
                    return None;
                }
                let arg = err_arg(raw);
                match (err_class(raw), err_code(raw)) {
                    $($(($id, $value) => Some(Self::$class($ty::$code, arg)),)*)*
                    _ => None,
                }
            }
        }
    };
}

syscall_errors! {
    Common = 0x0001 => CommonErr {
        InvalidPtr = 1,
        InvalidHandle = 2,
        BufferTooSmall = 3,
        NotImplemented = 4,
        AccessDenied = 5,
        Closed = 6,
        InterruptContext = 7,
        AlreadyComplete = 8,
        DomainUnavailable = 9,
        ResourceExhausted = 10,
        PublicationFailed = 11,
        Unavailable = 12,
    }
    TaskClass = 0x0002 => TaskErr {
        NotFound = 1,
    }
    File = 0x0003 => FileErr {
        PathInvalid = 1,
        Io = 2,
        NotFound = 3,
        ReadZeroLen = 4,
        AllocFailed = 5,
        MapFailed = 6,
        WriteFailed = 7,
        DeleteFailed = 8,
        InvalidImage = 9,
    }
    Message = 0x0004 => MsgErr {
        UnsupportedTargetType = 4,
        NoMessageInQueue = 5,
        DeliveryFailed = 6,
        QueueFull = 7,
    }
    Program = 0x0005 => ProgErr {
        NotFound = 1,
    }
    Memory = 0x0006 => MemErr {
        MapFailed = 1,
        AllocFailed = 2,
        InvalidRange = 3,
        RangePinned = 4,
    }
    Exception = 0x0007 => ExceptionErr {
        Inactive = 1,
        InvalidContext = 2,
        UnsupportedVersion = 3,
        Noncontinuable = 4,
        InvalidRecord = 5,
    }
    Registry = 0x0008 => RegistryErr {
        InvalidData = 1,
        KeyAlreadyExists = 2,
        PersistenceFailed = 3,
    }
}

#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileStatus {
    AlreadyExists = 1,
    PathNotFound = 2,
    UnknownFailure = 3,
    NoBuffer = 4,
    BufferError = 5,
    FilesystemError = 6,
    NotFat = 8,
    DriveNotFound = 9,
    IncompatibleFlags = 10,
    CorruptFilesystem = 11,
    InternalError = 12,
    BadPath = 13,
    AccessDenied = 14,
    NoSpace = 15,
    FileTooLarge = 16,
}

pub const IO_STATUS_SUCCESS: u64 = 0;
pub const IO_STATUS_TIMEOUT: u64 = 0xC000_00B5;
pub const IO_STATUS_CANCELLED: u64 = 0xC000_0120;
pub const IO_STATUS_INVALID_PARAMETER: u64 = 0xC000_000D;
pub const IO_STATUS_INVALID_HANDLE: u64 = 0xC000_0008;
pub const IO_STATUS_BUFFER_TOO_SMALL: u64 = 0xC000_0023;
pub const IO_STATUS_NO_MEMORY: u64 = 0xC000_0017;
pub const IO_STATUS_NOT_SUPPORTED: u64 = 0xC000_00BB;
pub const IO_STATUS_DEVICE_ERROR: u64 = 0xC000_0185;
pub const IO_STATUS_FILE_ERROR_BASE: u64 = 0x0003_0000;
pub const IO_STATUS_MESSAGE_ERROR_BASE: u64 = 0x0004_0000;
pub const IO_STATUS_QUEUE_FULL: u64 = IO_STATUS_MESSAGE_ERROR_BASE | MsgErr::QueueFull as u64;

pub const WAIT_WOKEN: u64 = 0;
pub const WAIT_CHANGED: u64 = 1;
pub const WAIT_TIMEOUT: u64 = 2;
