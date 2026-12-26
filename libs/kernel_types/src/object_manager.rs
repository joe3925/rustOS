#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OmError {
    InvalidPath,
    NotFound,
    AlreadyExists,
    NotDirectory,
    IsDirectory,
    IsSymlink,
    LoopDetected,
    Unsupported,
    OutOfMemory,
    AccessDenied,
}
