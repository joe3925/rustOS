use kernel_macros;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::fmt::Formatter;
use core::mem::take;
use core::ops::BitOr;
use crate::dma::{FromDevice, IoBuffer, ToDevice};
use crate::error::{FileErrorKind, KernelError};

#[repr(C)]
pub struct File {
    inner: core::ptr::NonNull<()>,
    drop: unsafe extern "C" fn(core::ptr::NonNull<()>),
}

unsafe impl Send for File {}

impl File {
    pub unsafe fn from_raw(
        inner: core::ptr::NonNull<()>,
        drop: unsafe extern "C" fn(core::ptr::NonNull<()>),
    ) -> Self {
        Self { inner, drop }
    }
}

impl Drop for File {
    fn drop(&mut self) {
        unsafe { (self.drop)(self.inner) };
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct FileAttribute(u8);

impl FileAttribute {
    pub const READ_ONLY: Self = Self(0x01);
    pub const HIDDEN: Self = Self(0x02);
    pub const SYSTEM: Self = Self(0x04);
    pub const VOLUME_LABEL: Self = Self(0x08);
    pub const LFN: Self = Self(0x0F);
    pub const DIRECTORY: Self = Self(0x10);
    pub const ARCHIVE: Self = Self(0x20);

    pub const fn contains(self, attributes: Self) -> bool {
        self.0 & attributes.0 == attributes.0
    }
}

impl From<FileAttribute> for u8 {
    fn from(attributes: FileAttribute) -> Self { attributes.0 }
}

impl From<u8> for FileAttribute {
    fn from(bits: u8) -> Self { Self(bits) }
}

impl BitOr for FileAttribute {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
}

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

/// A bitmask of `OpenFlags` for passing multiple flags efficiently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct OpenFlagsMask(u32);

impl OpenFlagsMask {
    pub const fn from_bits(bits: u32) -> Self { Self(bits) }

    pub fn validate(self) -> Result<OpenOptions, InvalidOpenOptions> {
        const ACCESS: u32 = OpenFlags::ReadOnly as u32 | OpenFlags::WriteOnly as u32 | OpenFlags::ReadWrite as u32;
        const CREATION: u32 = OpenFlags::Create as u32 | OpenFlags::CreateNew as u32 | OpenFlags::Open as u32;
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

impl From<InvalidOpenOptions> for KernelError {
    fn from(_: InvalidOpenOptions) -> Self {
        Self::from_parts(FileErrorKind::BadPath.into(), None, None)
    }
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

impl From<&[OpenFlags]> for OpenFlagsMask {
    fn from(flags: &[OpenFlags]) -> Self {
        let mut mask = Self::new();
        for &f in flags {
            mask = mask.with(f);
        }
        mask
    }
}

impl<const N: usize> From<&[OpenFlags; N]> for OpenFlagsMask {
    fn from(flags: &[OpenFlags; N]) -> Self {
        Self::from(flags.as_slice())
    }
}

impl From<&Vec<OpenFlags>> for OpenFlagsMask {
    fn from(flags: &Vec<OpenFlags>) -> Self {
        Self::from(flags.as_slice())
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

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsOpenParams {
    pub flags: OpenOptions,
    pub path: Path,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsOpenResult {
    pub fs_file_id: u64,
    pub is_dir: bool,
    pub size: u64,
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsCloseParams {
    pub fs_file_id: u64,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsCloseResult {
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, kernel_macros::RequestPayload)]
pub struct FsReadParams<'a> {
    pub fs_file_id: u64,
    pub offset: u64,
    pub buffer: Option<IoBuffer<'a, 'a, FromDevice>>,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsReadResult {
    pub bytes_read: usize,
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, kernel_macros::RequestPayload)]
pub struct FsWriteParams<'a> {
    pub fs_file_id: u64,
    pub offset: u64,
    pub write_through: bool,
    pub buffer: Option<IoBuffer<'a, 'a, ToDevice>>,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsWriteResult {
    pub written: usize,
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub enum FsSeekWhence {
    Set,
    Cur,
    End,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsSeekParams {
    pub fs_file_id: u64,
    pub origin: FsSeekWhence,
    pub offset: i64,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsSeekResult {
    pub pos: u64,
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsFlushParams {
    pub fs_file_id: u64,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsFlushResult {
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsCreateParams {
    pub path: Path,
    pub dir: bool,
    pub flags: OpenFlags,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsCreateResult {
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsRemoveDirParams {
    pub path: Path,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsRemoveDirResult {
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsDeleteParams {
    pub path: Path,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsDeleteResult {
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsRenameParams {
    pub src: Path,
    pub dst: Path,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsRenameResult {
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsListDirParams {
    pub path: Path,
}
#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsListDirResult {
    pub names: Option<Vec<String>>,
    pub error: Option<KernelError>,
}
#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsGetInfoParams {
    pub fs_file_id: u64,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsGetInfoResult {
    pub size: u64,
    pub is_dir: bool,
    pub attrs: u32,
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsSetLenParams {
    pub fs_file_id: u64,
    pub new_size: u64,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsSetLenResult {
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, kernel_macros::RequestPayload)]
pub struct FsAppendParams<'a> {
    pub fs_file_id: u64,
    pub buffer: Option<IoBuffer<'a, 'a, ToDevice>>,
    pub write_through: bool,
}
#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsAppendResult {
    pub written: usize,
    pub new_size: u64,
    pub error: Option<KernelError>,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsZeroRangeParams {
    pub fs_file_id: u64,
    pub offset: u64,
    pub len: u64,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload)]
pub struct FsZeroRangeResult {
    pub error: Option<KernelError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    InvalidSymlink,
    InvalidComponent,
    MissingBase,
}

impl From<PathError> for KernelError {
    fn from(_: PathError) -> Self {
        Self::from_parts(FileErrorKind::BadPath.into(), None, None)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(C)]
pub struct Path {
    symlink: Option<char>,
    components: Vec<Span>,
    raw: String,
}

impl Path {
    pub fn symlink(&self) -> Option<char> {
        self.symlink
    }

    pub fn components(&self) -> &[Span] {
        &self.components
    }

    pub fn from_symlink(d: char) -> Result<Self, PathError> {
        if !d.is_ascii_alphabetic() {
            return Err(PathError::InvalidSymlink);
        }

        Ok(Self::empty_with_symlink(Some(d)))
    }

    pub fn from_string(raw: &str) -> Result<Self, PathError> {
        Self::from_string_owned(raw.to_string())
    }

    pub fn from_string_owned(raw: String) -> Result<Self, PathError> {
        if raw.contains('\0') {
            return Err(PathError::InvalidComponent);
        }
        if raw.contains(':')
            && !(raw.as_bytes().get(1) == Some(&b':')
                && raw.as_bytes()[0].is_ascii_alphabetic()
                && !raw[2..].contains(':'))
        {
            return Err(PathError::InvalidSymlink);
        }
        let mut bytes = raw.into_bytes();
        let symlink = (bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic())
            .then(|| bytes[0] as char);
        let mut read = if symlink.is_some() { 2 } else { 0 };
        let mut write = read;
        let mut components = Vec::new();
        if symlink.is_some() {
            if bytes.len() == 2 {
                bytes.push(b'/');
                read = 3;
            } else if matches!(bytes[read], b'/' | b'\\') {
                read += 1;
            } else {
                bytes.insert(read, b'/');
                read += 1;
            }
            bytes[write] = b'/';
            write += 1;
        }
        while read < bytes.len() {
            if matches!(bytes[read], b'/' | b'\\') {
                read += 1;
                continue;
            }
            let start = read;
            while read < bytes.len() && !matches!(bytes[read], b'/' | b'\\') {
                read += 1;
            }
            if !components.is_empty() {
                bytes[write] = b'/';
                write += 1;
            }
            let length = read - start;
            bytes.copy_within(start..read, write);
            components.push(Span { start: write, end: write + length });
            write += length;
        }
        bytes.truncate(write);
        Ok(Self {
            symlink,
            components,
            raw: String::from_utf8(bytes).expect("path normalization preserves UTF-8"),
        })
    }

    pub fn parse(raw: &str, base: Option<&Self>) -> Result<Self, PathError> {
        if raw.contains('\0') {
            return Err(PathError::InvalidComponent);
        }
        let bytes = raw.as_bytes();

        if bytes.len() >= 2 && bytes[1] == b':' && (bytes[0] as char).is_ascii_alphabetic() {
            let drive = bytes[0] as char;

            if bytes.len() == 2 {
                return Self::from_symlink(drive);
            }

            if bytes.get(2) == Some(&b'\\') || bytes.get(2) == Some(&b'/') {
                Self::from_string(raw)
            } else if let Some(base) = base {
                let mut out = base.clone();
                out.set_symlink(Some(drive));
                out.join(&raw[2..])
            } else {
                Err(PathError::MissingBase)
            }
        } else if bytes.first() == Some(&b'\\') || bytes.first() == Some(&b'/') {
            if let Some(base) = base {
                Self::empty_with_symlink(base.symlink).join(&raw[1..])
            } else {
                Err(PathError::MissingBase)
            }
        } else if let Some(base) = base {
            base.clone().join(raw)
        } else {
            Err(PathError::MissingBase)
        }
    }

    pub fn join(mut self, rel: &str) -> Result<Self, PathError> {
        if rel.contains(['\0', ':']) {
            return Err(PathError::InvalidComponent);
        }
        for comp in rel.split(['\\', '/']) {
            match comp {
                "" | "." => {}
                ".." => {
                    self.pop_in_place();
                }
                _ => {
                    self.push_in_place(comp);
                }
            }
        }

        Ok(self)
    }

    pub fn push(&mut self, comp: &str) -> Result<(), PathError> {
        if comp.is_empty() {
            return Ok(());
        }

        if comp == "." || comp == ".." {
            return Err(PathError::InvalidComponent);
        }

        if comp
            .as_bytes()
            .iter()
            .any(|&byte| matches!(byte, b'/' | b'\\' | b':' | 0))
        {
            return Err(PathError::InvalidComponent);
        }

        self.push_in_place(comp);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<String> {
        let span = self.components.pop()?;
        let component = self.span_str(span).to_string();

        let new_len = self
            .components
            .last().copied()
            .map_or_else(|| self.prefix_len(), |last| last.end);

        self.raw.truncate(new_len);

        Some(component)
    }

    pub fn parent(&self) -> Option<Self> {
        if self.components.is_empty() {
            return None;
        }

        let mut out = self.clone();
        out.pop_in_place();
        Some(out)
    }

    pub fn file_name(&self) -> Option<&str> {
        self.components.last().copied().map(|span| self.span_str(span))
    }

    pub fn with_symlink(mut self, symlink: Option<char>) -> Result<Self, PathError> {
        if symlink.is_some_and(|drive| !drive.is_ascii_alphabetic()) {
            return Err(PathError::InvalidSymlink);
        }
        self.set_symlink(symlink);
        Ok(self)
    }

    pub fn normalize(&mut self) {
        if self.components.is_empty() {
            return;
        }

        let old_raw = take(&mut self.raw);
        let old_components = take(&mut self.components);

        let mut kept = Vec::new();

        for span in old_components {
            self.validate_span(&old_raw, span, "normalize");

            let component = &old_raw[span.start..span.end];

            match component {
                "." => {}
                ".." => {
                    kept.pop();
                }
                _ => {
                    kept.push(span);
                }
            }
        }

        self.components.clear();
        self.write_prefix();

        for span in kept {
            self.push_in_place(&old_raw[span.start..span.end]);
        }
    }

    pub fn as_str(&self) -> &str {
        self.raw.as_str()
    }

    fn span_str(&self, span: Span) -> &str {
        if span.start > span.end || span.end > self.raw.len() {
            panic!(
                "Path invariant violated: span {:?} not within raw len {} ('{}')",
                span,
                self.raw.len(),
                self.raw
            );
        }

        &self.raw[span.start..span.end]
    }

    fn empty_with_symlink(symlink: Option<char>) -> Self {
        let mut path = Self {
            symlink,
            components: Vec::new(),
            raw: String::new(),
        };

        path.write_prefix();
        path
    }

    fn prefix_len(&self) -> usize {
        if self.symlink.is_some() { 3 } else { 0 }
    }

    fn write_prefix(&mut self) {
        if let Some(drive) = self.symlink {
            self.raw.push(drive);
            self.raw.push(':');
            self.raw.push('/');
        }
    }

    fn push_in_place(&mut self, comp: &str) {
        if !self.components.is_empty() {
            self.raw.push('/');
        }

        let start = self.raw.len();
        self.raw.push_str(comp);
        let end = self.raw.len();

        self.components.push(Span { start, end });
    }

    fn pop_in_place(&mut self) -> bool {
        if self.components.pop().is_none() {
            return false;
        }

        let new_len = self
            .components
            .last().copied()
            .map_or_else(|| self.prefix_len(), |last| last.end);

        self.raw.truncate(new_len);
        true
    }

    fn set_symlink(&mut self, symlink: Option<char>) {
        if self.symlink == symlink {
            return;
        }

        let old_raw = take(&mut self.raw);
        let old_components = take(&mut self.components);

        self.symlink = symlink;
        self.write_prefix();

        for span in old_components {
            self.validate_span(&old_raw, span, "set_symlink");
            self.push_in_place(&old_raw[span.start..span.end]);
        }
    }

    fn validate_span(&self, raw: &str, span: Span, operation: &str) {
        if span.start > span.end || span.end > raw.len() {
            panic!(
                "Path invariant violated in {}: span {:?} not within raw len {} ('{}')",
                operation,
                span,
                raw.len(),
                raw
            );
        }
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for Path {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}
