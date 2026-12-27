use alloc::string::String;
use alloc::vec::Vec;
use kernel_sys::{
    file_open, fs_list_dir, fs_make_dir, fs_remove_dir, vfs_notify_label_published,
    vfs_notify_label_unpublished,
};
use kernel_types::error::KernelError;
use kernel_types::fs::{File, Path};
use user_types::fs::OpenFlagsMask;

pub use kernel_types::fs::*;
pub async fn open(path: &Path, flags: impl Into<OpenFlagsMask>) -> Result<File, KernelError> {
    unsafe { file_open(path, flags.into()).await }
}

pub async fn list_dir(path: &Path) -> Result<Vec<String>, KernelError> {
    unsafe { fs_list_dir(path).await }
}

pub async fn make_dir(path: &Path) -> Result<(), KernelError> {
    unsafe { fs_make_dir(path).await }
}

pub async fn remove_dir(path: &Path) -> Result<(), KernelError> {
    unsafe { fs_remove_dir(path).await }
}

pub fn notify_label_published(label: &str, symlink: &str) {
    unsafe {
        vfs_notify_label_published(
            label.as_ptr(),
            label.len(),
            symlink.as_ptr(),
            symlink.len(),
        );
    }
}

pub fn notify_label_unpublished(label: &str) {
    unsafe { vfs_notify_label_unpublished(label.as_ptr(), label.len()) }
}
