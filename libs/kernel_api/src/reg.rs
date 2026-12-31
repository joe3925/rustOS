pub use kernel_sys::{get_system_partition, is_setup_boot, system_volume_read_only};
use alloc::string::String;
use alloc::vec::Vec;
use kernel_sys::{
    reg_create_key, reg_delete_key, reg_delete_value, reg_get_value, reg_list_keys, reg_list_values,
    reg_set_value,
};
use kernel_types::error::KernelError;
use kernel_types::status::Data;

pub fn get_value(key_path: &str, name: &str) -> Option<Data> {
    unsafe { reg_get_value(key_path, name) }
}

pub async fn set_value(key_path: &str, name: &str, data: Data) -> Result<(), KernelError> {
    unsafe { reg_set_value(key_path, name, data).await }
}

pub async fn create_key(path: &str) -> Result<(), KernelError> {
    unsafe { reg_create_key(path).await }
}

pub async fn delete_key(path: &str) -> Result<bool, KernelError> {
    unsafe { reg_delete_key(path).await }
}

pub async fn delete_value(key_path: &str, name: &str) -> Result<bool, KernelError> {
    unsafe { reg_delete_value(key_path, name).await }
}

pub fn list_keys(base_path: &str) -> Result<Vec<String>, KernelError> {
    unsafe { reg_list_keys(base_path) }
}

pub fn list_values(base_path: &str) -> Result<Vec<String>, KernelError> {
    unsafe { reg_list_values(base_path) }
}

pub async unsafe fn attach_system_volume_async(read_only: bool) -> Result<(), KernelError> { unsafe {
    kernel_sys::attach_system_volume_async(read_only).await
}}
