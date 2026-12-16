use crate::error::KernelError;
use kernel_macros::protocol;
use crate::io::{DiskInfo, PartitionInfo};

#[protocol]
pub trait DiskInfoProtocol {
    fn query(&self) -> Result<DiskInfo, KernelError>;
}

impl DiskInfoProtocol for DiskInfo {
    fn query(&self) -> Result<DiskInfo, KernelError> {
        Ok(*self)
    }
}

#[protocol]
pub trait PartitionInfoProtocol {
    fn query(&self) -> Result<PartitionInfo, KernelError>;
}
