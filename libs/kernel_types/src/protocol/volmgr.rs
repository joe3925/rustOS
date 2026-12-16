use crate::error::KernelError;
use kernel_macros::protocol;
use crate::io::PartitionInfo;

#[protocol]
pub trait VolumeProtocol {
    fn partition_info(&self) -> Result<PartitionInfo, KernelError>;
}
