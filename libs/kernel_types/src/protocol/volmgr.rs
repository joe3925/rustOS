use alloc::sync::Arc;
use crate::device::{DeviceObject, Protocol, ProtocolHandle, ProtocolId};
use crate::error::KernelError;
use crate::io::PartitionInfo;

checked_protocol!(VolumeProtocol, VolumeProtocolVTable, 0x10000000000000000000000000000003, {
    partition_info() -> PartitionInfo,
});
