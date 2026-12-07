use alloc::sync::Arc;
use crate::device::{DeviceObject, Protocol, ProtocolHandle, ProtocolId};
use crate::error::KernelError;
use crate::io::{DiskInfo, PartitionInfo};

checked_protocol!(DiskInfoProtocol, DiskInfoProtocolVTable, 0x10000000000000000000000000000001, {
    query() -> DiskInfo,
});

checked_protocol!(PartitionInfoProtocol, PartitionInfoProtocolVTable, 0x10000000000000000000000000000002, {
    query() -> PartitionInfo,
});
