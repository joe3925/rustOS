use alloc::sync::{Arc, Weak};
use core::fmt;
use core::fmt::{Debug, Formatter};
use core::sync::atomic::{AtomicU64, Ordering};
use crate::{
    EvtFsAppend, EvtFsClose, EvtFsCreate, EvtFsDelete, EvtFsFlush, EvtFsGetInfo, EvtFsOpen,
    EvtFsRead, EvtFsReadDir, EvtFsRemoveDir, EvtFsRename, EvtFsSeek, EvtFsSetLen, EvtFsWrite,
    EvtFsZeroRange, EvtIoDeviceControl, EvtIoFlush, EvtIoFlushDirty, EvtIoFlushOwner, EvtIoRead,
    EvtIoWrite, for_each_fs_operation,
};
use crate::async_ffi::AbiFuture;
use crate::device::{DevNode, DeviceObject, StackSnapshot};
use crate::error::{DriverErrorKind, KernelError};
use crate::pnp::DriverStep;
use crate::request::{
    DeviceControl, Flush, FlushDirty, FlushOwner, Fs, FsAppend, FsClose, FsCreate, FsDelete,
    FsFlush, FsGetInfo, FsOpen, FsRead, FsReadDir, FsRemoveDir, FsRename, FsSeek, FsSetLen, FsWrite,
    FsZeroRange, Read, RequestBatch, Write,
};
use kernel_sync::queues::waiter_queue::RawWaiterQueue;

pub const IOCTL_DRIVE_IDENTIFY: u32 = 0xB000_0004;
pub const IOCTL_MOUNTMGR_UNMOUNT: u32 = 0x4D4D_0002;
pub const IOCTL_MOUNTMGR_QUERY: u32 = 0x4D4D_0003;
pub const IOCTL_MOUNTMGR_RESYNC: u32 = 0x4D4D_0004;
pub const IOCTL_MOUNTMGR_LIST_FS: u32 = 0x4D4D_0005;

#[repr(C)]
#[derive(Clone, Debug)]
pub enum IoTarget<D = Weak<DeviceObject>, N = Weak<DevNode>> {
    Top(N),
    Below(D, u64),
    Exact(D, u64),
}

impl IoTarget {
    pub fn top(node: &Arc<DevNode>) -> Self {
        Self::Top(Arc::downgrade(node))
    }

    pub fn below(device: &Arc<DeviceObject>) -> Self {
        Self::Below(Arc::downgrade(device), device.generation())
    }

    pub fn exact(device: &Arc<DeviceObject>) -> Self {
        Self::Exact(Arc::downgrade(device), device.generation())
    }

    pub fn resolve(&self) -> Result<Arc<DeviceObject>, DriverErrorKind> {
        self.into_target()?.resolve_device()
    }

    pub fn cached(self) -> CachedIoTarget {
        let (layers, index) = match (&self).resolve_route() {
            Ok(IoRoute::Stack { layers, index }) => (Arc::downgrade(&layers), index),
            _ => (Weak::new(), 0),
        };
        CachedIoTarget { target: self, layers, index }
    }
}

#[derive(Debug)]
pub struct CachedIoTarget {
    target: IoTarget,
    layers: Weak<StackSnapshot>,
    index: usize,
}

pub enum IoRoute {
    Single(Arc<DeviceObject>),
    Stack { layers: Arc<StackSnapshot>, index: usize },
}

impl IoTarget<Arc<DeviceObject>, Arc<DevNode>> {
    pub fn downgrade(&self) -> IoTarget {
        match self {
            Self::Top(node) => IoTarget::top(node),
            Self::Below(device, generation) => IoTarget::Below(Arc::downgrade(device), *generation),
            Self::Exact(device, generation) => IoTarget::Exact(Arc::downgrade(device), *generation),
        }
    }

    pub fn resolve_stack(&self) -> Result<IoRoute, DriverErrorKind> {
        let missing = DriverErrorKind::NoSuchDevice;
        let (layers, index) = match self {
            Self::Top(node) => {
                let layers = node.stack.read().as_ref().ok_or(missing)?.snapshot();
                let index = layers.len().checked_sub(1).ok_or(missing)?;
                (layers, index)
            }
            Self::Below(device, generation) | Self::Exact(device, generation) => {
                if device.is_removed() || device.generation() != *generation {
                    return Err(missing);
                }
                let below = matches!(self, Self::Below(..));
                let Some(node) = device.devnode() else {
                    return if below { Err(missing) } else { Ok(IoRoute::Single(device.clone())) };
                };
                let layers = node.stack.read().as_ref().ok_or(missing)?.snapshot_for(device);
                let anchor = layers.iter().position(|layer| Arc::ptr_eq(&layer.device, device))
                    .ok_or(missing)?;
                let index = if below { anchor.checked_sub(1).ok_or(missing)? } else { anchor };
                (layers, index)
            }
        };
        Ok(IoRoute::Stack { layers, index })
    }

    pub fn resolve_device(&self) -> Result<Arc<DeviceObject>, DriverErrorKind> {
        if let Self::Exact(device, generation) = self {
            if device.is_removed() || device.generation() != *generation {
                return Err(DriverErrorKind::NoSuchDevice);
            }
            return Ok(device.clone());
        }
        match self.resolve_stack()? {
            IoRoute::Single(device) => Ok(device),
            IoRoute::Stack { layers, index } => Ok(layers[index].device.clone()),
        }
    }
}

impl From<&Arc<DeviceObject>> for IoTarget {
    fn from(device: &Arc<DeviceObject>) -> Self {
        Self::exact(device)
    }
}

impl From<Arc<DeviceObject>> for IoTarget {
    fn from(device: Arc<DeviceObject>) -> Self {
        Self::exact(&device)
    }
}

impl From<&Arc<DeviceObject>> for IoTarget<Arc<DeviceObject>, Arc<DevNode>> {
    fn from(device: &Arc<DeviceObject>) -> Self {
        Self::Exact(device.clone(), device.generation())
    }
}

pub trait IoTargetSource {
    fn into_target(self) -> Result<IoTarget<Arc<DeviceObject>, Arc<DevNode>>, DriverErrorKind>;

    fn resolve_route(self) -> Result<IoRoute, DriverErrorKind>
    where
        Self: Sized,
    {
        self.into_target()?.resolve_stack()
    }

    fn resolve_target(self) -> Result<Arc<DeviceObject>, DriverErrorKind>
    where
        Self: Sized,
    {
        self.into_target()?.resolve_device()
    }
}

impl IoTargetSource for &CachedIoTarget {
    fn into_target(self) -> Result<IoTarget<Arc<DeviceObject>, Arc<DevNode>>, DriverErrorKind> {
        (&self.target).into_target()
    }

    #[inline]
    fn resolve_route(self) -> Result<IoRoute, DriverErrorKind> {
        let index = self.index;
        if let Some(layers) = self.layers.upgrade()
            && layers.current.load(Ordering::Acquire)
        {
            let anchor = match &self.target {
                IoTarget::Top(_) => None,
                IoTarget::Below(_, generation) => Some((&layers[index + 1].device, *generation)),
                IoTarget::Exact(_, generation) => Some((&layers[index].device, *generation)),
            };
            if let Some((device, generation)) = anchor
                && (device.is_removed() || device.generation() != generation)
            {
                return Err(DriverErrorKind::NoSuchDevice);
            }
            return Ok(IoRoute::Stack { layers, index });
        }
        (&self.target).resolve_route()
    }
}

impl IoTargetSource for &IoTarget {
    fn into_target(self) -> Result<IoTarget<Arc<DeviceObject>, Arc<DevNode>>, DriverErrorKind> {
        let missing = DriverErrorKind::NoSuchDevice;
        Ok(match self {
            IoTarget::Top(node) => IoTarget::Top(node.upgrade().ok_or(missing)?),
            IoTarget::Below(device, generation) => IoTarget::Below(device.upgrade().ok_or(missing)?, *generation),
            IoTarget::Exact(device, generation) => IoTarget::Exact(device.upgrade().ok_or(missing)?, *generation),
        })
    }
}

impl IoTargetSource for IoTarget {
    fn into_target(self) -> Result<IoTarget<Arc<DeviceObject>, Arc<DevNode>>, DriverErrorKind> {
        (&self).into_target()
    }
}

impl IoTargetSource for Arc<DeviceObject> {
    fn into_target(self) -> Result<IoTarget<Arc<DeviceObject>, Arc<DevNode>>, DriverErrorKind> {
        let generation = self.generation();
        Ok(IoTarget::Exact(self, generation))
    }
}

impl IoTargetSource for &Arc<DeviceObject> {
    fn into_target(self) -> Result<IoTarget<Arc<DeviceObject>, Arc<DevNode>>, DriverErrorKind> {
        Ok(self.into())
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, kernel_macros::ProtocolType)]
pub struct GptHeader {
    pub signature: [u8; 8],
    pub revision: u32,
    pub header_size: u32,
    pub header_crc32: u32,
    pub _reserved: u32,
    pub _current_lba: u64,
    pub _backup_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_guid: [u8; 16],
    pub partition_entry_lba: u64,
    pub num_partition_entries: u32,
    pub partition_entry_size: u32,
    pub _partition_crc32: u32,
    pub pub_reserved_block: [u8; 420],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, kernel_macros::RequestPayload, kernel_macros::ProtocolType)]
pub struct DiskInfo {
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    pub total_logical_blocks: u64,
    pub total_bytes_low: u64,
    pub total_bytes_high: u64,
    pub read_only: bool,
}

#[repr(C)]
#[derive(Debug, Clone, kernel_macros::RequestPayload, kernel_macros::ProtocolType)]
pub struct PartitionInfo {
    pub disk: DiskInfo,
    pub gpt_header: Option<GptHeader>,
    pub gpt_entry: Option<GptPartitionEntry>,
}

#[repr(C)]
#[derive(Clone, Copy, kernel_macros::RequestPayload)]
pub struct BlkRead {
    pub lba: u64,
    pub sectors: u32,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, kernel_macros::ProtocolType)]
pub struct GptPartitionEntry {
    pub partition_type_guid: [u8; 16],
    pub unique_partition_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    pub _attr: u64,
    pub name_utf16: [u16; 36],
}

#[repr(C)]
pub struct IoHandler<T> {
    pub handler: T,
    /// 0 = unlimited, 1 = serialized, >1 = bounded async queue depth
    pub depth: usize,
    pub running_request: AtomicU64,
    pub waiters: RawWaiterQueue,
}

impl<T> Debug for IoHandler<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoHandler")
            .field("depth", &self.depth)
            .finish()
    }
}

impl<T> IoHandler<T> {
    #[inline]
    pub fn new(handler: T, depth: u32) -> Self {
        IoHandler {
            handler,
            depth: depth as usize,
            running_request: AtomicU64::new(0),
            waiters: RawWaiterQueue::new(),
        }
    }
}

pub trait DeviceRead {
    const DEPTH: u32 = 0;

    extern "C" fn handler<'a, 'io>(
        dev: &'a Arc<DeviceObject>,
        req: RequestBatch<'a, Read<'io>>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
}

pub trait DeviceWrite {
    const DEPTH: u32 = 0;

    extern "C" fn handler<'a, 'io>(
        dev: &'a Arc<DeviceObject>,
        req: RequestBatch<'a, Write<'io>>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
}

pub trait DeviceFlush {
    const DEPTH: u32 = 0;

    extern "C" fn handler<'a>(
        dev: &'a Arc<DeviceObject>,
        req: &'a mut Flush,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
}

pub trait DeviceFlushDirty {
    const DEPTH: u32 = 0;

    extern "C" fn handler<'a>(
        dev: &'a Arc<DeviceObject>,
        req: &'a mut FlushDirty,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
}

pub trait DeviceFlushOwner {
    const DEPTH: u32 = 0;

    extern "C" fn handler<'a>(
        dev: &'a Arc<DeviceObject>,
        req: &'a mut FlushOwner,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
}

pub trait DeviceControlHandler {
    const DEPTH: u32 = 0;

    extern "C" fn handler<'a, 'data>(
        dev: &'a Arc<DeviceObject>,
        req: &'a mut DeviceControl<'data>,
    ) -> AbiFuture<'a, Result<DriverStep, KernelError>>;
}

#[repr(C)]
#[derive(Debug)]
pub struct HandlerSlot<T> {
    handler: Option<IoHandler<T>>,
}

impl<T> HandlerSlot<T> {
    #[inline]
    pub const fn empty() -> Self {
        Self { handler: None }
    }

    #[inline]
    pub fn as_handler(&self) -> Option<&IoHandler<T>> {
        self.handler.as_ref()
    }

    #[inline]
    pub fn set(&mut self, handler: T) {
        self.set_with_depth(handler, 0);
    }

    #[inline]
    pub fn set_with_depth(&mut self, handler: T, depth: u32) {
        self.handler = Some(IoHandler::new(handler, depth));
    }

    #[inline]
    pub fn clear(&mut self) {
        self.handler = None;
    }
}

macro_rules! define_fs_io_operations {
    (
        $(
            $field:ident {
                op: $op:ident,
                params: $params:ty,
                result: $result:ty,
                handler: $handler:ty,
                method: $method:ident,
                depth: $depth:ident = $default_depth:expr
            }
        ),+ $(,)?
    ) => {
        pub trait FileSystem {
            $(
                const $depth: u32 = $default_depth;

                extern "C" fn $method<'a, 'data>(
                    dev: &'a Arc<DeviceObject>,
                    req: &'a mut Fs<'data, $op>,
                ) -> AbiFuture<'a, Result<DriverStep, crate::error::KernelError>>;
            )+
        }

        #[repr(C)]
        #[derive(Debug)]
        pub struct FsOps {
            $(pub $field: HandlerSlot<$handler>,)+
        }

        impl FsOps {
            pub const fn empty() -> Self {
                Self {
                    $($field: HandlerSlot::empty(),)+
                }
            }
        }

        impl Default for FsOps {
            fn default() -> Self {
                Self::empty()
            }
        }

        #[repr(C)]
        #[derive(Debug)]
        pub struct FsSlot {
            ops: Option<FsOps>,
        }

        impl FsSlot {
            #[inline]
            pub const fn empty() -> Self {
                Self { ops: None }
            }

            #[inline]
            pub fn as_ops(&self) -> Option<&FsOps> {
                self.ops.as_ref()
            }

            #[inline]
            pub fn register<T>(&mut self)
            where
                T: FileSystem + 'static,
            {
                let mut ops = FsOps::empty();
                $(ops.$field.set_with_depth(T::$method, T::$depth);)+
                self.ops = Some(ops);
            }

            #[inline]
            pub fn clear(&mut self) {
                self.ops = None;
            }
        }

        impl Default for FsSlot {
            fn default() -> Self {
                Self::empty()
            }
        }
    };
}

for_each_fs_operation!(define_fs_io_operations);

macro_rules! define_device_ops {
    (
        $(
            $field:ident {
                op: $op:ident,
                slot: $slot:ident,
                handler: $handler:ty,
                trait: $trait:path
            }
        ),+ $(,)?
    ) => {
        $(
            pub enum $op {}
            pub type $slot = HandlerSlot<$handler>;
        )+

        #[derive(Debug)]
        #[repr(C)]
        pub struct DeviceOps {
            $(pub $field: $slot,)+
            pub fs: FsSlot,
        }

        pub trait DeviceOpRegistration<Op, T> {
            fn register_op(&mut self);
        }

        impl DeviceOps {
            pub const fn empty() -> Self {
                Self {
                    $($field: HandlerSlot::empty(),)+
                    fs: FsSlot::empty(),
                }
            }

            #[inline]
            pub fn register<Op, T>(&mut self)
            where
                Self: DeviceOpRegistration<Op, T>,
            {
                <Self as DeviceOpRegistration<Op, T>>::register_op(self);
            }

        }

        impl Default for DeviceOps {
            fn default() -> Self {
                Self::empty()
            }
        }

        $(
            impl<T> DeviceOpRegistration<$op, T> for DeviceOps
            where
                T: $trait + 'static,
            {
                #[inline]
                fn register_op(&mut self) {
                    self.$field.set_with_depth(T::handler, T::DEPTH);
                }
            }
        )+
    };
}

define_device_ops! {
    read {
        op: DeviceReadOp,
        slot: ReadSlot,
        handler: EvtIoRead,
        trait: DeviceRead
    },
    write {
        op: DeviceWriteOp,
        slot: WriteSlot,
        handler: EvtIoWrite,
        trait: DeviceWrite
    },
    flush {
        op: DeviceFlushOp,
        slot: FlushSlot,
        handler: EvtIoFlush,
        trait: DeviceFlush
    },
    flush_dirty {
        op: DeviceFlushDirtyOp,
        slot: FlushDirtySlot,
        handler: EvtIoFlushDirty,
        trait: DeviceFlushDirty
    },
    flush_owner {
        op: DeviceFlushOwnerOp,
        slot: FlushOwnerSlot,
        handler: EvtIoFlushOwner,
        trait: DeviceFlushOwner
    },
    device_control {
        op: DeviceControlOp,
        slot: DeviceControlSlot,
        handler: EvtIoDeviceControl,
        trait: DeviceControlHandler
    }
}
