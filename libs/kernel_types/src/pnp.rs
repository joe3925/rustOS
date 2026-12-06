use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::str::FromStr;
use crate::{
    EvtPnpInitComplete, EvtPnpQueryDeviceRelations, EvtPnpQueryId, EvtPnpQueryResources,
    EvtPnpRegisterDmaBacking, EvtPnpRemoveDevice, EvtPnpStartDevice, EvtPnpStopDevice,
    EvtPnpSurpriseRemoval,
};
use crate::device::DevNode;
use crate::dma::IoBufferBacking;
use crate::error::{DriverErrorKind, KernelError};
use crate::io::{HandlerSlot, IoHandler, IoTarget};

#[repr(C)]
#[derive(Debug, Clone)]
pub struct DeviceIds {
    pub hardware: Vec<String>,
    pub compatible: Vec<String>,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverStep {
    Continue,
    Complete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnhandledBehavior {
    Complete,
    Error(DriverErrorKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum DeviceRelationType {
    BusRelations,
    EjectionRelations,
    RemovalRelations,
    TargetDeviceRelation,
    PowerRelations,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum QueryIdType {
    DeviceId,
    HardwareIds,
    CompatibleIds,
    InstanceId,
}

macro_rules! define_pnp_ops {
    (
        $(
            $field:ident {
                op: $op:ident,
                slot: $slot:ident,
                handler: $handler:ty,
                variant: $variant:ident,
                default: $default:expr
            }
        ),+ $(,)?
    ) => {
        $(
            pub enum $op {}
            pub type $slot = PnpSlot<$handler>;
        )+

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[repr(u32)]
        pub enum PnpOp {
            $($variant,)+
        }

        impl PnpOp {
            #[inline]
            pub const fn unhandled_behavior(self) -> UnhandledBehavior {
                match self {
                    $(Self::$variant => $default,)+
                }
            }
        }

        #[repr(C)]
        #[derive(Debug)]
        pub struct PnpOps {
            $(pub $field: $slot,)+
        }

        pub trait PnpOpHandlerRegistration<Op, H> {
            fn set_pnp_op_handler(&mut self, handler: H, depth: u32);
        }

        impl PnpOps {
            pub const fn new() -> Self {
                Self {
                    $($field: PnpSlot::empty(),)+
                }
            }

            #[inline]
            pub fn register<Op, H>(&mut self, handler: H)
            where
                Self: PnpOpHandlerRegistration<Op, H>,
            {
                <Self as PnpOpHandlerRegistration<Op, H>>::set_pnp_op_handler(self, handler, 0);
            }

        }

        impl Default for PnpOps {
            fn default() -> Self {
                Self::new()
            }
        }

        $(
            impl PnpOpHandlerRegistration<$op, $handler> for PnpOps {
                #[inline]
                fn set_pnp_op_handler(&mut self, handler: $handler, depth: u32) {
                    self.$field.set_with_depth(handler, depth);
                }
            }
        )+
    };
}

#[repr(C)]
#[derive(Debug)]
pub struct StartDevice {
    pub resources: Vec<ResourceDescriptor>,
}

#[repr(C)]
#[derive(Debug)]
pub struct QueryDeviceRelations {
    pub relation: DeviceRelationType,
    pub devices: Vec<Arc<DevNode>>,
}

#[repr(C)]
#[derive(Debug)]
pub struct QueryId {
    pub id_type: QueryIdType,
    pub ids: Vec<String>,
}

#[repr(C)]
pub struct RegisterDmaBacking<'data> {
    pub backing: &'data IoBufferBacking<'data>,
}

#[repr(C)]
#[derive(Debug)]
pub struct QueryResources {
    pub resources: ResourceSet,
}

#[derive(Debug, Clone)]
pub enum ResourceSet {
    Descriptors(Vec<ResourceDescriptor>),
    Encoded(Vec<u8>),
}

impl Default for ResourceSet {
    fn default() -> Self {
        Self::Descriptors(Vec::new())
    }
}

#[repr(C)]
#[derive(Debug, Default)]
pub struct InitComplete;

#[repr(C)]
#[derive(Debug, Default)]
pub struct SurpriseRemoval;

#[repr(C)]
#[derive(Debug, Default)]
pub struct RemoveDevice;

#[repr(C)]
#[derive(Debug, Default)]
pub struct StopDevice;

pub type PnpHandler<T> = IoHandler<T>;
pub type PnpSlot<T> = HandlerSlot<T>;

define_pnp_ops! {
    start_device {
        op: PnpStartDeviceOp,
        slot: StartDeviceSlot,
        handler: EvtPnpStartDevice,
        variant: StartDevice,
        default: UnhandledBehavior::Complete
    },
    init_complete {
        op: PnpInitCompleteOp,
        slot: InitCompleteSlot,
        handler: EvtPnpInitComplete,
        variant: InitComplete,
        default: UnhandledBehavior::Complete
    },
    query_device_relations {
        op: PnpQueryDeviceRelationsOp,
        slot: QueryDeviceRelationsSlot,
        handler: EvtPnpQueryDeviceRelations,
        variant: QueryDeviceRelations,
        default: UnhandledBehavior::Complete
    },
    query_id {
        op: PnpQueryIdOp,
        slot: QueryIdSlot,
        handler: EvtPnpQueryId,
        variant: QueryId,
        default: UnhandledBehavior::Error(DriverErrorKind::NotImplemented)
    },
    register_dma_backing {
        op: PnpRegisterDmaBackingOp,
        slot: RegisterDmaBackingSlot,
        handler: EvtPnpRegisterDmaBacking,
        variant: RegisterDmaBacking,
        default: UnhandledBehavior::Error(DriverErrorKind::NotImplemented)
    },
    query_resources {
        op: PnpQueryResourcesOp,
        slot: QueryResourcesSlot,
        handler: EvtPnpQueryResources,
        variant: QueryResources,
        default: UnhandledBehavior::Error(DriverErrorKind::NotImplemented)
    },
    surprise_removal {
        op: PnpSurpriseRemovalOp,
        slot: SurpriseRemovalSlot,
        handler: EvtPnpSurpriseRemoval,
        variant: SurpriseRemoval,
        default: UnhandledBehavior::Complete
    },
    remove_device {
        op: PnpRemoveDeviceOp,
        slot: RemoveDeviceSlot,
        handler: EvtPnpRemoveDevice,
        variant: RemoveDevice,
        default: UnhandledBehavior::Complete
    },
    stop_device {
        op: PnpStopDeviceOp,
        slot: StopDeviceSlot,
        handler: EvtPnpStopDevice,
        variant: StopDevice,
        default: UnhandledBehavior::Complete
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ResourceKind {
    Memory = 1,
    Port = 2,
    Interrupt = 3,
    ConfigSpace = 4,
    Gsi = 5,
    MsixCapability = 6,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceDescriptor {
    pub kind: ResourceKind,
    pub index: u32,
    pub start: u64,
    pub length: u64,
}

impl ResourceDescriptor {
    pub const fn memory(index: u32, start: u64, length: u64) -> Self {
        Self {
            kind: ResourceKind::Memory,
            index,
            start,
            length,
        }
    }

    pub const fn interrupt(index: u32, irq: u64) -> Self {
        Self {
            kind: ResourceKind::Interrupt,
            index,
            start: irq,
            length: 0,
        }
    }
}

pub fn encode_resource_descriptors(resources: &[ResourceDescriptor]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + resources.len() * 24);
    out.extend_from_slice(b"RSRC");
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(resources.len() as u32).to_le_bytes());
    for resource in resources {
        out.extend_from_slice(&(resource.kind as u32).to_le_bytes());
        out.extend_from_slice(&resource.index.to_le_bytes());
        out.extend_from_slice(&resource.start.to_le_bytes());
        out.extend_from_slice(&resource.length.to_le_bytes());
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BootType {
    Boot = 0,
    Demand = 1,
    Disabled = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidBootType;

impl FromStr for BootType {
    type Err = InvalidBootType;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "boot" => Ok(Self::Boot),
            "demand" => Ok(Self::Demand),
            "disabled" => Ok(Self::Disabled),
            _ => Err(InvalidBootType),
        }
    }
}

impl BootType {
    pub fn as_u32(self) -> u32 { self as u32 }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum DriverRole {
    Service = 0,
    Function = 1,
    Filter = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidDriverRole;

impl FromStr for DriverRole {
    type Err = InvalidDriverRole;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "service" => Ok(Self::Service),
            "function" => Ok(Self::Function),
            "filter" => Ok(Self::Filter),
            _ => Err(InvalidDriverRole),
        }
    }
}

#[repr(C)]
#[derive(Clone)]
pub struct ProbeContext {
    pub devnode: Arc<DevNode>,
    pub lower_target: IoTarget,
    pub generation: u64,
}

#[repr(C)]
#[derive(Debug)]
pub enum ProbeOutcome {
    Match,
    NoMatch,
    Error(KernelError),
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceEvent {
    Created,
    Started,
    Stopped,
    Removed,
    Failed,
}
