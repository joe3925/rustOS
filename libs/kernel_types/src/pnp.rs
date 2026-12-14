use crate::irq::IrqHandle;
use crate::pci::PciBusResources;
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
use crate::device::{DeviceObject, StackRole};
use crate::async_ffi::AbiFuture;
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
            pub device_error: Option<for<'a> extern "C" fn(&'a Arc<DeviceObject>, &'a DeviceError) -> AbiFuture<'a, Result<DeviceErrorOutcome, KernelError>>>,
            pub remove: Option<for<'a> extern "C" fn(&'a Arc<DeviceObject>) -> AbiFuture<'a, Result<(), RemovalError>>>,
            pub force_remove: Option<for<'a> extern "C" fn(&'a Arc<DeviceObject>, &'a RemovalCause) -> AbiFuture<'a, Result<(), KernelError>>>,
        }

        pub trait PnpOpHandlerRegistration<Op, H> {
            fn set_pnp_op_handler(&mut self, handler: H, depth: u32);
        }

        impl PnpOps {
            pub const fn new() -> Self {
                Self {
                    $($field: PnpSlot::empty(),)+
                    device_error: None,
                    remove: None,
                    force_remove: None,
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
    PciBus(PciBusResources),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceErrorOutcome {
    Recovered,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceErrorHandling {
    Recover,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultRequirement {
    RecoveryAllowed,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceFaultClass {
    Translation,
    Permission,
    Configuration,
    CommandQueue,
    QueueOverflow,
    TranslationUnit,
    AddressSize,
    Access,
    Hardware,
    InterruptRemapping,
    PageRequest,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum InterruptFaultReason {
    WaiterExhausted = 1,
    InvalidWaiterState,
    MissingWaker,
    SignalOverflow,
    InvalidWaiterSlot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterruptFault {
    pub handle: IrqHandle,
    pub reason: InterruptFaultReason,
    pub slot: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IommuFaultRecord {
    Intel { reason: u8, low: u64, high: u64, status: u32 },
    IntelStatus { status: u32, queue_error: u64, queue_head: u64 },
    Amd { code: u8, words: [u64; 2], status: u64 },
    AmdHardware { words: [u64; 2], status: u64 },
    AmdCommand { status: u64, head: u64, tail: u64 },
    ArmEvent { code: u8, words: [u64; 4] },
    ArmGlobal { active: u32, error: u32, acknowledged: u32, command_consumer: u32 },
    QueueOverflow { register: u64, producer: u64, consumer: u64 },
    Software { domain: u64 },
    Mapping { domain: u64, iova: u64, physical: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IommuFault {
    pub class: DeviceFaultClass,
    pub unit: u32,
    pub requester: Option<u32>,
    pub record: IommuFaultRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceErrorSource {
    Interrupt(InterruptFault),
    Iommu(IommuFault),
    Other,
}

#[derive(Debug, Clone)]
pub struct DeviceError {
    pub error: KernelError,
    pub requirement: FaultRequirement,
    pub source: DeviceErrorSource,
    pub incident: u64,
    pub generation: u64,
    pub dropped_records: u64,
}

#[derive(Debug, Clone)]
pub enum RemovalError {
    Refused(KernelError),
    Incomplete(KernelError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalCause {
    Requested,
    Disconnected,
    DeviceFault,
    ParentRemoved,
    DependencyLost,
}

#[derive(Debug, Clone)]
pub struct RemovedLayer {
    pub instance_path: String,
    pub role: StackRole,
    pub generation: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RemovalReport {
    pub completed: Vec<RemovedLayer>,
    pub refused: Option<(String, KernelError)>,
    pub incomplete: Vec<(String, KernelError)>,
    pub retained: Vec<String>,
    pub mandatory: bool,
}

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
    pub interrupt_flags: u32,
}

impl ResourceDescriptor {
    pub const fn memory(index: u32, start: u64, length: u64) -> Self {
        Self {
            kind: ResourceKind::Memory,
            index,
            start,
            length,
            interrupt_flags: 0,
        }
    }

    pub const fn interrupt(index: u32, irq: u64, interrupt_flags: u32) -> Self {
        Self {
            kind: ResourceKind::Interrupt,
            index,
            start: irq,
            length: 0,
            interrupt_flags,
        }
    }
}

pub fn encode_resource_descriptors(resources: &[ResourceDescriptor]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + resources.len() * 28);
    out.extend_from_slice(b"RSRC");
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&(resources.len() as u32).to_le_bytes());
    for resource in resources {
        out.extend_from_slice(&(resource.kind as u32).to_le_bytes());
        out.extend_from_slice(&resource.index.to_le_bytes());
        out.extend_from_slice(&resource.start.to_le_bytes());
        out.extend_from_slice(&resource.length.to_le_bytes());
        out.extend_from_slice(&resource.interrupt_flags.to_le_bytes());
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
pub struct ProbeContext {
    pub owner: Arc<DeviceObject>,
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

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DriverUnloadPolicy {
    #[default]
    Pinned = 0,
    Explicit = 1,
}

#[derive(Debug, Clone)]
pub enum DriverUnloadBlocker {
    Device(String),
    DriverReferences(usize),
    RuntimeReferences(usize),
    ModuleReferences(usize),
    ImportedBy(String),
}

#[derive(Debug, Clone)]
pub enum DriverUnloadResult {
    Unloaded,
    NotLoaded,
    Pinned,
    Busy(Vec<DriverUnloadBlocker>),
}
