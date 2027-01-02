use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use super::namespace::{DEVICE_LINK_ROOT, PROCESS_ROOT, USER_ROOT};
use core::any::Any;
use core::hash::{BuildHasherDefault, Hasher};
use core::mem::take;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use crate::drivers::drive::vfs::VFS;
use crate::executable::program::{PROGRAM_MANAGER, Program, ProgramHandle};
use crate::file_system::file::File;
use crate::structs::io_request::message::MessageQueue;
use crate::memory::io_buffer::MappedIoBufferBacking;
use crate::memory::section::MemorySection;
use crate::security::{INITIAL_IDENTITY, Principal, SecurityContext, SecurityDescriptor};
use crate::memory::user_pins::UserView;
use crate::scheduling::runtime::KernelExecutorPlatform;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::UserThread;
use user_types::startup::{ExitReason, ProcessExitStatus};
use crate::structs::completion_queue::CompletionQueue;
use crate::structs::executor_domain::UserExecutorDomain;
use crate::structs::io_request::request::{FileObject, IoRequestOutput};
use hashbrown::HashMap;
use kernel_executor::global_async::ExecutorDomainState;
use kernel_executor::runtime::spawn_detached;
use kernel_types::device::{DevNode, DeviceObject, ModuleHandle};
use kernel_types::io::{IoRoute, IoTarget};
use kernel_types::object_manager::OmError;
use user_types::fs::OpenFlags;
use user_types::executor::{
    DOMAIN_ACTIVE, DOMAIN_DEAD, DOMAIN_DRAINING, ExecutorDomainInfo as UserExecutorDomainInfo,
};
use user_types::object::{
    DIRECTORY_RIGHTS, DeviceInterfaceId, MAX_DIRECTORY_DEPTH, ObjectInformationClass, ObjectRights, ObjectTag,
    DeviceInfo as UserDeviceInfo, RawHandle as UserHandle, IoBufferBackingInfo as UserIoBufferBackingInfo,
    ModuleInfo as UserModuleInfo, ObjectBasicInfo as UserObjectBasicInfo,
    ProgramInfo as UserProgramInfo, QueueInfo as UserQueueInfo, QueueOwner,
};
use user_types::security::SecurityContextInfo;
use user_types::status::IO_STATUS_INVALID_PARAMETER;
use lazy_static::lazy_static;
use spin::{Mutex, RwLock};

pub use super::behavior::{
    ObjectBehavior, ObjectQueryBuffer, ObjectQueryContext, ObjectQueryError, ObjectQueryInfo,
};

unsafe impl ObjectQueryInfo for UserObjectBasicInfo {}
unsafe impl ObjectQueryInfo for UserModuleInfo {}
unsafe impl ObjectQueryInfo for UserExecutorDomainInfo {}
unsafe impl ObjectQueryInfo for UserProgramInfo {}
unsafe impl ObjectQueryInfo for UserQueueInfo {}
unsafe impl ObjectQueryInfo for QueueOwner {}
unsafe impl ObjectQueryInfo for UserIoBufferBackingInfo {}
unsafe impl ObjectQueryInfo for UserDeviceInfo {}
unsafe impl ObjectQueryInfo for SecurityContextInfo {}

const OBJECT_ALIVE: u8 = 0;
const OBJECT_DEAD: u8 = 1;

pub type ObjRef = Arc<dyn Any + Send + Sync>;

#[derive(Default)]
struct Fnv1aHasher {
    state: u64,
}

impl Hasher for Fnv1aHasher {
    fn finish(&self) -> u64 {
        self.state
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut h = if self.state == 0 {
            0xcbf29ce484222325u64
        } else {
            self.state
        };

        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3u64);
        }

        self.state = h;
    }
}

type OmBuildHasher = BuildHasherDefault<Fnv1aHasher>;
type ChildMap = HashMap<Arc<str>, Arc<Object>, OmBuildHasher>;

#[derive(Debug)]
pub struct DirectoryBody {
    children: RwLock<ChildMap>,
}

impl DirectoryBody {
    pub(crate) fn names(&self) -> Vec<String> {
        let map = self.children.read();

        let mut keys: Vec<(&str, Arc<str>)> = map.iter().filter_map(|(key, child)| {
            child.name.read().as_ref().map(|name| (key.as_ref(), name.clone()))
        }).collect();
        keys.sort_unstable_by(|(key_a, name_a), (key_b, name_b)| {
            key_a.cmp(key_b).then_with(|| name_a.cmp(name_b))
        });
        keys.into_iter().map(|(_, name)| name.as_ref().to_string()).collect()
    }

    fn new() -> Self {
        Self {
            children: RwLock::new(HashMap::with_hasher(OmBuildHasher::default())),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SymlinkBody {
    pub target: Arc<Object>,
    pub exposed: ObjectRights,
}

#[derive(Debug)]
pub struct DeviceBinding {
    pub target: IoTarget<Arc<DeviceObject>, Arc<DevNode>>,
    pub user: Option<IoTarget>,
    rights: ObjectRights,
}

#[derive(Debug)]
pub enum ObjectPayload {
    Directory(DirectoryBody),
    Symlink(SymlinkBody),

    Generic(ObjRef),

    Program(ProgramHandle),
    Thread(Arc<UserThread>),
    Queue(Arc<MessageQueue>),
    CompletionQueue(Arc<CompletionQueue>),
    File(Box<FileObject>),
    Module(ModuleHandle),
    Device(DeviceBinding),
    IoBufferBacking(MappedIoBufferBacking),
    ExecutorDomain(Arc<UserExecutorDomain>),
    MemorySection(Arc<MemorySection>),
    MappingTarget(Arc<UserView>),
    SecurityContext(SecurityContext),
}

#[derive(Debug)]
pub struct Object {
    pub id: u64,
    pub name: RwLock<Option<Arc<str>>>,
    canonical_path: RwLock<Option<Arc<str>>>,
    pub payload: ObjectPayload,
    descriptor: RwLock<SecurityDescriptor>,
    state: AtomicU8,
    symlinks: Mutex<Vec<Weak<Object>>>,
}

impl Object {
    pub fn user_handle_opened(&self, rights: ObjectRights) {
        if let ObjectPayload::Queue(queue) = &self.payload
            && queue.owner_pid.is_some() && rights.contains(ObjectRights::CONSUME) {
            queue.receivers.fetch_add(1, Ordering::Relaxed);
        }
        if let ObjectPayload::CompletionQueue(queue) = &self.payload {
            queue.user_handles.fetch_add(1, Ordering::Relaxed);
        }
        if let ObjectPayload::ExecutorDomain(domain) = &self.payload {
            domain.user_handle_opened();
        }
    }

    pub fn user_handle_closed(self: &Arc<Self>, rights: ObjectRights) {
        if let ObjectPayload::Queue(queue) = &self.payload
            && queue.owner_pid.is_some() && rights.contains(ObjectRights::CONSUME)
            && queue.receivers.fetch_sub(1, Ordering::AcqRel) == 1 {
            queue.shutdown();
            self.mark_dead();
        }
        if let ObjectPayload::CompletionQueue(queue) = &self.payload
            && queue.user_handles.fetch_sub(1, Ordering::AcqRel) == 1
        {
            queue.shutdown();
        }
        if let ObjectPayload::ExecutorDomain(domain) = &self.payload {
            domain.user_handle_closed();
        }
    }

    fn create(id: u64, descriptor: SecurityDescriptor, payload: ObjectPayload) -> Arc<Self> {
        Arc::new(Self {
            id,
            name: RwLock::new(None),
            descriptor: RwLock::new(descriptor),
            canonical_path: RwLock::new(None),
            payload,
            state: AtomicU8::new(OBJECT_ALIVE),
            symlinks: Mutex::new(Vec::new()),
        })
    }

    #[inline]
    pub fn new(payload: ObjectPayload) -> Arc<Self> {
        if let ObjectPayload::Queue(queue) = &payload
            && let Some(pid) = queue.owner_pid
        {
            return Self::owned(pid, payload);
        }
        Self::create(OBJECT_MANAGER.alloc_id(), SecurityDescriptor::default(), payload)
    }

    pub fn owned(pid: u64, payload: ObjectPayload) -> Arc<Self> {
        let mut descriptor = SecurityDescriptor::default();
        descriptor.set(Principal::Process(pid), ObjectRights::all());
        if pid != 0 && matches!(payload, ObjectPayload::Program(_)) {
            descriptor.set(Principal::Everyone, ObjectRights::OBSERVE | ObjectRights::WAIT);
        }
        Self::create(OBJECT_MANAGER.alloc_id(), descriptor, payload)
    }

    pub fn device(target: IoTarget<Arc<DeviceObject>, Arc<DevNode>>) -> Arc<Self> {
        let mut descriptor = SecurityDescriptor::default();
        let mut rights = ObjectRights::empty();
        let mut bind = |device: &Arc<DeviceObject>| {
            let interface = device.user_interface.as_ref()?;
            descriptor.interface = Some(interface.id);
            rights = interface.rights;
            Some(IoTarget::exact(device))
        };
        let user = match &target {
            IoTarget::Exact(device, generation) if device.generation() == *generation => bind(device),
            IoTarget::Top(_) | IoTarget::Below(..) => match target.resolve_stack() {
                Ok(IoRoute::Stack { layers, index }) => layers[..=index]
                    .iter()
                    .rev()
                    .find_map(|layer| bind(&layer.device)),
                _ => None,
            },
            _ => None,
        };
        let binding = DeviceBinding { target, user, rights };
        Self::create(OBJECT_MANAGER.alloc_id(), descriptor, ObjectPayload::Device(binding))
    }

    #[inline]
    pub fn tag(&self) -> ObjectTag {
        match &self.payload {
            ObjectPayload::Directory(_) => ObjectTag::Directory,
            ObjectPayload::Symlink(_) => ObjectTag::Symlink,
            ObjectPayload::Generic(_) => ObjectTag::Generic,
            ObjectPayload::Program(_) => ObjectTag::Program,
            ObjectPayload::Thread(_) => ObjectTag::Thread,
            ObjectPayload::Queue(_) => ObjectTag::Queue,
            ObjectPayload::CompletionQueue(_) => ObjectTag::CompletionQueue,
            ObjectPayload::File(_) => ObjectTag::File,
            ObjectPayload::Module(_) => ObjectTag::Module,
            ObjectPayload::Device(_) => ObjectTag::Device,
            ObjectPayload::IoBufferBacking(_) => ObjectTag::IoBufferBacking,
            ObjectPayload::ExecutorDomain(_) => ObjectTag::ExecutorDomain,
            ObjectPayload::MemorySection(_) => ObjectTag::MemorySection,
            ObjectPayload::MappingTarget(_) => ObjectTag::MappingTarget,
            ObjectPayload::SecurityContext(_) => ObjectTag::SecurityContext,
        }
    }

    #[inline]
    pub fn set_name(&self, name: String) {
        *self.name.write() = Some(Arc::<str>::from(name.into_boxed_str()));
    }

    #[inline]
    pub fn set_name_arc(&self, name: Arc<str>) {
        *self.name.write() = Some(name);
    }

    #[inline]
    pub fn clear_name(&self) {
        *self.name.write() = None;
    }

    fn new_directory_with_id(id: u64) -> Arc<Self> {
        Self::create(id, SecurityDescriptor::default(), ObjectPayload::Directory(DirectoryBody::new()))
    }

    pub(crate) fn set_access(&self, principal: Principal, rights: ObjectRights) -> Result<(), OmError> {
        let _namespace = OBJECT_MANAGER.namespace.write();
        if !self.is_alive() {
            return Err(OmError::NotFound);
        }
        self.descriptor.write().set(principal, rights);
        Ok(())
    }

    pub fn user_directory(owner: Principal) -> Arc<Self> {
        let mut descriptor = SecurityDescriptor::default();
        descriptor.set(owner, DIRECTORY_RIGHTS);
        Self::create(OBJECT_MANAGER.alloc_id(), descriptor, ObjectPayload::Directory(DirectoryBody::new()))
    }

    #[inline]
    pub(crate) fn io_buffer(&self) -> &MappedIoBufferBacking {
        let ObjectPayload::IoBufferBacking(buffer) = &self.payload else { unreachable!() };
        buffer
    }

    #[inline]
    pub(crate) fn file(&self) -> &File {
        let ObjectPayload::File(file) = &self.payload else { unreachable!() };
        &file.file
    }

    pub fn downcast_arc<T: Any + Send + Sync>(self: &Arc<Self>) -> Option<Arc<T>> {
        match &self.payload {
            ObjectPayload::Generic(inner) => {
                let cloned: Arc<dyn Any + Send + Sync> = inner.clone();
                cloned.downcast::<T>().ok()
            }
            _ => None,
        }
    }

    #[inline]
    pub fn behavior(&self) -> &dyn ObjectBehavior {
        match &self.payload {
            ObjectPayload::Directory(body) => body,
            ObjectPayload::Symlink(body) => body,
            ObjectPayload::Generic(body) => body,
            ObjectPayload::Program(body) => body,
            ObjectPayload::Thread(body) => body,
            ObjectPayload::Queue(body) => body,
            ObjectPayload::CompletionQueue(body) => body,
            ObjectPayload::File(body) => body.as_ref(),
            ObjectPayload::Module(body) => body,
            ObjectPayload::Device(body) => body,
            ObjectPayload::IoBufferBacking(body) => body,
            ObjectPayload::ExecutorDomain(body) => body,
            ObjectPayload::MemorySection(body) => body,
            ObjectPayload::MappingTarget(body) => body,
            ObjectPayload::SecurityContext(body) => body,
        }
    }

    pub async fn destroy(&self) -> IoRequestOutput {

        match &self.payload {
            ObjectPayload::IoBufferBacking(_) => IoRequestOutput::success(0, 0),
            ObjectPayload::ExecutorDomain(domain) => {
                domain.begin_draining();
                IoRequestOutput::success(0, 0)
            }
            ObjectPayload::Queue(queue) => {
                queue.shutdown();
                IoRequestOutput::success(0, 0)
            }
            ObjectPayload::CompletionQueue(queue) => {
                queue.shutdown();
                IoRequestOutput::success(0, 0)
            }
            ObjectPayload::File(_) => IoRequestOutput::success(0, 0),
            ObjectPayload::Program(program) => {
                let pid = program.read().pid;
                match PROGRAM_MANAGER.kill_program(pid, ProcessExitStatus { code: 0, reason: ExitReason::Terminated }).await {
                    Ok(()) => IoRequestOutput::success(0, 0),
                    Err(_) => IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER),
                }
            }
            ObjectPayload::Thread(task) => {
                let Some(target) = scheduler().get_task_by_id(task.id.load(Ordering::Acquire)) else {
                    return IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER);
                };
                target.terminate();
                IoRequestOutput::success(0, 0)
            }
            ObjectPayload::Module(module) => {
                let parent_pid = module.read().parent_pid;
                let Some(program) = PROGRAM_MANAGER.get(parent_pid)
                else {
                    return IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER);
                };
                match program.write().unload_module(module) {
                    Ok(()) => IoRequestOutput::success(0, 0),
                    Err(_) => IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER),
                }
            }
            ObjectPayload::Directory(_)
            | ObjectPayload::Symlink(_)
            | ObjectPayload::Generic(_)
            | ObjectPayload::MemorySection(_)
            | ObjectPayload::MappingTarget(_)
            | ObjectPayload::SecurityContext(_)
            | ObjectPayload::Device(_) => IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER),
        }
    }

    #[inline(always)]
    pub(crate) fn has_live_state(&self) -> bool {
        self.state.load(Ordering::Acquire) == OBJECT_ALIVE
    }

    #[inline]
    pub fn is_alive(&self) -> bool {
        self.has_live_state()
            && match &self.payload {
                ObjectPayload::Device(binding) => {
                    binding.user.as_ref().is_none_or(|target| target.resolve().is_ok())
                }
                _ => true,
            }
    }

    #[inline]
    pub fn mark_dead(self: &Arc<Self>) {
        let namespace = OBJECT_MANAGER.namespace.write();
        match &self.payload {
            ObjectPayload::IoBufferBacking(buffer) => buffer.backing.close_leases(),
            ObjectPayload::File(file) => file.file.closed.store(true, Ordering::Release),
            _ => {}
        }
        if self.state.swap(OBJECT_DEAD, Ordering::AcqRel) == OBJECT_DEAD {
            return;
        }
        let symlinks = take(&mut *self.symlinks.lock());
        drop(namespace);
        if matches!(self.payload, ObjectPayload::File(_)) {
            let object = self.clone();
            spawn_detached::<KernelExecutorPlatform, _>(async move {
                if let Err(error) = VFS.close(object.file().handle()).await {
                    crate::println!("failed to close destroyed file: {error}");
                }
            });
        }
        for symlink in symlinks {
            if let Some(symlink) = symlink.upgrade() {
                let _ = OBJECT_MANAGER.unlink_object(&symlink);
            }
        }
    }

    pub fn symlink_to(target: Arc<Self>, limit: ObjectRights) -> Arc<Self> {
        let exposed = target.behavior().supported_rights() & limit;
        let link = SymlinkBody { target, exposed };
        Self::new(ObjectPayload::Symlink(link))
    }

    pub fn canonical_path(&self) -> Option<Arc<str>> {
        self.canonical_path.read().clone()
    }
}

impl ObjectBehavior for SecurityContext {
    fn class(&self) -> ObjectTag {
        ObjectTag::SecurityContext
    }

    fn query(
        &self,
        _context: ObjectQueryContext,
        information_class: u32,
        output: &mut ObjectQueryBuffer,
    ) -> Result<(), ObjectQueryError> {
        if information_class != ObjectInformationClass::SecurityContext as u32 {
            return Err(ObjectQueryError::UnsupportedClass);
        }
        output.write(&SecurityContextInfo {
            identity: self.security.identity,
            privileges: self.security.token.as_ref().map_or(0, |t| t.privileges.bits()),
            reserved: 0,
        })
    }
}

impl ObjectBehavior for DirectoryBody {
    fn class(&self) -> ObjectTag {
        ObjectTag::Directory
    }
}

impl ObjectBehavior for SymlinkBody {
    fn class(&self) -> ObjectTag {
        ObjectTag::Symlink
    }
}

impl ObjectBehavior for ObjRef {
    fn class(&self) -> ObjectTag {
        ObjectTag::Generic
    }
}

impl ObjectBehavior for ModuleHandle {
    fn class(&self) -> ObjectTag {
        ObjectTag::Module
    }



    fn query(
        &self,
        context: ObjectQueryContext,
        information_class: u32,
        output: &mut ObjectQueryBuffer,
    ) -> Result<(), ObjectQueryError> {
        if information_class != ObjectInformationClass::Module as u32 {
            return Err(ObjectQueryError::UnsupportedClass);
        }
        let program = PROGRAM_MANAGER
            .get(context.caller_pid)
            .ok_or(ObjectQueryError::InvalidObject)?;
        if !program
            .read()
            .modules
            .read()
            .iter()
            .any(|candidate| Arc::ptr_eq(candidate, self))
        {
            return Err(ObjectQueryError::InvalidObject);
        }
        let module = self.read();
        output.write(&UserModuleInfo {
            image_base: module.image_base.as_u64(),
            image_size: module.image_size,
        })
    }
}

impl ObjectBehavior for Arc<UserExecutorDomain> {
    fn class(&self) -> ObjectTag {
        ObjectTag::ExecutorDomain
    }



    fn query(
        &self,
        _context: ObjectQueryContext,
        information_class: u32,
        output: &mut ObjectQueryBuffer,
    ) -> Result<(), ObjectQueryError> {
        if information_class != ObjectInformationClass::ExecutorDomain as u32 {
            return Err(ObjectQueryError::UnsupportedClass);
        }
        let info = self.info();
        output.write(&UserExecutorDomainInfo {
            state: match info.state {
                ExecutorDomainState::Active => DOMAIN_ACTIVE,
                ExecutorDomainState::Draining => DOMAIN_DRAINING,
                ExecutorDomainState::Dead => DOMAIN_DEAD,
            },
            reserved: 0,
            weight: info.weight as u64,
        })
    }
}

impl ObjectBehavior for MappedIoBufferBacking {
    fn class(&self) -> ObjectTag {
        ObjectTag::IoBufferBacking
    }



    fn query(
        &self,
        _context: ObjectQueryContext,
        information_class: u32,
        output: &mut ObjectQueryBuffer,
    ) -> Result<(), ObjectQueryError> {
        if information_class != ObjectInformationClass::IoBufferBacking as u32 {
            return Err(ObjectQueryError::UnsupportedClass);
        }
        output.write(&UserIoBufferBackingInfo {
            length: self.len() as u64,
            access: self.access() as u32,
            reserved: 0,
        })
    }
}

impl ObjectBehavior for Arc<MemorySection> {
    fn class(&self) -> ObjectTag {
        ObjectTag::MemorySection
    }
}

impl ObjectBehavior for Arc<UserView> {
    fn class(&self) -> ObjectTag {
        ObjectTag::MappingTarget
    }
}

impl ObjectBehavior for Arc<MessageQueue> {
    fn class(&self) -> ObjectTag {
        ObjectTag::Queue
    }

    fn query(
        &self,
        _context: ObjectQueryContext,
        information_class: u32,
        output: &mut ObjectQueryBuffer,
    ) -> Result<(), ObjectQueryError> {
        if information_class == ObjectInformationClass::QueueOwner as u32 {
            let pid = self.owner_pid.ok_or(ObjectQueryError::InvalidObject)?;
            if self.is_closed() {
                return Err(ObjectQueryError::InvalidObject);
            }
            return output.write(&QueueOwner { pid });
        }
        if information_class != ObjectInformationClass::Queue as u32 {
            return Err(ObjectQueryError::UnsupportedClass);
        }
        output.write(&UserQueueInfo {
            queued_messages: self.len() as u64,
            closed: self.is_closed() as u32,
            reserved: 0,
        })
    }
}

impl ObjectBehavior for Arc<CompletionQueue> {
    fn class(&self) -> ObjectTag {
        ObjectTag::CompletionQueue
    }
}

impl ObjectBehavior for FileObject {
    fn class(&self) -> ObjectTag {
        ObjectTag::File
    }

    fn supported_rights(&self) -> ObjectRights {
        let mut rights = ObjectRights::OBSERVE | ObjectRights::SUBMIT | ObjectRights::WAIT
            | ObjectRights::TRANSFER | ObjectRights::DESTROY;
        if self.flags.contains(OpenFlags::ReadOnly) || self.flags.contains(OpenFlags::ReadWrite) {
            rights |= ObjectRights::READ_DATA;
        }
        if self.flags.contains(OpenFlags::WriteOnly) || self.flags.contains(OpenFlags::ReadWrite) {
            if self.writable {
                rights |= ObjectRights::WRITE_DATA | ObjectRights::CONFIGURE;
            }
            if self.appendable {
                rights |= ObjectRights::APPEND_DATA;
            }
        }
        rights
    }
}

impl ObjectBehavior for ProgramHandle {
    fn class(&self) -> ObjectTag {
        ObjectTag::Program
    }

    fn query(
        &self,
        _context: ObjectQueryContext,
        information_class: u32,
        output: &mut ObjectQueryBuffer,
    ) -> Result<(), ObjectQueryError> {
        if information_class != ObjectInformationClass::Program as u32 {
            return Err(ObjectQueryError::UnsupportedClass);
        }
        let program = self.read();
        output.write(&UserProgramInfo {
            pid: program.pid,
            image_base: program.image_base.as_u64(),
            managed_threads: program.exited.running.load(Ordering::Acquire) as u64,
            loaded_modules: program.modules.read().len() as u64,
        })
    }
}

impl ObjectBehavior for DeviceBinding {
    fn class(&self) -> ObjectTag {
        ObjectTag::Device
    }

    fn supported_rights(&self) -> ObjectRights {
        self.rights
    }

    fn query(
        &self,
        _context: ObjectQueryContext,
        information_class: u32,
        output: &mut ObjectQueryBuffer,
    ) -> Result<(), ObjectQueryError> {
        if information_class != ObjectInformationClass::Device as u32 {
            return Err(ObjectQueryError::UnsupportedClass);
        }
        let device = self.user.as_ref().ok_or(ObjectQueryError::InvalidObject)?
            .resolve().map_err(|_| ObjectQueryError::InvalidObject)?;
        output.write(&UserDeviceInfo {
            generation: device.generation(),
            protocol_generation: device.protocol_generation(),
            dispatch_tickets: device.active_dispatches().min(u32::MAX as usize) as u32,
            started: device.is_started() as u32,
            removed: device.is_removed() as u32,
            reserved: 0,
            interface_id: device.user_interface.as_ref().ok_or(ObjectQueryError::InvalidObject)?.id,
        })
    }
}

impl ObjectBehavior for Arc<UserThread> {
    fn class(&self) -> ObjectTag {
        ObjectTag::Thread
    }
}

pub struct ObjectManager {
    namespace: RwLock<()>,
    root: Arc<Object>,
    next_id: AtomicU64,
    id_index: RwLock<HashMap<u64, Weak<Object>, OmBuildHasher>>,
}

impl ObjectManager {
    pub fn new() -> Self {
        let root = Object::new_directory_with_id(1);
        let mut id_index = HashMap::with_hasher(OmBuildHasher::default());
        id_index.insert(1, Arc::downgrade(&root));

        ObjectManager {
            namespace: RwLock::new(()),
            root,
            next_id: AtomicU64::new(2),
            id_index: RwLock::new(id_index),
        }
    }

    #[inline]
    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    #[inline]
    fn index_object(&self, obj: &Arc<Object>) {
        self.id_index.write().insert(obj.id, Arc::downgrade(obj));
    }

    #[inline]
    fn unindex_object(&self, id: u64) {
        self.id_index.write().remove(&id);
    }

    pub fn open_kernel<P: AsRef<str>>(&self, path: P) -> Result<Arc<Object>, OmError> {
        let _namespace = self.namespace.read();
        let comps = split_path_borrowed(path.as_ref())?;
        self.walk_borrowed(&self.root, &comps)
    }

    fn resolve_user_object(
        &self,
        caller: &Program,
        root: &[&str],
        path: &[&str],
    ) -> Result<(Arc<Object>, ObjectRights), OmError> {
        let _namespace = self.namespace.read();
        let mut entry = self.walk_borrowed(&self.root, root)?;
        for component in path {
            if !entry.descriptor.read().rights_for(caller.pid, &caller.security)
                .contains(ObjectRights::TRAVERSE)
            {
                return Err(OmError::AccessDenied);
            }
            let child = Self::as_directory(&entry)?.children.read()
                .get(normalize_component(component).as_str()).cloned().ok_or(OmError::NotFound)?;
            entry = child;
        }
        let exposed = match &entry.payload {
            ObjectPayload::Directory(_) => DIRECTORY_RIGHTS,
            ObjectPayload::Symlink(link) if matches!(&link.target.payload,
                ObjectPayload::Queue(queue) if queue.owner_pid.is_some()) =>
            {
                let exposed = link.exposed & (ObjectRights::SUBMIT | ObjectRights::OBSERVE);
                entry = link.target.clone();
                exposed
            }
            _ => return Err(OmError::AccessDenied),
        };
        let rights = entry.descriptor.read().rights_for(caller.pid, &caller.security);
        Ok((entry, rights & exposed))
    }

    pub fn open_for(
        &self,
        caller: &Program,
        path: &str,
        expected: ObjectTag,
        requested: ObjectRights,
    ) -> Result<UserHandle, OmError> {
        if caller.terminating || requested.is_empty() || !path.starts_with(['\\', '/']) {
            return Err(OmError::AccessDenied);
        }
        let parts = split_path_borrowed(path)?;
        let under = |root: &str| {
            let mut components = parts.iter();
            root[1..].split('\\').all(|name| {
                components.next().is_some_and(|part| part.eq_ignore_ascii_case(name))
            }) && components.next().is_some()
        };
        let security = &caller.security;
        let (object, allowed) = match parts.as_slice() {
            [root, pid, objects, rest @ ..] if root.eq_ignore_ascii_case(&PROCESS_ROOT[1..])
                && objects.eq_ignore_ascii_case(&USER_ROOT[1..]) =>
            {
                if pid.parse::<u64>() != Ok(caller.pid) {
                    return Err(OmError::AccessDenied);
                }
                self.resolve_user_object(caller, &parts[..3], rest)?
            }
            _ if under(PROCESS_ROOT) => {
                let entry = self.namespace_entry(&parts)?;
                let rights = entry.descriptor.read().rights_for(caller.pid, security);
                (entry, rights)
            }
            [root, rest @ ..] if root.eq_ignore_ascii_case(&USER_ROOT[1..]) => {
                self.resolve_user_object(caller, &parts[..1], rest)?
            }
            [_, _, name] if expected == ObjectTag::Directory && under(DEVICE_LINK_ROOT) => {
                let id = DeviceInterfaceId::new(&name.to_ascii_lowercase()).ok_or(OmError::NotFound)?;
                if !security.device_rights(&id).contains(ObjectRights::OBSERVE) {
                    return Err(OmError::AccessDenied);
                }
                (self.namespace_entry(&parts)?, ObjectRights::ENUMERATE)
            }
            _ if under(DEVICE_LINK_ROOT) => {
                let entry = self.namespace_entry(&parts)?;
                let ObjectPayload::Symlink(link) = &entry.payload else {
                    return Err(OmError::NotFound);
                };
                let ObjectPayload::Device(binding) = &link.target.payload else {
                    return Err(OmError::AccessDenied);
                };
                let target = binding.user.as_ref().ok_or(OmError::AccessDenied)?;
                if !target.resolve().is_ok_and(|device| device.is_started()) {
                    return Err(OmError::NotFound);
                }
                let allowed = link.target.descriptor.read().rights_for(caller.pid, security);
                (link.target.clone(), link.exposed & allowed)
            }
            _ => return Err(OmError::AccessDenied),
        };
        if object.tag() != expected
            || matches!(&object.payload, ObjectPayload::Queue(queue) if queue.is_closed())
        {
            return Err(OmError::NotFound);
        }
        if !allowed.contains(requested) {
            return Err(OmError::AccessDenied);
        }
        caller.handle_table.write().insert(object, requested)
    }

    pub fn open_by_id(&self, id: u64) -> Option<Arc<Object>> {
        self.id_index.read().get(&id).and_then(Weak::upgrade)
    }

    pub fn mkdir_p<P: AsRef<str>>(&self, path: P) -> Result<Arc<Object>, OmError> {
        let _namespace = self.namespace.write();
        let comps = split_path_borrowed(path.as_ref())?;
        let mut cur = self.root.clone();
        for name in comps {
            cur = self.ensure_directory_child(&cur, name)?;
        }
        Ok(cur)
    }


    pub fn link<P: AsRef<str>>(&self, path: P, obj: &Arc<Object>) -> Result<(), OmError> {
        self.link_many([(path.as_ref().to_string(), obj.clone())])
    }

    pub fn link_many(
        &self,
        entries: impl IntoIterator<Item = (String, Arc<Object>)>,
    ) -> Result<(), OmError> {
        self.publish_entries(entries, false, None)
    }

    pub fn link_child(
        &self,
        parent: &Object,
        name: &str,
        object: Arc<Object>,
    ) -> Result<(), OmError> {
        let path = parent.canonical_path().ok_or(OmError::NotFound)?;
        self.publish_entries([(format!("{path}\\{name}"), object)], false, Some(parent.id))
    }

    fn publish_entries(
        &self,
        entries: impl IntoIterator<Item = (String, Arc<Object>)>,
        replace_alias: bool,
        expected_parent: Option<u64>,
    ) -> Result<(), OmError> {
        struct PreparedEntry {
            parent: Arc<Object>,
            key: Arc<str>,
            name: Arc<str>,
            path: Arc<str>,
            object: Arc<Object>,
        }

        let entries: Vec<_> = entries.into_iter().collect();
        let _namespace = self.namespace.write();
        let mut pending = Vec::<PreparedEntry>::new();
        for (path, object) in &entries {
            if object.canonical_path().is_some()
                || pending.iter().any(|entry| Arc::ptr_eq(&entry.object, object))
            {
                return Err(OmError::AlreadyExists);
            }
            let parts = split_path_borrowed(path)?;
            if parts.is_empty() || !object.is_alive() {
                return Err(OmError::InvalidPath);
            }
            if expected_parent.is_some() && parts.len() > MAX_DIRECTORY_DEPTH {
                return Err(OmError::InvalidPath);
            }
            let mut parent = self.root.clone();
            let mut full = String::new();
            for (index, part) in parts.iter().copied().enumerate() {
                full.push('\\');
                full.push_str(part);
                let directory = Self::as_directory(&parent)?;
                let key = normalize_component(part);
                let existing = directory.children.read().get(key.as_str()).cloned().or_else(|| {
                    pending.iter().find(|entry| {
                        entry.parent.id == parent.id && entry.key.as_ref() == key
                    }).map(|entry| entry.object.clone())
                });
                let leaf = index + 1 == parts.len();
                if let Some(id) = expected_parent
                    && ((leaf && parent.id != id) || (!leaf && existing.is_none()))
                {
                    return Err(OmError::NotFound);
                }
                if let Some(child) = existing {
                    if !leaf {
                        parent = child;
                        continue;
                    }
                    if !replace_alias || child.tag() != ObjectTag::Symlink {
                        return Err(OmError::AlreadyExists);
                    }
                }
                let child = if leaf { object.clone() } else { Object::new_directory_with_id(self.alloc_id()) };
                pending.push(PreparedEntry {
                    parent,
                    key: Arc::from(key),
                    name: Arc::from(part),
                    path: Arc::from(full.as_str()),
                    object: child.clone(),
                });
                parent = child;
            }
        }

        let mut index = self.id_index.write();
        index.try_reserve(pending.len()).map_err(|_| OmError::OutOfMemory)?;
        for (i, entry) in pending.iter().enumerate() {
            let required = pending[..=i].iter().filter(|other| other.parent.id == entry.parent.id).count();
            Self::as_directory(&entry.parent)?.children.write()
                .try_reserve(required).map_err(|_| OmError::OutOfMemory)?;
            if let ObjectPayload::Symlink(link) = &entry.object.payload {
                let mut aliases = link.target.symlinks.lock();
                if !link.target.is_alive() {
                    return Err(OmError::NotFound);
                }
                aliases.try_reserve(pending.len()).map_err(|_| OmError::OutOfMemory)?;
            }
        }
        let mut replaced = None;
        for entry in pending {
            let ObjectPayload::Directory(directory) = &entry.parent.payload else { unreachable!() };
            entry.object.set_name_arc(entry.name);
            *entry.object.canonical_path.write() = Some(entry.path);
            if let ObjectPayload::Symlink(link) = &entry.object.payload {
                link.target.symlinks.lock().push(Arc::downgrade(&entry.object));
            }
            index.insert(entry.object.id, Arc::downgrade(&entry.object));
            if let Some(old) = directory.children.write().insert(entry.key, entry.object) {
                index.remove(&old.id);
                old.canonical_path.write().take();
                replaced = Some(old);
            }
        }
        drop(index);
        drop(_namespace);
        drop(replaced);
        Ok(())
    }

    pub fn publish<P: AsRef<str>>(
        &self,
        path: P,
        obj: ObjRef,
        auto_mkdir: bool,
    ) -> Result<Arc<Object>, OmError> {
        let _namespace = self.namespace.write();
        let path = path.as_ref();
        let (parent, leaf) = self.parent_and_leaf(path, auto_mkdir)?;
        let node = self.insert_child_generic(parent, leaf, obj)?;
        *node.canonical_path.write() = Some(Arc::from(path));
        Ok(node)
    }

    pub fn symlink(
        &self,
        link_path: String,
        target_path: &str,
        replace: bool,
    ) -> Result<(), OmError> {
        let entry = self.namespace_entry(&split_path_borrowed(target_path)?)?;
        let (target, limit) = match &entry.payload {
            ObjectPayload::Directory(_) => return Err(OmError::Unsupported),
            ObjectPayload::Symlink(link) => (link.target.clone(), link.exposed),
            _ => (entry, ObjectRights::all()),
        };
        self.publish_entries([(link_path, Object::symlink_to(target, limit))], replace, None)
    }

    fn namespace_entry(&self, parts: &[&str]) -> Result<Arc<Object>, OmError> {
        let _namespace = self.namespace.read();
        let (leaf, parents) = parts.split_last().ok_or(OmError::InvalidPath)?;
        let parent = self.walk_borrowed(&self.root, parents)?;
        let directory = Self::as_directory(&parent)?;
        directory.children.read().get(normalize_component(leaf).as_str())
            .cloned().ok_or(OmError::NotFound)
    }

    pub fn unlink<P: AsRef<str>>(&self, path: P) -> Result<(), OmError> {
        self.remove_entry(path.as_ref(), None, None)
    }

    pub(crate) fn remove_entry(
        &self, path: &str, expected_id: Option<u64>, expected_parent: Option<u64>,
    ) -> Result<(), OmError> {
        let _namespace = self.namespace.write();
        let (parent, leaf) = self.parent_and_leaf(path, false)?;
        if expected_parent.is_some_and(|id| parent.id != id) {
            return Err(OmError::NotFound);
        }
        let dir = Self::as_directory(&parent)?;

        let key = normalize_component(leaf.as_ref());
        let removed = {
            let mut children = dir.children.write();
            if let Some(id) = expected_id
                && children.get(key.as_str()).is_none_or(|object| object.id != id)
            {
                return Err(OmError::NotFound);
            }
            if expected_parent.is_some() {
                let child = children.get(key.as_str()).ok_or(OmError::NotFound)?;
                if let ObjectPayload::Directory(body) = &child.payload {
                    if !body.children.read().is_empty() {
                        return Err(OmError::AccessDenied);
                    }
                    child.state.store(OBJECT_DEAD, Ordering::Release);
                }
            }
            children.remove(key.as_str())
        };
        let Some(removed) = removed else {
            return Err(OmError::NotFound);
        };

        if let ObjectPayload::Symlink(link) = &removed.payload {
            let weak = Arc::downgrade(&removed);
            link.target.symlinks.lock().retain(|alias| !alias.ptr_eq(&weak));
        }
        self.unindex_tree(&removed);
        removed.canonical_path.write().take();
        drop(_namespace);
        Ok(())
    }

    pub fn ensure_standard_roots(&self) -> Result<(), OmError> {
        self.mkdir_p(PROCESS_ROOT)?;
        self.mkdir_p(DEVICE_LINK_ROOT)?;
        let root = Object::user_directory(Principal::Identity(INITIAL_IDENTITY));
        root.set_access(Principal::Everyone, ObjectRights::TRAVERSE)?;
        self.link(USER_ROOT, &root)?;
        Ok(())
    }

    pub fn unlink_object(&self, object: &Arc<Object>) -> Result<(), OmError> {
        let path = object.canonical_path().ok_or(OmError::NotFound)?;
        self.remove_entry(path.as_ref(), Some(object.id), None)
    }

    pub fn retire_subtree<P: AsRef<str>>(&self, path: P) -> Result<(), OmError> {
        let object = self.open_kernel(path.as_ref())?;
        self.mark_tree_dead(&object);
        self.remove_entry(path.as_ref(), Some(object.id), None)
    }

    fn mark_tree_dead(&self, object: &Arc<Object>) {
        if let ObjectPayload::Directory(directory) = &object.payload {
            let children: Vec<Arc<Object>> = directory.children.read().values().cloned().collect();
            for child in children {
                self.mark_tree_dead(&child);
            }
        } else if !matches!(object.payload, ObjectPayload::Thread(_) | ObjectPayload::Program(_)) {
            object.mark_dead();
        }
    }

    fn unindex_tree(&self, object: &Arc<Object>) {
        self.unindex_object(object.id);
        if let ObjectPayload::Directory(directory) = &object.payload {
            let children: Vec<Arc<Object>> = directory.children.read().values().cloned().collect();
            for child in children {
                self.unindex_tree(&child);
            }
        }
    }

    pub fn list<P: AsRef<str>>(&self, path: P) -> Result<Vec<String>, OmError> {
        let _namespace = self.namespace.read();
        let components = split_path_borrowed(path.as_ref())?;
        let obj = self.walk_borrowed(&self.root, &components)?;
        let dir = Self::as_directory(&obj)?;
        Ok(dir.names())
    }

    fn parent_and_leaf(
        &self,
        path: &str,
        auto_mkdir: bool,
    ) -> Result<(Arc<Object>, Arc<str>), OmError> {
        let mut comps = split_path_borrowed(path)?;
        if comps.is_empty() {
            return Err(OmError::InvalidPath);
        }

        let leaf_str = comps.pop().unwrap();
        let leaf: Arc<str> = Arc::<str>::from(leaf_str);

        let parent = if comps.is_empty() {
            self.root.clone()
        } else if auto_mkdir {
            let mut cur = self.root.clone();
            for name in comps {
                cur = self.ensure_directory_child(&cur, name)?;
            }
            cur
        } else {
            self.walk_borrowed(&self.root, &comps)?
        };

        Ok((parent, leaf))
    }

    fn ensure_directory_child(
        &self,
        dir_obj: &Arc<Object>,
        name: &str,
    ) -> Result<Arc<Object>, OmError> {
        let dir = Self::as_directory(dir_obj)?;

        let mut map = dir.children.write();

        let key = normalize_component(name);
        if let Some(existing) = map.get(key.as_str()) {
            if existing.tag() == ObjectTag::Directory {
                return Ok(existing.clone());
            }
            return Err(OmError::AlreadyExists);
        }

        let child = Object::new_directory_with_id(self.alloc_id());
        let nm: Arc<str> = Arc::<str>::from(name);
        *child.name.write() = Some(nm.clone());
        let parent_path = dir_obj.canonical_path.read();
        let path = format!("{}\\{}", parent_path.as_deref().unwrap_or(""), name);
        *child.canonical_path.write() = Some(Arc::from(path));
        map.insert(Arc::<str>::from(key.into_boxed_str()), child.clone());
        drop(map);

        self.index_object(&child);
        Ok(child)
    }

    fn insert_child_generic(
        &self,
        parent: Arc<Object>,
        name: Arc<str>,
        obj: ObjRef,
    ) -> Result<Arc<Object>, OmError> {
        let node = Object::create(self.alloc_id(), SecurityDescriptor::default(), ObjectPayload::Generic(obj));
        self.insert_child_node(parent, name, node)
    }

    fn insert_child_node(
        &self,
        parent: Arc<Object>,
        name: Arc<str>,
        node: Arc<Object>,
    ) -> Result<Arc<Object>, OmError> {
        let dir = Self::as_directory(&parent)?;
        let mut map = dir.children.write();
        let key = normalize_component(name.as_ref());
        if map.contains_key(key.as_str()) {
            return Err(OmError::AlreadyExists);
        }
        *node.name.write() = Some(name);
        map.insert(Arc::<str>::from(key.into_boxed_str()), node.clone());
        drop(map);
        self.index_object(&node);
        Ok(node)
    }

    fn as_directory(obj: &Arc<Object>) -> Result<&DirectoryBody, OmError> {
        match &obj.payload {
            ObjectPayload::Directory(d) => Ok(d),
            _ => Err(OmError::NotDirectory),
        }
    }

    fn walk_borrowed(
        &self,
        start: &Arc<Object>,
        comps: &[&str],
    ) -> Result<Arc<Object>, OmError> {
        let mut cur = start.clone();
        let mut idx = 0usize;

        while idx < comps.len() {
            let dir = Self::as_directory(&cur)?;
            let next = {
                let map = dir.children.read();
                let key = normalize_component(comps[idx]);
                map.get(key.as_str()).cloned()
            }
            .ok_or(OmError::NotFound)?;

            match next.tag() {
                ObjectTag::Directory => {
                    cur = next;
                    idx += 1;
                }
                ObjectTag::Generic
                | ObjectTag::Program
                | ObjectTag::Thread
                | ObjectTag::Queue
                | ObjectTag::CompletionQueue
                | ObjectTag::File
                | ObjectTag::Module
                | ObjectTag::Device
                | ObjectTag::IoBufferBacking
                | ObjectTag::MemorySection
                | ObjectTag::MappingTarget
                | ObjectTag::SecurityContext
                | ObjectTag::ExecutorDomain => {
                    if idx + 1 == comps.len() {
                        return Ok(next);
                    }
                    return Err(OmError::NotDirectory);
                }
                ObjectTag::Symlink => match &next.payload {
                    ObjectPayload::Symlink(s) if idx + 1 == comps.len() => {
                        return Ok(s.target.clone());
                    }
                    ObjectPayload::Symlink(_) => return Err(OmError::NotDirectory),
                    _ => unreachable!(),
                },
            }
        }

        Ok(cur)
    }

}

#[inline]
fn normalize_component(component: &str) -> String {
    component.to_ascii_lowercase()
}

fn split_path_borrowed<'a>(path: &'a str) -> Result<Vec<&'a str>, OmError> {
    if path.is_empty() {
        return Err(OmError::InvalidPath);
    }

    let mut comps = Vec::new();
    for part in path.split(['/', '\\']).filter(|part| !part.is_empty() && *part != ".") {
        if part == ".." {
            return Err(OmError::Unsupported);
        }
        comps.push(part);
    }

    Ok(comps)
}

lazy_static! {
    pub static ref OBJECT_MANAGER: ObjectManager = ObjectManager::new();
}
