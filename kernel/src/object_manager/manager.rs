use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::hash::{BuildHasherDefault, Hasher};
use core::mem::take;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use crate::executable::program::{PROGRAM_MANAGER, ProgramHandle};
use crate::structs::io_request::message::MessageQueue;
use crate::memory::io_buffer::MappedIoBufferBacking;
use crate::memory::section::MemorySection;
use crate::object_manager::behavior::CONSUME_BIT;
use crate::memory::user_pins::UserView;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::TaskHandle;
use crate::structs::completion_queue::CompletionQueue;
use crate::structs::executor_domain::UserExecutorDomain;
use crate::structs::io_request::request::{FileObject, IO_STATUS_INVALID_PARAMETER, IoRequestOutput};
use hashbrown::HashMap;
use kernel_executor::global_async::ExecutorDomainState;
use kernel_types::device::{DevNode, DeviceObject, ModuleHandle};
use kernel_types::executor::UserExecutorDomainInfo;
use kernel_types::io::IoTarget;
use kernel_types::object_manager::{
    ObjectInformationClass, ObjectTag, OmError, UserDeviceInfo, UserIoBufferBackingInfo,
    UserModuleInfo, UserObjectBasicInfo, UserProgramInfo, UserQueueInfo,
};
use lazy_static::lazy_static;
use spin::{Mutex, RwLock};

pub use super::behavior::{
    AccessContext, AccessPolicy, CapabilityAccessPolicy, InterfaceMask, ObjectBehavior,
    ObjectOperation, ObjectQueryBuffer, ObjectQueryContext, ObjectQueryError, ObjectQueryInfo,
};

unsafe impl ObjectQueryInfo for UserObjectBasicInfo {}
unsafe impl ObjectQueryInfo for UserModuleInfo {}
unsafe impl ObjectQueryInfo for UserExecutorDomainInfo {}
unsafe impl ObjectQueryInfo for UserProgramInfo {}
unsafe impl ObjectQueryInfo for UserQueueInfo {}
unsafe impl ObjectQueryInfo for UserIoBufferBackingInfo {}
unsafe impl ObjectQueryInfo for UserDeviceInfo {}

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
    pub children: RwLock<ChildMap>,
}

impl DirectoryBody {
    fn new() -> Self {
        Self {
            children: RwLock::new(HashMap::with_hasher(OmBuildHasher::default())),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SymlinkBody {
    pub target: Arc<Object>,
    pub exposed: InterfaceMask,
}

impl SymlinkBody {
    fn new(target: Arc<Object>, exposed: InterfaceMask) -> Self {
        Self { target, exposed }
    }
}

#[derive(Debug)]
pub enum ObjectPayload {
    Directory(DirectoryBody),
    Symlink(SymlinkBody),

    Generic(ObjRef),

    Program(ProgramHandle),
    Thread(TaskHandle),
    Queue(Arc<MessageQueue>),
    CompletionQueue(Arc<CompletionQueue>),
    File(Arc<FileObject>),
    Module(ModuleHandle),
    Device(IoTarget<Arc<DeviceObject>, Arc<DevNode>>),
    IoBufferBacking(Arc<MappedIoBufferBacking>),
    ExecutorDomain(Arc<UserExecutorDomain>),
    MemorySection(Arc<MemorySection>),
    MappingTarget(Arc<UserView>),
}

#[derive(Debug)]
pub struct Object {
    pub id: u64,
    pub name: RwLock<Option<Arc<str>>>,
    canonical_path: RwLock<Option<Arc<str>>>,
    pub payload: ObjectPayload,
    state: AtomicU8,
    symlinks: Mutex<Vec<Weak<Object>>>,
}

impl Object {
    pub fn user_handle_opened(&self, interface: InterfaceMask) {
        if let ObjectPayload::Queue(queue) = &self.payload
            && !queue.system && interface.bits() & CONSUME_BIT != 0 {
            queue.receivers.fetch_add(1, Ordering::Relaxed);
        }
        if let ObjectPayload::ExecutorDomain(domain) = &self.payload {
            domain.user_handle_opened();
        }
    }

    pub fn user_handle_closed(&self, interface: InterfaceMask) {
        if let ObjectPayload::Queue(queue) = &self.payload
            && !queue.system && interface.bits() & CONSUME_BIT != 0
            && queue.receivers.fetch_sub(1, Ordering::AcqRel) == 1 {
            queue.shutdown();
            self.mark_dead();
        }
        if let ObjectPayload::ExecutorDomain(domain) = &self.payload {
            domain.user_handle_closed();
        }
    }

    fn create(id: u64, name: Option<Arc<str>>, payload: ObjectPayload) -> Arc<Self> {
        Arc::new(Self {
            id,
            name: RwLock::new(name),
            canonical_path: RwLock::new(None),
            payload,
            state: AtomicU8::new(OBJECT_ALIVE),
            symlinks: Mutex::new(Vec::new()),
        })
    }

    #[inline]
    pub fn new(payload: ObjectPayload) -> Arc<Self> {
        Self::create(OBJECT_MANAGER.alloc_id(), None, payload)
    }

    #[inline]
    pub fn with_name(name: String, payload: ObjectPayload) -> Arc<Self> {
        Self::create(OBJECT_MANAGER.alloc_id(), Some(Arc::from(name.into_boxed_str())), payload)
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
        Self::create(id, None, ObjectPayload::Directory(DirectoryBody::new()))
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
            ObjectPayload::File(body) => body,
            ObjectPayload::Module(body) => body,
            ObjectPayload::Device(body) => body,
            ObjectPayload::IoBufferBacking(body) => body,
            ObjectPayload::ExecutorDomain(body) => body,
            ObjectPayload::MemorySection(body) => body,
            ObjectPayload::MappingTarget(body) => body,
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
            ObjectPayload::File(file) => {
                if let Ok(file) = file.take().await {
                    file.close();
                }
                IoRequestOutput::success(0, 0)
            }
            ObjectPayload::Program(program) => {
                let pid = program.read().pid;
                match PROGRAM_MANAGER.kill_program(pid).await {
                    Ok(()) => IoRequestOutput::success(0, 0),
                    Err(_) => IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER),
                }
            }
            ObjectPayload::Thread(task) => {
                match scheduler().delete_task(task.task_id()) {
                    Ok(()) => IoRequestOutput::success(0, 0),
                    Err(_) => IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER),
                }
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
            | ObjectPayload::Device(_) => IoRequestOutput::error(IO_STATUS_INVALID_PARAMETER),
        }
    }

    #[inline]
    pub fn is_alive(&self) -> bool {
        self.state.load(Ordering::Acquire) == OBJECT_ALIVE
    }

    #[inline]
    pub fn mark_dead(&self) {
        let namespace = OBJECT_MANAGER.namespace.write();
        if self.state.swap(OBJECT_DEAD, Ordering::AcqRel) == OBJECT_DEAD {
            return;
        }
        let symlinks = take(&mut *self.symlinks.lock());
        drop(namespace);
        for symlink in symlinks {
            if let Some(symlink) = symlink.upgrade() {
                let _ = OBJECT_MANAGER.unlink_object(&symlink);
            }
        }
    }

    pub fn symlink_to(target: Arc<Self>) -> Arc<Self> {
        let exposed = target.behavior().supported_interfaces();
        Object::new(ObjectPayload::Symlink(SymlinkBody::new(target, exposed)))
    }

    pub fn canonical_path(&self) -> Option<Arc<str>> {
        self.canonical_path.read().clone()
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
                ExecutorDomainState::Active => 0,
                ExecutorDomainState::Draining => 1,
                ExecutorDomainState::Dead => 2,
            },
            reserved: 0,
            weight: info.weight as u64,
        })
    }
}

impl ObjectBehavior for Arc<MappedIoBufferBacking> {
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

impl ObjectBehavior for Arc<FileObject> {
    fn class(&self) -> ObjectTag {
        ObjectTag::File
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
            managed_threads: program.managed_threads.lock().len() as u64,
            loaded_modules: program.modules.read().len() as u64,
        })
    }
}

impl ObjectBehavior for IoTarget<Arc<DeviceObject>, Arc<DevNode>> {
    fn class(&self) -> ObjectTag {
        ObjectTag::Device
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
        let device = match self {
            IoTarget::Exact(device, _) => device.clone(),
            _ => self.resolve_device().map_err(|_| ObjectQueryError::InvalidObject)?,
        };
        output.write(&UserDeviceInfo {
            generation: device.generation(),
            protocol_generation: device.protocol_generation(),
            dispatch_tickets: device.active_dispatches().min(u32::MAX as usize) as u32,
            started: device.is_started() as u32,
            removed: device.is_removed() as u32,
            reserved: 0,
        })
    }
}

impl ObjectBehavior for TaskHandle {
    fn class(&self) -> ObjectTag {
        ObjectTag::Thread
    }
}

pub struct ObjectManager {
    namespace: RwLock<()>,
    root: Arc<Object>,
    next_id: AtomicU64,
    id_index: RwLock<HashMap<u64, Weak<Object>, OmBuildHasher>>,
    policy: Arc<dyn AccessPolicy>,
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
            policy: Arc::new(CapabilityAccessPolicy),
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

    pub fn open<P: AsRef<str>>(&self, path: P) -> Result<Arc<Object>, OmError> {
        let _namespace = self.namespace.read();
        let comps = split_path_borrowed(path.as_ref())?;
        self.walk_borrowed(&self.root, &comps)
    }

    pub fn process_resource(
        &self,
        path: &str,
        expected: ObjectPayload,
    ) -> Result<Arc<Object>, OmError> {
        let object = self.namespace_entry(path)?;
        let matches = match (&object.payload, expected) {
            (ObjectPayload::Program(found), ObjectPayload::Program(expected)) => Arc::ptr_eq(found, &expected),
            (ObjectPayload::Queue(found), ObjectPayload::Queue(expected)) => Arc::ptr_eq(found, &expected),
            (ObjectPayload::Thread(found), ObjectPayload::Thread(expected)) => TaskHandle::ptr_eq(found, &expected),
            _ => false,
        };
        if !matches || !object.is_alive() {
            return Err(OmError::NotFound);
        }
        Ok(object)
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
        self.publish_entries(entries, false)
    }

    fn publish_entries(
        &self,
        entries: impl IntoIterator<Item = (String, Arc<Object>)>,
        replace_alias: bool,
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
        let target = self.open(target_path)?;
        if matches!(
            target.payload,
            ObjectPayload::Directory(_) | ObjectPayload::Symlink(_)
        ) {
            return Err(OmError::Unsupported);
        }
        self.publish_entries([(link_path, Object::symlink_to(target))], replace)
    }

    pub fn policy(&self) -> &dyn AccessPolicy {
        self.policy.as_ref()
    }

    pub fn symlink_object<P: AsRef<str>>(
        &self,
        link_path: P,
        target: Arc<Object>,
        exposed: InterfaceMask,
        auto_mkdir: bool,
    ) -> Result<Arc<Object>, OmError> {
        if matches!(
            target.payload,
            ObjectPayload::Directory(_) | ObjectPayload::Symlink(_)
        ) || !target.behavior().supported_interfaces().contains(exposed)
        {
            return Err(OmError::Unsupported);
        }
        let _namespace = self.namespace.write();
        if !target.is_alive() {
            return Err(OmError::NotFound);
        }
        let link_path = link_path.as_ref();
        let (parent, leaf) = self.parent_and_leaf(link_path, auto_mkdir)?;
        let node = self.insert_child_symlink(parent, leaf, target, exposed)?;
        *node.canonical_path.write() = Some(Arc::<str>::from(link_path));
        Ok(node)
    }

    pub fn namespace_entry<P: AsRef<str>>(&self, path: P) -> Result<Arc<Object>, OmError> {
        let _namespace = self.namespace.read();
        let (parent, leaf) = self.parent_and_leaf(path.as_ref(), false)?;
        let directory = Self::as_directory(&parent)?;
        let key = normalize_component(leaf.as_ref());
        directory
            .children
            .read()
            .get(key.as_str())
            .cloned()
            .ok_or(OmError::NotFound)
    }

    pub fn unlink<P: AsRef<str>>(&self, path: P) -> Result<(), OmError> {
        self.remove_entry(path.as_ref(), None)
    }

    fn remove_entry(&self, path: &str, expected_id: Option<u64>) -> Result<(), OmError> {
        let _namespace = self.namespace.write();
        let (parent, leaf) = self.parent_and_leaf(path, false)?;
        let dir = Self::as_directory(&parent)?;

        let key = normalize_component(leaf.as_ref());
        let removed = {
            let mut children = dir.children.write();
            if let Some(id) = expected_id
                && children.get(key.as_str()).is_none_or(|object| object.id != id)
            {
                return Err(OmError::NotFound);
            }
            children.remove(key.as_str())
        };
        let Some(removed) = removed else {
            return Err(OmError::NotFound);
        };

        self.unindex_tree(&removed);
        removed.canonical_path.write().take();
        drop(_namespace);
        Ok(())
    }

    pub fn ensure_standard_roots(&self) -> Result<(), OmError> {
        self.mkdir_p("\\Process")?;
        self.mkdir_p("\\Links\\Applications")?;
        self.mkdir_p("\\Links\\Services")?;
        self.mkdir_p("\\Links\\Devices")?;
        Ok(())
    }

    pub fn unlink_object(&self, object: &Arc<Object>) -> Result<(), OmError> {
        let path = object.canonical_path().ok_or(OmError::NotFound)?;
        self.remove_entry(path.as_ref(), Some(object.id))
    }

    pub fn retire_subtree<P: AsRef<str>>(&self, path: P) -> Result<(), OmError> {
        let object = self.open(path.as_ref())?;
        self.mark_tree_dead(&object);
        self.remove_entry(path.as_ref(), Some(object.id))
    }

    fn mark_tree_dead(&self, object: &Arc<Object>) {
        if let ObjectPayload::Directory(directory) = &object.payload {
            let children: Vec<Arc<Object>> = directory.children.read().values().cloned().collect();
            for child in children {
                self.mark_tree_dead(&child);
            }
        } else {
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
        let map = dir.children.read();

        let mut keys: Vec<(&str, Arc<str>)> = map.iter().filter_map(|(key, child)| {
            child.name.read().as_ref().map(|name| (key.as_ref(), name.clone()))
        }).collect();
        keys.sort_unstable_by(|(key_a, name_a), (key_b, name_b)| {
            key_a.cmp(key_b).then_with(|| name_a.cmp(name_b))
        });
        let out = keys.into_iter().map(|(_, name)| name.as_ref().to_string()).collect();
        Ok(out)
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
        let node = Object::create(self.alloc_id(), None, ObjectPayload::Generic(obj));
        self.insert_child_node(parent, name, node)
    }

    fn insert_child_symlink(
        &self,
        parent: Arc<Object>,
        name: Arc<str>,
        target: Arc<Object>,
        exposed: InterfaceMask,
    ) -> Result<Arc<Object>, OmError> {
        let sl = SymlinkBody::new(target.clone(), exposed);
        let node = Object::create(self.alloc_id(), None, ObjectPayload::Symlink(sl));
        let node = self.insert_child_node(parent, name, node)?;
        target.symlinks.lock().push(Arc::downgrade(&node));
        Ok(node)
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
