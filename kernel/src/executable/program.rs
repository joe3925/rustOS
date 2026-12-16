use crate::debug_metadata::{DebugLoadedModule, DebugLoadedSection, module_loaded};
use crate::drivers::pnp::manager::unload::DriverUnloadPermit;
use crate::println;
use crate::executable::pe_loadable::PELoader;
use crate::executable::tls::TlsTemplate;
use crate::memory::paging::address_space::{AddressSpaceRoot, kernel_address_space_root};
use crate::memory::paging::layout::{align_up_to_base_page, base_page_size};
use crate::memory::user_pins::{MappedImage, UserMemoryPins};
use crate::object_manager::manager::{
    InterfaceMask, OBJECT_MANAGER, Object, ObjectOperation, ObjectPayload,
};
use crate::platform::{ActivePlatform, PagingPlatform};
use crate::scheduling::runtime::KernelExecutorPlatform;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::TaskHandle;
use crate::util::generate_guid;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use alloc::{format, vec};
use async_lock::OnceCell;
use core::fmt;
use core::fmt::{Debug, Formatter};
use core::future::{Future, poll_fn};
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::Poll;
use kernel_executor::runtime::{TaskOutcome, spawn};
use kernel_sync::queues::AsyncMpmcQueue;
use kernel_types::arch::{PageFlags, VirtAddr};
use kernel_types::device::ModuleHandle;
use kernel_types::fs::Path;
use kernel_types::guid_to_string;
use kernel_types::memory::Export;
use kernel_types::memory::{PeInfo, RangeManager};
use kernel_types::object_manager::OmError;
use kernel_types::status::LoadError::NoSuchSymbol;
use kernel_types::status::{LoadError, PageMapError};
use lazy_static::lazy_static;
use spin::{Mutex, RwLock};

type ObjectRef = Arc<Object>;
pub type ProgramHandle = Arc<RwLock<Program>>;
pub type QueueHandle = Arc<MessageQueue>;
pub type UserHandle = u64;

const INITIAL_HANDLE_CAPACITY: usize = 128;
const HANDLE_SLOT_MASK: u64 = u32::MAX as u64;

#[inline]
fn obj_as_program(obj: &ObjectRef) -> Option<ProgramHandle> {
    match &obj.payload {
        ObjectPayload::Program(p) => Some(p.clone()),
        _ => None,
    }
}
#[repr(u32)]
pub enum DeliveryError {
    Closed = 1,
    Blocked = 2,
}

pub(crate) struct QueuedMessage {
    pub message: Message,
    pub recipient: Option<u64>,
    pub sender: Option<Weak<Object>>,
    pub receipt: Option<Arc<Object>>,
}

pub struct MessageQueue {
    pub(crate) queue: AsyncMpmcQueue<QueuedMessage>,
}

impl Debug for MessageQueue {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageQueue")
            .field("queued", &self.queue.len())
            .field("closed", &self.queue.is_closed())
            .finish()
    }
}

impl MessageQueue {
    pub fn new() -> Self {
        Self {
            queue: AsyncMpmcQueue::new(),
        }
    }

    pub(crate) fn push_message(&self, msg: QueuedMessage) -> Result<(), DeliveryError> {
        self.queue.push(msg).map_err(|_| DeliveryError::Closed)
    }

    pub fn shutdown(&self) {
        self.queue.shutdown();
    }

    pub fn is_closed(&self) -> bool {
        self.queue.is_closed()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }
}
#[derive(Debug)]
struct HandleSlot {
    generation: u32,
    entry: Option<HandleEntry>,
    retired: bool,
}

impl HandleSlot {
    fn retire(&mut self) -> Option<ObjectRef> {
        let object = self.entry.take().map(|entry| entry.object);
        if let Some(object) = &object {
            object.user_handle_closed();
        }
        if self.generation == i32::MAX as u32 {
            self.retired = true;
        } else if !self.retired {
            self.generation += 1;
        }
        object
    }
}

#[derive(Debug, Clone)]
pub struct HandleEntry {
    pub object: ObjectRef,
    pub interface: InterfaceMask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleLookupError {
    Invalid,
    AccessDenied,
}

#[derive(Debug)]
pub struct HandleTable {
    slots: Vec<HandleSlot>,
    free: Vec<u32>,
}

impl HandleTable {
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(INITIAL_HANDLE_CAPACITY);
        let mut free = Vec::with_capacity(INITIAL_HANDLE_CAPACITY);

        // Slot zero is permanently reserved so handle value zero is invalid.
        slots.push(HandleSlot {
            generation: 0,
            entry: None,
            retired: true,
        });

        for index in 1..INITIAL_HANDLE_CAPACITY {
            slots.push(HandleSlot {
                generation: 1,
                entry: None,
                retired: false,
            });
            free.push(index as u32);
        }

        Self { slots, free }
    }

    #[inline]
    fn encode(slot: u32, generation: u32) -> UserHandle {
        ((generation as u64) << 32) | slot as u64
    }

    #[inline]
    fn decode(handle: UserHandle) -> Option<(usize, u32)> {
        if handle == 0 {
            return None;
        }
        Some(((handle & HANDLE_SLOT_MASK) as usize, (handle >> 32) as u32))
    }

    fn grow(&mut self) -> Result<(), ()> {
        let old_len = self.slots.len();
        let additional = old_len.max(INITIAL_HANDLE_CAPACITY);
        self.slots.try_reserve(additional).map_err(|_| ())?;
        self.free.try_reserve(additional).map_err(|_| ())?;

        for index in old_len..old_len + additional {
            if index > u32::MAX as usize {
                break;
            }
            self.slots.push(HandleSlot {
                generation: 1,
                entry: None,
                retired: false,
            });
            self.free.push(index as u32);
        }

        (!self.free.is_empty()).then_some(()).ok_or(())
    }

    pub fn insert(
        &mut self,
        object: ObjectRef,
        interface: InterfaceMask,
    ) -> Result<UserHandle, ()> {
        if self.free.is_empty() {
            self.grow()?;
        }

        let slot_index = self.free.pop().ok_or(())?;
        let slot = self.slots.get_mut(slot_index as usize).ok_or(())?;
        debug_assert!(!slot.retired && slot.entry.is_none());
        object.user_handle_opened();
        slot.entry = Some(HandleEntry { object, interface });
        Ok(Self::encode(slot_index, slot.generation))
    }

    pub fn resolve_entry(&self, handle: UserHandle) -> Option<&HandleEntry> {
        let (slot_index, generation) = Self::decode(handle)?;
        let slot = self.slots.get(slot_index)?;
        if slot.retired || slot.generation != generation {
            return None;
        }
        let entry = slot.entry.as_ref()?;
        entry.object.is_alive().then_some(entry)
    }

    pub fn resolve_for(
        &self,
        handle: UserHandle,
        operation: ObjectOperation,
    ) -> Result<&HandleEntry, HandleLookupError> {
        let entry = self
            .resolve_entry(handle)
            .ok_or(HandleLookupError::Invalid)?;
        if !entry.object.behavior().matches(entry.interface, operation) {
            return Err(HandleLookupError::AccessDenied);
        }
        Ok(entry)
    }

    pub fn close(&mut self, handle: UserHandle) -> Option<ObjectRef> {
        let (slot_index, generation) = Self::decode(handle)?;
        let slot = self.slots.get_mut(slot_index)?;
        if slot.retired || slot.generation != generation {
            return None;
        }

        slot.entry.as_ref()?;
        let object = slot.retire()?;
        if !slot.retired {
            self.free.push(slot_index as u32);
        }
        Some(object)
    }

    pub fn duplicate(
        &mut self,
        handle: UserHandle,
        interface: InterfaceMask,
    ) -> Result<UserHandle, ()> {
        let entry = self.resolve_entry(handle).cloned().ok_or(())?;
        if !entry.interface.contains(interface) {
            return Err(());
        }
        self.insert(entry.object, interface)
    }

    pub fn handle_to_program(&self, target_pid: u64) -> Option<UserHandle> {
        self.slots.iter().enumerate().find_map(|(index, slot)| {
            let obj = &slot.entry.as_ref()?.object;
            if let Some(ph) = obj_as_program(obj) {
                if ph.read().pid == target_pid {
                    return Some(Self::encode(index as u32, slot.generation));
                }
            }
            None
        })
    }

    pub fn drain(&mut self) {
        self.free.clear();
        for (index, slot) in self.slots.iter_mut().enumerate().skip(1) {
            slot.retire();
            if !slot.retired {
                self.free.push(index as u32);
            }
        }
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MessageId {
    KeyDown = 0x0001,
    KeyUp = 0x0002,
    MouseMove = 0x0003,
    MouseClick = 0x0004,
    WindowClose = 0x0005,
    TimerExpired = 0x0006,
    IoComplete = 0x0007,
    ProcessExit = 0x0008,
    User(u32),
}

#[derive(Debug, Clone)]
pub struct Message {
    pub id: MessageId,
    pub sender: Option<UserHandle>,
    pub delivery: Option<UserHandle>,
    pub wparam: usize,
    pub lparam: usize,
    pub timestamp: u64,
}

impl MessageId {
    pub fn from_wire(kind: u32, value: u32) -> Option<Self> {
        if kind != 9 && value != 0 {
            return None;
        }
        Some(match kind {
            1 => Self::KeyDown,
            2 => Self::KeyUp,
            3 => Self::MouseMove,
            4 => Self::MouseClick,
            5 => Self::WindowClose,
            6 => Self::TimerExpired,
            7 => Self::IoComplete,
            8 => Self::ProcessExit,
            9 => Self::User(value),
            _ => return None,
        })
    }

    pub fn to_wire(self) -> (u32, u32) {
        match self {
            Self::KeyDown => (1, 0),
            Self::KeyUp => (2, 0),
            Self::MouseMove => (3, 0),
            Self::MouseClick => (4, 0),
            Self::WindowClose => (5, 0),
            Self::TimerExpired => (6, 0),
            Self::IoComplete => (7, 0),
            Self::ProcessExit => (8, 0),
            Self::User(value) => (9, value),
        }
    }
}

#[repr(transparent)]
pub struct UserMessage(pub [u8; 48]);

impl UserMessage {
    pub fn decode(&self) -> Option<Message> {
        let id = MessageId::from_wire(
            u32::from_le_bytes(self.0[0..4].try_into().ok()?),
            u32::from_le_bytes(self.0[4..8].try_into().ok()?),
        )?;
        Some(Message {
            id,
            sender: None,
            delivery: None,
            wparam: usize::try_from(u64::from_le_bytes(self.0[24..32].try_into().ok()?)).ok()?,
            lparam: usize::try_from(u64::from_le_bytes(self.0[32..40].try_into().ok()?)).ok()?,
            timestamp: u64::from_le_bytes(self.0[40..48].try_into().ok()?),
        })
    }

    pub fn encode(message: &Message) -> Self {
        let (kind, value) = message.id.to_wire();
        let mut bytes = [0; 48];
        bytes[0..4].copy_from_slice(&kind.to_le_bytes());
        bytes[4..8].copy_from_slice(&value.to_le_bytes());
        bytes[8..16].copy_from_slice(&message.sender.unwrap_or(0).to_le_bytes());
        bytes[16..24].copy_from_slice(&message.delivery.unwrap_or(0).to_le_bytes());
        bytes[24..32].copy_from_slice(&(message.wparam as u64).to_le_bytes());
        bytes[32..40].copy_from_slice(&(message.lparam as u64).to_le_bytes());
        bytes[40..48].copy_from_slice(&message.timestamp.to_le_bytes());
        Self(bytes)
    }
}

#[derive(Clone, Debug)]
pub enum RoutingAction {
    Block,
    Allow,
    Reroute(QueueHandle),
}

#[derive(Clone, Debug)]
pub struct RoutingRule {
    pub msg_id: MessageId,
    pub from_pid: Option<u64>,
    pub action: RoutingAction,
}

pub type RuleList = Vec<RoutingRule>;
pub trait Exportable {
    fn exports(&self) -> Vec<Export>;
    fn name(&self) -> String;
}

#[derive(Debug)]
pub struct Program {
    pub title: String,
    pub image_path: Path,
    pub pid: u64,
    pub image_base: VirtAddr,
    pub pe_info: Option<PeInfo>,
    pub main_thread: Option<TaskHandle>,
    pub managed_threads: Mutex<Vec<TaskHandle>>,
    pub(super) tls_templates: Vec<Option<TlsTemplate>>,
    pub(crate) tls_entry: Option<usize>,
    pub terminating: bool,
    pub(crate) exited: Arc<OnceCell<()>>,
    pub modules: RwLock<Vec<ModuleHandle>>,
    pub address_space_root: AddressSpaceRoot,
    pub tracker: Arc<RangeManager>,
    pub exports: Vec<Export>,

    pub handle_table: RwLock<HandleTable>,
    pub working_dir: Path,

    pub default_queue: QueueHandle,
    pub extra_queues: Mutex<BTreeMap<u64, QueueHandle>>,

    pub routing_rules: Mutex<RuleList>,
    pub user_memory: Arc<UserMemoryPins>,
}
impl Exportable for Program {
    fn exports(&self) -> Vec<Export> {
        self.exports.clone()
    }

    fn name(&self) -> String {
        self.title.clone()
    }
}

impl Exportable for ModuleHandle {
    fn exports(&self) -> Vec<Export> {
        self.read().exports.clone()
    }

    fn name(&self) -> String {
        self.read().title.clone()
    }
}

impl Exportable for &Program {
    fn exports(&self) -> Vec<Export> {
        (*self).exports.clone()
    }

    fn name(&self) -> String {
        (*self).title.clone()
    }
}
impl Program {
    pub fn new(
        title: String,
        image_path: Path,
        image_base: VirtAddr,
        address_space_root: AddressSpaceRoot,
        tracker: Arc<RangeManager>,
    ) -> Self {
        let working_dir = image_path.parent().unwrap_or(image_path.clone());
        Self {
            title,
            image_path,
            pid: 0,
            image_base,
            pe_info: None,
            main_thread: None,
            managed_threads: Mutex::new(Vec::new()),
            tls_templates: Vec::new(),
            tls_entry: None,
            terminating: false,
            exited: Arc::new(OnceCell::new()),
            modules: RwLock::new(Vec::new()),
            exports: Vec::new(),
            // TODO: consider getting rid of this and having usermemory provide it
            address_space_root,
            tracker,
            handle_table: RwLock::new(HandleTable::new()),
            working_dir,
            default_queue: Arc::new(MessageQueue::new()),
            user_memory: Arc::new(UserMemoryPins::new(address_space_root)),
            extra_queues: Mutex::new(BTreeMap::new()),
            routing_rules: Mutex::new(Vec::new()),
        }
    }
    pub fn exportables(&self) -> impl Iterator<Item = Box<dyn Exportable + '_>> {
        core::iter::once(Box::new(self) as Box<dyn Exportable>).chain(
            self.modules
                .read()
                .clone()
                .into_iter()
                .map(|module| Box::new(module) as Box<dyn Exportable>),
        )
    }

    pub(crate) fn allocate_user_data(&self, size: u64, alignment: u64) -> Result<(u64, MappedImage), PageMapError> {
        let alignment = alignment.max(base_page_size());
        let padded = size.max(1).checked_add(alignment - base_page_size()).ok_or(PageMapError::NoMemory)?;
        let range = self.tracker.reserve_auto(padded).map_err(|_| PageMapError::NoMemory)?;
        let base = range.start().as_u64();
        let aligned = base.checked_next_multiple_of(alignment).ok_or(PageMapError::NoMemory)?;
        unsafe { self.user_memory.map_user_data(base, range.size(), false)? };
        Ok((aligned, MappedImage { range: Some(range), memory: self.user_memory.clone() }))
    }

    pub fn virtual_map_alloc(&self, virt_addr: VirtAddr, size: usize) -> Result<(), PageMapError> {
        let _guard = self.user_memory.lock();

        let start = virt_addr;
        let end = virt_addr + size as u64;
        if _guard.is_pinned(start.as_u64(), end.as_u64()) {
            return Err(PageMapError::RangePinned);
        }
        self.tracker
            .alloc(start.as_u64(), size as u64)
            .map_err(|_| PageMapError::NoMemory)?;

        let flags = self.private_mapping_flags();
        let res = unsafe { _guard.map_range(start.into(), end.as_u64() - start.as_u64(), flags) };
        if res.is_err() {
            unsafe {
                self.tracker.dealloc(start.as_u64(), size as u64);
            }
        }
        res
    }
    pub unsafe fn virtual_map(&self, virt_addr: VirtAddr, size: usize) -> Result<(), PageMapError> {
        let start = virt_addr;
        let end = virt_addr + size as u64;
        let guard = self.user_memory.lock();
        if guard.is_pinned(start.as_u64(), end.as_u64()) {
            return Err(PageMapError::RangePinned);
        }
        let flags = self.private_mapping_flags();
        unsafe { guard.map_range(start.into(), end.as_u64() - start.as_u64(), flags) }
    }
    pub fn virtual_map_auto_alloc(&self, size: usize) -> Result<VirtAddr, PageMapError> {
        let _guard = self.user_memory.lock();
        let start: VirtAddr = self
            .tracker
            .alloc_auto(size as u64)
            .ok_or(PageMapError::NoMemory)?
            .into();
        let end = start + size as u64;

        let flags = self.private_mapping_flags();

        unsafe {
            if let Err(error) = _guard.map_range(start.into(), end.as_u64() - start.as_u64(), flags)
            {
                self.tracker.dealloc(start.as_u64(), size as u64);
                return Err(error);
            }
        }

        Ok(start)
    }

    fn private_mapping_flags(&self) -> PageFlags {
        let flags = PageFlags::PRESENT | PageFlags::WRITABLE;
        if self.address_space_root == kernel_address_space_root() {
            flags
        } else {
            flags | PageFlags::USER_ACCESSIBLE
        }
    }

    pub fn unmap_user_vm(&self, virt_addr: VirtAddr, size: usize) -> Result<(), PageMapError> {
        let size = align_up_to_base_page(size as u64).ok_or(PageMapError::NoMemory)?;

        if size == 0 {
            return Ok(());
        }

        let start = virt_addr.as_u64();
        let end = start.checked_add(size).ok_or(PageMapError::NoMemory)?;
        let layout = ActivePlatform::user_virtual_layout();

        if start < layout.start || end > layout.end {
            return Err(PageMapError::NoMemory);
        }

        if start % layout.base_page_size != 0 {
            return Err(PageMapError::NoMemory);
        }

        let guard = self.user_memory.lock();
        if guard.is_pinned(start, end) {
            return Err(PageMapError::RangePinned);
        }

        unsafe {
            guard.unmap_range(virt_addr.into(), size)?;
            self.tracker.dealloc(start, size);
        }

        Ok(())
    }
    pub async fn load_module(&mut self, root_path: Path) -> Result<ModuleHandle, LoadError> {
        self.load_module_with_search_dirs(root_path, Vec::new())
            .await
    }

    pub async fn load_module_with_search_dirs(
        &mut self,
        root_path: Path,
        search_dirs: Vec<Path>,
    ) -> Result<ModuleHandle, LoadError> {
        let root_name = root_path.file_name().ok_or(LoadError::NoFile)?.to_string();
        let (search_dirs, existing) = self.module_search_state(search_dirs);
        let loaders = Self::prepare_module_load(root_path, search_dirs, existing).await?;
        self.commit_module_load(&root_name, loaders)
    }

    pub async fn load_module_for(
        program: &ProgramHandle,
        root_path: Path,
        search_dirs: Vec<Path>,
    ) -> Result<ModuleHandle, LoadError> {
        let root_name = root_path.file_name().ok_or(LoadError::NoFile)?.to_string();
        let (search_dirs, existing) = program.read().module_search_state(search_dirs);
        let loaders = Self::prepare_module_load(root_path, search_dirs, existing).await?;
        program.write().commit_module_load(&root_name, loaders)
    }
    fn module_search_state(&self, mut search_dirs: Vec<Path>) -> (Vec<Path>, BTreeSet<String>) {
        search_dirs.extend([
            self.image_path.parent().unwrap_or(self.working_dir.clone()),
            Path::from_string(r"C:\bin\mod").expect("valid built-in path"),
            Path::from_string(r"C:\system").expect("valid built-in path"),
        ]);
        let existing = self
            .exportables()
            .map(|unit| module_name(&unit.name()).to_ascii_lowercase())
            .collect();

        (search_dirs, existing)
    }

    async fn prepare_module_load(
        root_path: Path,
        search_dirs: Vec<Path>,
        mut seen: BTreeSet<String>,
    ) -> Result<Vec<PELoader>, LoadError> {
        let root_name =
            module_name(root_path.file_name().ok_or(LoadError::NoFile)?).to_ascii_lowercase();
        if seen.contains(&root_name) {
            return Ok(Vec::new());
        }
        let root = PELoader::new(&root_path).await?;
        let mut pending = vec![(root.list_import_dlls(), root)];
        seen.insert(root_name);
        let mut loaders = Vec::new();
        while let Some((mut imports, loader)) = pending.pop() {
            let Some(dll) = imports.pop() else {
                loaders.push(loader);
                continue;
            };
            pending.push((imports, loader));
            if !seen.insert(module_name(&dll).to_ascii_lowercase()) {
                continue;
            }
            let mut dependency = None;
            for directory in &search_dirs {
                let candidate = directory.clone().join(&dll).map_err(|_| LoadError::NoFile)?;
                match PELoader::new(&candidate).await {
                    Ok(loader) => {
                        dependency = Some(loader);
                        break;
                    }
                    Err(LoadError::NoFile) => continue,
                    Err(error) => return Err(error),
                }
            }
            let dependency = dependency.ok_or(LoadError::NoFile)?;
            pending.push((dependency.list_import_dlls(), dependency));
        }
        loaders.reverse();
        Ok(loaders)
    }

    fn commit_module_load(
        &mut self,
        root_name: &str,
        loaders: Vec<PELoader>,
    ) -> Result<ModuleHandle, LoadError> {
        if self.terminating {
            return Err(LoadError::TerminationPending);
        }
        let original_len = self.modules.read().len();
        let mut mapped = Vec::with_capacity(loaders.len());
        let result = (|| {
            for mut loader in loaders {
                if !self.has_module(loader.file_name()) {
                    let (image, handle) = loader.map_dll_unpatched(self)?;
                    mapped.push((loader, image, handle));
                }
            }
            for (loader, _, _) in &mut mapped {
                loader.patch_imports(self)?;
            }
            if self.address_space_root != kernel_address_space_root() {
                for (loader, _, _) in mapped.iter().rev() {
                    self.install_tls(loader)?;
                }
            }
            self.modules
                .read()
                .iter()
                .find(|module| {
                    module_name(&module.read().title).eq_ignore_ascii_case(module_name(root_name))
                })
                .cloned()
                .ok_or(LoadError::NotDLL)
        })();
        if result.is_ok() {
            for (loader, mut image, handle) in mapped {
                image.range.take().unwrap().into_allocated_range();
                let info = loader.pe;
                let base = info.loaded_image_base.as_u64();
                let (title, path, size) = {
                    let module = handle.read();
                    (module.title.clone(), module.image_path.to_string(), module.image_size)
                };
                let pdb = info.pdb.as_ref().map_or("<none>", |pdb| pdb.path.as_str());
                println!(
                    "DBG: Loaded DLL '{}' at VMM Range: {:#x} - {:#x} (Size: {:#x}) PDB at: {}",
                    title, base, base + size, size, pdb
                );
                let sections: Vec<_> = info.sections.iter().map(|section| DebugLoadedSection {
                    name: section.name.as_str(),
                    runtime_addr: base + section.virtual_address as u64,
                    size: section.virtual_size as u64,
                }).collect();
                module_loaded(&DebugLoadedModule {
                    name: &title,
                    path: Some(&path),
                    preferred_image_base: info.preferred_image_base,
                    loaded_image_base: base,
                    sections: &sections,
                });
                handle.write().pe_info = Some(info);
            }
        } else {
            for (loader, _, _) in &mapped {
                self.remove_tls(loader.pe.loaded_image_base);
            }
            self.modules.write().truncate(original_len);
        }
        result
    }

    pub fn unload_module(&mut self, target: &ModuleHandle) -> Result<(), LoadError> {
        if self.address_space_root == kernel_address_space_root() {
            return Err(LoadError::UnloadPinned);
        }
        {
            let module = target.read();
            let imports_target = |pe: &PeInfo| imports_module(pe, &module.title);
            if self.pe_info.as_ref().is_some_and(imports_target)
                || self.modules.get_mut().iter().any(|other| {
                    !Arc::ptr_eq(other, target)
                        && other.read().pe_info.as_ref().is_some_and(imports_target)
                })
            {
                return Err(LoadError::UnloadBusy);
            }
        }
        self.release_module(target)
    }

    pub(crate) fn unload_driver(&mut self, permit: DriverUnloadPermit) -> Result<(), LoadError> {
        let module = permit.into_module();
        if Arc::strong_count(&module) != 3 {
            return Err(LoadError::UnloadBusy);
        }
        self.release_module(&module)
    }

    fn release_module(&mut self, target: &ModuleHandle) -> Result<(), LoadError> {
        let index = self
            .modules
            .read()
            .iter()
            .position(|module| Arc::ptr_eq(module, target))
            .ok_or(LoadError::NoFile)?;
        let (base, size) = {
            let module = target.read();
            (module.image_base, module.image_size)
        };
        let guard = self.user_memory.lock();
        if guard.is_pinned(base.as_u64(), base.as_u64() + size) {
            return Err(LoadError::PageError(PageMapError::RangePinned));
        }
        unsafe {
            guard
                .unmap_range(base.into(), size)
                .map_err(LoadError::from)?;
        }
        unsafe { self.tracker.dealloc(base.as_u64(), size) };
        drop(guard);
        self.remove_tls(base);
        self.modules.write().remove(index);
        Ok(())
    }

    pub fn find_import(&self, dll_name: &str, symbol_name: &str) -> Result<VirtAddr, LoadError> {
        let want = module_name(dll_name);

        for export_unit in self.exportables() {
            if !module_name(&export_unit.name()).eq_ignore_ascii_case(want) {
                continue;
            }
            // TODO: add a method to exportable so we can check if the unit is being unloaded
            if let Some(export) = export_unit.exports().iter().find(|e| e.name == symbol_name) {
                return Ok(VirtAddr::new(export.vaddr as u64));
            }
        }

        Err(NoSuchSymbol(symbol_name.to_string()))
    }

    pub fn has_module(&self, name_lc: &str) -> bool {
        let want = module_name(name_lc);
        module_name(&self.title).eq_ignore_ascii_case(want)
            || self
                .modules
                .read()
                .iter()
                .any(|m| module_name(&m.read().title).eq_ignore_ascii_case(want))
    }

    pub(crate) fn retain_code(&self, addresses: &[usize]) -> Result<Vec<ModuleHandle>, LoadError> {
        let modules = self.modules.read();
        let mut retained = Vec::new();
    
        let image_base = self.image_base.as_u64() as usize;
        let image_size = self.pe_info
            .as_ref()
            .map_or(0, |pe| pe.size_of_image as usize);
    
        for address in addresses.iter().copied().filter(|address| *address != 0) {
            if self.pid == 0
                && address >= image_base
                && address - image_base < image_size
            {
                continue;
            }
    
            let module = modules
                .iter()
                .find(|module| {
                    let image = module.read();
                    let base = image.image_base.as_u64() as usize;
                    let size = image.image_size as usize;
                
                    address >= base && address - base < size
                })
                .ok_or(LoadError::NoFile)?;
    
            if module.read().registrations_closed {
                return Err(LoadError::UnloadPinned);
            }
    
            if !retained.iter().any(|other| Arc::ptr_eq(other, module)) {
                retained.try_reserve(1).map_err(|_| LoadError::NoMemory)?;
                retained.push(module.clone());
            }
        }
    
        Ok(retained)
    }

    pub fn module_containing(&self, address: VirtAddr) -> Option<ModuleHandle> {
        let modules = self.modules.try_read()?;

        modules.iter().find_map(|module| {
            let image = module.try_read()?;
            let start = image.image_base.as_u64();
            let end = start.checked_add(image.image_size)?;
            (address.as_u64() >= start && address.as_u64() < end).then(|| Arc::clone(module))
        })
    }

    pub fn resolve_handle_for(
        &self,
        handle: UserHandle,
        operation: ObjectOperation,
    ) -> Result<HandleEntry, HandleLookupError> {
        self.handle_table
            .read()
            .resolve_for(handle, operation)
            .cloned()
    }

    pub fn resolve_handle_entry(&self, handle: UserHandle) -> Option<HandleEntry> {
        self.handle_table.read().resolve_entry(handle).cloned()
    }

    pub fn create_user_handle_for_object(&self, obj: ObjectRef) -> UserHandle {
        let interface = obj.behavior().supported_interfaces();
        self.create_user_handle_with_interface(obj, interface)
    }

    pub fn create_user_handle_with_interface(
        &self,
        obj: ObjectRef,
        interface: InterfaceMask,
    ) -> UserHandle {
        self.handle_table
            .write()
            .insert(obj, interface)
            .unwrap_or(0)
    }

    pub fn close_user_handle(&self, handle: UserHandle) -> Option<ObjectRef> {
        self.handle_table.write().close(handle)
    }

    pub fn duplicate_user_handle(
        &self,
        handle: UserHandle,
        interface: InterfaceMask,
    ) -> UserHandle {
        self.handle_table
            .write()
            .duplicate(handle, interface)
            .unwrap_or(0)
    }

    pub fn publish_resource(
        &self,
        directory: &str,
        name: String,
        payload: ObjectPayload,
    ) -> Result<UserHandle, OmError> {
        if self.terminating {
            return Err(OmError::NotFound);
        }
        let path = format!("\\Process\\{}\\Resources\\{}\\{}", self.pid, directory, name);
        let object = Object::with_name(name, payload);
        let interface = object.behavior().supported_interfaces();
        let mut handles = self.handle_table.write();
        let handle = handles.insert(object.clone(), interface).map_err(|_| OmError::OutOfMemory)?;
        if let Err(error) = OBJECT_MANAGER.link(path, &object) {
            handles.close(handle);
            return Err(error);
        }
        Ok(handle)
    }

    pub fn has_handle(&self, pid: u64) -> Option<UserHandle> {
        self.handle_table.read().handle_to_program(pid)
    }

    pub fn add_routing_rule(&self, rule: RoutingRule) -> bool {
        let mut rules = self.routing_rules.lock();

        if let RoutingAction::Reroute(_) = rule.action {
            if rules
                .iter()
                .any(|r| r.msg_id == rule.msg_id && matches!(r.action, RoutingAction::Reroute(_)))
            {
                return false;
            }
        }

        rules.push(rule);
        true
    }

    pub fn clear_routing_rule(&self, msg_id: MessageId, from_pid: Option<u64>) {
        let mut rules = self.routing_rules.lock();
        rules.retain(|r| !(r.msg_id == msg_id && r.from_pid == from_pid));
    }

    pub fn receive_message(
        &self,
        msg: Message,
        sender_pid: u64,
        sender: Arc<Object>,
        receipt: Option<Arc<Object>>,
    ) -> Result<(), DeliveryError> {
        if self.terminating || !sender.is_alive() {
            return Err(DeliveryError::Closed);
        }
        let queue = {
            let rules = self.routing_rules.lock();
            let rule = rules.iter().find(|rule| {
                rule.msg_id == msg.id && rule.from_pid.is_none_or(|pid| pid == sender_pid)
            });
            match rule.map(|rule| &rule.action) {
                Some(RoutingAction::Block) => return Err(DeliveryError::Blocked),
                Some(RoutingAction::Reroute(queue)) => queue.clone(),
                Some(RoutingAction::Allow) | None => self.default_queue.clone(),
            }
        };
        queue.push_message(QueuedMessage {
            message: msg,
            recipient: Some(self.pid),
            sender: Some(Arc::downgrade(&sender)),
            receipt,
        })
    }
}

pub struct ProgramManager {
    next_pid: AtomicU64,
    pub(crate) programs: RwLock<BTreeMap<u64, ProgramHandle>>,
}

impl ProgramManager {
    pub const fn new() -> Self {
        Self {
            next_pid: AtomicU64::new(0),
            programs: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn add_program(&self, mut prog: Program) -> Result<u64, OmError> {
        OBJECT_MANAGER.ensure_standard_roots()?;
        let pid = self.next_pid.fetch_add(1, Ordering::SeqCst);
        prog.pid = pid;
        let main = prog.main_thread.clone();
        if let Some(task) = &main {
            task.inner.write().parent_pid = pid;
        }
        let handle = Arc::new(RwLock::new(prog));
        let mut entries = vec![
            (format!("\\Process\\{}\\Program", pid), Object::new(ObjectPayload::Program(handle.clone()))),
            (
                format!("\\Process\\{}\\Resources\\Queues\\Default", pid),
                Object::new(ObjectPayload::Queue(handle.read().default_queue.clone())),
            ),
        ];
        for module in handle.read().modules.read().iter() {
            module.write().parent_pid = pid;
            let name = guid_to_string(&generate_guid());
            entries.push((
                format!("\\Process\\{}\\Resources\\Modules\\{}", pid, name),
                Object::new(ObjectPayload::Module(module.clone())),
            ));
        }
        let program = handle.read();
        if program.terminating {
            return Err(OmError::NotFound);
        }
        let publish = |thread: Option<(u64, TaskHandle)>| {
            if let Some((id, task)) = thread {
                entries.push((
                    format!("\\Process\\{}\\Resources\\Threads\\{}", pid, id),
                    Object::new(ObjectPayload::Thread(task)),
                ));
            }
            let mut programs = self.programs.write();
            if programs.contains_key(&pid) {
                return Err(OmError::AlreadyExists);
            }
            OBJECT_MANAGER.link_many(entries)?;
            programs.insert(pid, handle.clone());
            Ok(pid)
        };
        if let Some(task) = main {
            scheduler().try_add_task_on(task.clone(), None, || OmError::OutOfMemory, |id| {
                publish(Some((id, task)))
            })
        } else {
            publish(None)
        }
    }

    pub fn get(&self, pid: u64) -> Option<ProgramHandle> {
        self.programs.read().get(&pid).map(Arc::clone)
    }

    pub(crate) fn try_with<R>(
        &self,
        pid: u64,
        f: impl FnOnce(Option<&Program>) -> R,
    ) -> Result<R, ()> {
        let programs = self.programs.try_read().ok_or(())?;
        let Some(program) = programs.get(&pid) else {
            return Ok(f(None));
        };
        let program = program.try_read().ok_or(())?;
        Ok(f(Some(&program)))
    }

    #[inline(never)]
    pub fn kill_program(&'static self, pid: u64) -> impl Future<Output = Result<(), LoadError>> {
        let supervisor = spawn::<KernelExecutorPlatform, _, _>(async move {
            if pid == 0 {
                return Err(LoadError::BadPID);
            }
            let handle = self.get(pid).ok_or(LoadError::BadPID)?;
            let (tasks, memory, root, tracker) = {
                let mut program = handle.write();
                if program.terminating {
                    return Err(LoadError::TerminationPending);
                }
                let main = program.main_thread.as_ref().ok_or(LoadError::NoMainThread)?;
                let mut tasks = program.managed_threads.lock().clone();
                tasks.push(main.clone());
                program.terminating = true;
                (tasks, program.user_memory.clone(), program.address_space_root, program.tracker.clone())
            };
            for task in &tasks {
                task.terminate();
            }
            for task in &tasks {
                poll_fn(|cx| {
                    let mut exit = task.exit.lock();
                    if exit.0 {
                        return Poll::Ready(());
                    }
                    exit.1 = Some(cx.waker().clone());
                    Poll::Pending
                }).await;
            }
            {
                let program = handle.read();
                program.default_queue.shutdown();
                for queue in program.extra_queues.lock().values() {
                    queue.shutdown();
                }
                program.handle_table.write().drain();
            }
            memory.teardown_or_defer(root, tracker);
            let retired = OBJECT_MANAGER.retire_subtree(format!("\\Process\\{pid}"));
            self.programs.write().remove(&pid);
            let exited = handle.read().exited.clone();
            let _ = exited.set(()).await;
            match retired {
                Ok(()) | Err(OmError::NotFound) => Ok(()),
                Err(error) => Err(LoadError::Publish(error)),
            }
        });
        async move {
            match supervisor.await {
                TaskOutcome::Completed(result) => result,
                TaskOutcome::Cancelled => Err(LoadError::TerminationUnavailable),
            }
        }
    }

    pub fn all(&self) -> Vec<ProgramHandle> {
        self.programs.read().values().cloned().collect()
    }
}

pub(crate) fn imports_module(pe: &PeInfo, title: &str) -> bool {
    let name = module_name(title);
    pe.imports.iter().any(|import| module_name(&import.dll).eq_ignore_ascii_case(name))
}

fn module_name(path: &str) -> &str {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match name.rsplit_once('.') {
        Some((stem, ext)) if ext.eq_ignore_ascii_case("dll") => stem,
        _ => name,
    }
}

lazy_static! {
    pub static ref PROGRAM_MANAGER: ProgramManager = ProgramManager::new();
}
