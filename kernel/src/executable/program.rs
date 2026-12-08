use crate::drivers::pnp::manager::unload::DriverUnloadPermit;
use crate::executable::pe_loadable::PELoader;
use crate::memory::paging::address_space::{AddressSpaceRoot, kernel_address_space_root};
use crate::memory::paging::layout::align_up_to_base_page;
use crate::memory::user_pins::UserMemoryPins;
use crate::object_manager::manager::{
    InterfaceMask, OBJECT_MANAGER, Object, ObjectOperation, ObjectPayload,
};
use crate::platform::{enable_interrupts_and_halt, user_vm_layout};
use crate::println;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::TaskHandle;
use crate::util::generate_guid;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use alloc::{format, vec};
use core::fmt;
use core::fmt::{Debug, Formatter};
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_sync::queues::AsyncMpmcQueue;
use kernel_types::arch::{PageFlags, VirtAddr};
use kernel_types::device::ModuleHandle;
use kernel_types::fs::Path;
use kernel_types::guid_to_string;
use kernel_types::memory::Export;
use kernel_types::memory::{PeInfo, RangeManager};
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
pub struct MessageQueue {
    pub(crate) queue: AsyncMpmcQueue<Message>,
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

    pub fn push_message(&self, msg: Message) {
        let _ = self.queue.push(msg);
    }

    pub fn try_pop_message(&self) -> Option<Message> {
        self.queue.try_pop().ok()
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
        if self.generation == u32::MAX {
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

    pub fn resolve(&self, handle: UserHandle) -> Option<ObjectRef> {
        self.resolve_entry(handle).map(|entry| entry.object.clone())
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
        let sender = u64::from_le_bytes(self.0[8..16].try_into().ok()?);
        let delivery = u64::from_le_bytes(self.0[16..24].try_into().ok()?);
        Some(Message {
            id,
            sender: (sender != 0).then_some(sender),
            delivery: (delivery != 0).then_some(delivery),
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
    Callback(TaskHandle, Option<QueueHandle>),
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
                _guard.unmap_range(start.into(), size as u64)?;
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
                _guard.unmap_range(start.into(), size as u64)?;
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
        let layout = user_vm_layout();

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
            .map(|unit| strip_ext(&unit.name()).to_ascii_lowercase())
            .collect();

        (search_dirs, existing)
    }

    async fn prepare_module_load(
        root_path: Path,
        search_dirs: Vec<Path>,
        mut seen: BTreeSet<String>,
    ) -> Result<Vec<PELoader>, LoadError> {
        let root_name =
            strip_ext(root_path.file_name().ok_or(LoadError::NoFile)?).to_ascii_lowercase();
        if seen.contains(&root_name) {
            return Ok(Vec::new());
        }
        let mut pending = vec![PELoader::new(&root_path).await.ok_or(LoadError::NoFile)?];
        seen.insert(root_name);
        let mut loaders = Vec::new();
        while let Some(loader) = pending.pop() {
            for dll in loader.list_import_dlls() {
                if !seen.insert(strip_ext(&dll).to_ascii_lowercase()) {
                    continue;
                }
                let mut dependency = None;
                for directory in &search_dirs {
                    let candidate = directory
                        .clone()
                        .join(&dll)
                        .map_err(|_| LoadError::NoFile)?;
                    if let Some(loader) = PELoader::new(&candidate).await {
                        dependency = Some(loader);
                        break;
                    }
                }
                pending.push(dependency.ok_or(LoadError::NoFile)?);
            }
            loaders.push(loader);
        }
        Ok(loaders)
    }

    fn commit_module_load(
        &mut self,
        root_name: &str,
        loaders: Vec<PELoader>,
    ) -> Result<ModuleHandle, LoadError> {
        let mut mapped = Vec::new();
        let mut mapped_handles = Vec::new();
        for mut loader in loaders {
            if self.has_module(loader.file_name()) {
                continue;
            }
            match loader.map_dll_unpatched(self) {
                Ok(handle) => mapped_handles.push(handle),
                Err(error) => {
                    self.rollback_module_load(&mapped_handles);
                    return Err(error);
                }
            }
            mapped.push(loader);
        }
        for loader in &mut mapped {
            if let Err(error) = loader.patch_imports(self) {
                self.rollback_module_load(&mapped_handles);
                return Err(error);
            }
        }
        self.modules
            .read()
            .iter()
            .find(|module| {
                strip_ext(&module.read().title).eq_ignore_ascii_case(strip_ext(root_name))
            })
            .cloned()
            .ok_or(LoadError::NotDLL)
    }

    fn rollback_module_load(&mut self, modules: &[ModuleHandle]) {
        for module in modules.iter().rev() {
            let _ = self.release_module(module);
        }
    }

    pub fn unload_module(&mut self, target: &ModuleHandle) -> Result<(), LoadError> {
        if self.address_space_root == kernel_address_space_root() {
            return Err(LoadError::UnloadPinned);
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
        let _guard = self.user_memory.lock();
        unsafe {
            _guard
                .unmap_range(base.into(), size)
                .map_err(LoadError::from)?;
        }
        unsafe { self.tracker.dealloc(base.as_u64(), size) };
        self.modules.write().remove(index);
        Ok(())
    }

    pub fn kill(&mut self) -> Result<(), LoadError> {
        let main_thread = self.main_thread.as_ref().ok_or(LoadError::NoMainThread)?;
        let mut tasks = self.managed_threads.lock().clone();
        tasks.push(main_thread.clone());
        for task in &tasks {
            let _ = scheduler().delete_task(task.task_id());
        }
        while tasks
            .iter()
            .any(|task| scheduler().get_task_by_id(task.task_id()).is_some())
        {
            enable_interrupts_and_halt();
        }

        self.user_memory
            .teardown_or_defer(self.address_space_root, self.tracker.clone());

        Ok(())
    }

    pub fn find_import(&self, dll_name: &str, symbol_name: &str) -> Result<VirtAddr, LoadError> {
        let want = strip_ext(dll_name);

        for export_unit in self.exportables() {
            if !strip_ext(&export_unit.name()).eq_ignore_ascii_case(want) {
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
        let want = strip_ext(name_lc);
        strip_ext(&self.title).eq_ignore_ascii_case(want)
            || self
                .modules
                .read()
                .iter()
                .any(|m| strip_ext(&m.read().title).eq_ignore_ascii_case(want))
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

    pub fn resolve_handle(&self, handle: UserHandle) -> Option<ObjectRef> {
        self.handle_table.read().resolve(handle)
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

    pub fn new_mq(&self) -> ObjectRef {
        let qh = Arc::new(MessageQueue::new());
        let base = format!("\\Process\\{}\\Resources\\Queues", self.pid);
        let _ = OBJECT_MANAGER.mkdir_p("\\Process");
        let _ = OBJECT_MANAGER.mkdir_p(format!("\\Process\\{}", self.pid));
        let _ = OBJECT_MANAGER.mkdir_p(base.clone());

        let name = guid_to_string(&generate_guid());
        let q_obj = Object::with_name(name.clone(), ObjectPayload::Queue(qh));
        let _ = OBJECT_MANAGER.link(format!("{}\\{}", base, name), &q_obj);
        q_obj
    }

    pub fn has_handle(&self, pid: u64) -> Option<UserHandle> {
        self.handle_table.read().handle_to_program(pid)
    }

    pub fn add_routing_rule(&self, rule: RoutingRule) {
        let mut rules = self.routing_rules.lock();

        if let RoutingAction::Reroute(_) = rule.action {
            if rules
                .iter()
                .any(|r| r.msg_id == rule.msg_id && matches!(r.action, RoutingAction::Reroute(_)))
            {
                return;
            }
        }

        rules.push(rule);
    }

    pub fn clear_routing_rule(&self, msg_id: MessageId, from_pid: Option<u64>) {
        let mut rules = self.routing_rules.lock();
        rules.retain(|r| !(r.msg_id == msg_id && r.from_pid == from_pid));
    }

    pub fn receive_message(&self, msg: Message) {
        let sender_pid = msg
            .sender
            .and_then(|sender| self.handle_table.read().resolve(sender))
            .and_then(|object| obj_as_program(&object))
            .map(|program| program.read().pid);
        let rule_opt = {
            let rules = self.routing_rules.lock();
            rules
                .iter()
                .find(|r| {
                    r.msg_id == msg.id && r.from_pid.is_none_or(|pid| sender_pid == Some(pid))
                })
                .cloned()
        };

        match rule_opt.map(|r| r.action) {
            Some(RoutingAction::Block) => {}

            Some(RoutingAction::Allow) | None => {
                self.default_queue.push_message(msg);
            }

            Some(RoutingAction::Reroute(qh)) => {
                qh.push_message(msg);
            }

            Some(RoutingAction::Callback(th, qh_opt)) => {
                if let Some(qh) = qh_opt {
                    qh.push_message(msg);
                } else {
                    self.default_queue.push_message(msg);
                }

                let task = th;
                if task.is_terminated() {}
            }
        }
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

    pub fn add_program(&self, mut prog: Program) -> u64 {
        let _ = OBJECT_MANAGER.ensure_standard_roots();
        let pid = self.next_pid.fetch_add(1, Ordering::SeqCst);
        prog.pid = pid;
        if let Some(ref mut task) = prog.main_thread {
            task.inner.write().parent_pid = pid;
        }

        let handle = Arc::new(RwLock::new(prog));
        self.programs.write().insert(pid, handle.clone());

        let proc_dir = format!("\\Process\\{}", pid);
        let resource_dir = format!("{}\\Resources", proc_dir);
        let queue_dir = format!("{}\\Queues", resource_dir);
        let thread_dir = format!("{}\\Threads", resource_dir);
        let completion_dir = format!("{}\\CompletionQueues", resource_dir);
        let endpoint_dir = format!("{}\\IoEndpoints", resource_dir);
        let module_dir = format!("{}\\Modules", resource_dir);
        let _ = OBJECT_MANAGER.mkdir_p("\\Process");
        let _ = OBJECT_MANAGER.mkdir_p(proc_dir.clone());
        let _ = OBJECT_MANAGER.mkdir_p(resource_dir);
        let _ = OBJECT_MANAGER.mkdir_p(queue_dir.clone());
        let _ = OBJECT_MANAGER.mkdir_p(thread_dir.clone());
        let _ = OBJECT_MANAGER.mkdir_p(completion_dir);
        let _ = OBJECT_MANAGER.mkdir_p(endpoint_dir);
        let _ = OBJECT_MANAGER.mkdir_p(module_dir.clone());

        let prog_obj = Object::with_name(
            "Program".to_string(),
            ObjectPayload::Program(handle.clone()),
        );
        let _ = OBJECT_MANAGER.link(format!("{}\\Program", proc_dir), &prog_obj);

        let dq_obj = Object::with_name(
            "DefaultQueue".to_string(),
            ObjectPayload::Queue(handle.read().default_queue.clone()),
        );
        let _ = OBJECT_MANAGER.link(format!("{}\\Default", queue_dir), &dq_obj);

        if let Some(main_thread) = handle.read().main_thread.clone() {
            let thread_obj = Object::with_name(
                main_thread.task_id().to_string(),
                ObjectPayload::Thread(main_thread.clone()),
            );
            let _ = OBJECT_MANAGER.link(
                format!("{}\\{}", thread_dir, main_thread.task_id()),
                &thread_obj,
            );
        }

        let modules = handle.read().modules.read().clone();
        for module in modules {
            let name = guid_to_string(&generate_guid());
            let module_obj = Object::with_name(name.clone(), ObjectPayload::Module(module));
            let _ = OBJECT_MANAGER.link(format!("{}\\{}", module_dir, name), &module_obj);
        }

        pid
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

    pub fn start_pid(&self, pid: u64) -> Option<TaskHandle> {
        let handle = self.get(pid)?;
        let task_arc = {
            let prog = handle.read();
            prog.main_thread.as_ref()?.clone()
        };
        let tid = task_arc.task_id();
        scheduler().add_task(task_arc);
        scheduler().get_task_by_id(tid)
    }

    pub fn kill_program(&self, pid: u64) -> Result<(), LoadError> {
        let handle = self.get(pid).ok_or(LoadError::BadPID)?;
        handle.write().kill()?;
        handle.read().handle_table.write().drain();
        let _ = OBJECT_MANAGER.retire_subtree(format!("\\Process\\{}", pid));
        self.programs.write().remove(&pid);
        Ok(())
    }

    pub fn all(&self) -> Vec<ProgramHandle> {
        self.programs.read().values().cloned().collect()
    }
}
fn basename(s: &str) -> &str {
    s.rsplit(|c| c == '/' || c == '\\').next().unwrap_or(s)
}
fn strip_ext(s: &str) -> &str {
    let s = basename(s);

    match s.rfind('.') {
        Some(0) | None => s,
        Some(dot) => &s[..dot],
    }
}

lazy_static! {
    pub static ref PROGRAM_MANAGER: ProgramManager = ProgramManager::new();
}
