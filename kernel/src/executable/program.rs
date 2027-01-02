#[cfg(feature = "kernel-bench")]
use crate::benchmarking::{bench_span_guard, boot::Phase};
use crate::debug_metadata::{DebugLoadedModule, DebugLoadedSection, module_loaded};
use crate::drivers::pnp::driver_index::driver_integrity;
use crate::drivers::pnp::manager::PNP_MANAGER;
use crate::drivers::pnp::manager::unload::DriverUnloadPermit;
use crate::println;
use crate::executable::boot_packages::{SYSTEM_LIBRARIES, SYSTEM_LIBRARY_DIRECTORY};
use crate::executable::pe_loadable::PELoader;
use crate::executable::tls::TlsTemplate;
use crate::memory::paging::address_space::{AddressSpaceRoot, kernel_address_space_root};
use crate::memory::paging::layout::{align_up_to_base_page, base_page_size};
use crate::memory::user_pins::{MappedImage, UserMemoryPins, UserRangePin};
use crate::object_manager::manager::{OBJECT_MANAGER, Object, ObjectPayload};
use crate::object_manager::namespace::{PROCESS_ROOT, USER_ROOT, resource_path};
use crate::platform::{ActivePlatform, PagingPlatform};
use crate::scheduling::runtime::KernelExecutorPlatform;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::TaskHandle;
use crate::scheduling::rcu::{Rcu, ReadGuard};
use crate::scheduling::reclaim::{ReclaimNode, enqueue};
use crate::structs::completion_queue::SubmissionQueue;
use crate::util::generate_guid;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use alloc::{format, vec};
use async_lock::OnceCell;
use core::future::Future;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use user_types::startup::ProcessExitStatus;
use kernel_executor::runtime::{CallerFrame, TaskOutcome, spawn};
use crate::structs::io_request::message::{MessageQueue, MessageReceipt, Packet};
use crate::security::{Principal, Security};
use kernel_types::arch::{PageFlags, VirtAddr};
use kernel_types::device::ModuleHandle;
use kernel_types::fs::Path;
use kernel_types::guid_to_string;
use kernel_types::memory::Export;
use kernel_types::memory::{PeInfo, RangeManager};
use kernel_types::object_manager::OmError;
use user_types::message::SYSTEM_PROCESS_EXIT;
use user_types::object::{ObjectRights, RawHandle as UserHandle};
use user_types::syscall::MAX_DRIVER_MANIFEST_BYTES;
use kernel_types::status::LoadError::NoSuchSymbol;
use kernel_types::status::{LoadError, PageMapError};
use lazy_static::lazy_static;
use spin::{Mutex, MutexGuard, Once, RwLock};

type ObjectRef = Arc<Object>;
pub type ProgramHandle = Arc<RwLock<Program>>;

const INITIAL_HANDLE_CAPACITY: usize = 128;

#[inline]
fn obj_as_program(obj: &ObjectRef) -> Option<ProgramHandle> {
    match &obj.payload {
        ObjectPayload::Program(p) => Some(p.clone()),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct HandleEntry {
    pub object: ObjectRef,
    pub rights: ObjectRights,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleLookupError {
    Invalid,
    AccessDenied,
}

#[derive(Debug)]
pub(crate) enum BoundIo {
    File {
        backing: Arc<Object>,
        file: Option<Arc<Object>>,
    },
    DebugNop,
}

#[derive(Debug)]
#[repr(C)]
pub(crate) struct IoBinding {
    pub(crate) reclaim: ReclaimNode,
    pub(crate) key: [u64; 4],
    pub(crate) version: u64,
    pub(crate) queue: SubmissionQueue,
    pub(crate) operation: BoundIo,
    pub(crate) frame: CallerFrame<KernelExecutorPlatform>,
}

impl IoBinding {
    pub(crate) fn defer_reclaim(self: Box<Self>) {
        let node = NonNull::from(Box::leak(self)).cast();
        unsafe { enqueue(node) };
    }
}

#[derive(Debug)]
enum SlotEntry {
    Shared(HandleEntry),
    Resource(Weak<Object>, ObjectRights),
}

#[derive(Debug)]
struct HandleSlot {
    entry: SlotEntry,
    generation: u32,
    publication: u64,
}

#[derive(Debug)]
struct HandleAllocator {
    resources: BTreeMap<u32, ObjectRef>,
    free: Vec<(u32, u32)>,
    capacity: usize,
}

#[derive(Debug)]
pub struct HandleTable {
    pub(crate) version: Arc<AtomicU64>,
    pub(crate) owner_pid: AtomicU64,
    published: AtomicU64,
    chunks: [Once<Box<[Rcu<HandleSlot>]>>; 26],
    allocator: Mutex<HandleAllocator>,
}

pub(crate) struct HandleRead<'a> {
    table: &'a HandleTable,
    publication: u64,
}

pub(crate) struct HandleWriter<'a> {
    table: &'a HandleTable,
    allocator: MutexGuard<'a, HandleAllocator>,
    publication: u64,
}

impl HandleTable {
    pub fn new() -> Self {
        Self {
            version: Arc::new(AtomicU64::new(1)),
            owner_pid: AtomicU64::new(u64::MAX),
            published: AtomicU64::new(0),
            chunks: [const { Once::new() }; 26],
            allocator: Mutex::new(HandleAllocator { resources: BTreeMap::new(), free: Vec::new(), capacity: 0 }),
        }
    }

    #[inline(always)]
    pub(crate) fn read(&self) -> HandleRead<'_> {
        HandleRead {
            table: self,
            publication: self.published.load(Ordering::Acquire),
        }
    }

    pub(crate) fn write(&self) -> HandleWriter<'_> {
        HandleWriter {
            table: self,
            allocator: self.allocator.lock(),
            publication: self.published.load(Ordering::Relaxed).checked_add(1).expect("handle publication exhausted"),
        }
    }

    #[inline(always)]
    fn slot(&self, index: u32) -> Option<&Rcu<HandleSlot>> {
        let chunk = 25u32.saturating_sub(index.leading_zeros());
        let base = if chunk == 0 { 0 } else { 64u32 << chunk };
        self.chunks[chunk as usize].get()?.get((index - base) as usize)
    }

    #[inline]
    fn encode(slot: u32, generation: u32) -> UserHandle {
        ((generation as u64) << 32) | slot as u64
    }
}

impl HandleRead<'_> {
    #[inline(always)]
    fn lookup<'a>(&'a self, handle: UserHandle, guard: &'a ReadGuard) -> Option<&'a SlotEntry> {
        let slot = self.table.slot(handle as u32)?.get(guard)?;
        if slot.generation != (handle >> 32) as u32 || slot.publication > self.publication {
            return None;
        }
        Some(&slot.entry)
    }

    #[inline]
    pub(crate) fn borrow_for<'a>(
        &'a self,
        handle: UserHandle,
        required: ObjectRights,
        guard: &'a ReadGuard,
    ) -> Result<&'a HandleEntry, HandleLookupError> {
        let Some(SlotEntry::Shared(entry)) = self.lookup(handle, guard) else {
            return Err(HandleLookupError::Invalid);
        };
        entry.check(required)?;
        Ok(entry)
    }

    #[inline(always)]
    fn acquire(&self, handle: UserHandle) -> Option<HandleEntry> {
        let guard = ReadGuard::new();
        match self.lookup(handle, &guard)? {
            SlotEntry::Shared(entry) => Some(entry.clone()),
            SlotEntry::Resource(object, rights) => Some(HandleEntry {
                object: object.upgrade()?,
                rights: *rights,
            }),
        }
    }

    #[inline]
    pub(crate) fn resolve_for(
        &self,
        handle: UserHandle,
        required: ObjectRights,
    ) -> Result<HandleEntry, HandleLookupError> {
        let entry = self.acquire(handle).ok_or(HandleLookupError::Invalid)?;
        entry.check(required)?;
        Ok(entry)
    }
}

impl HandleEntry {
    #[inline(always)]
    fn check(&self, required: ObjectRights) -> Result<(), HandleLookupError> {
        if !self.object.is_alive() {
            return Err(HandleLookupError::Invalid);
        }
        if required.is_empty() || !self.rights.contains(required) {
            return Err(HandleLookupError::AccessDenied);
        }
        Ok(())
    }
}

impl HandleWriter<'_> {
    pub(crate) fn insert(
        &mut self,
        object: ObjectRef,
        rights: ObjectRights,
    ) -> Result<UserHandle, OmError> {
        if !object.is_alive() {
            return Err(OmError::NotFound);
        }
        if rights.is_empty() || !object.behavior().supported_rights().contains(rights) {
            return Err(OmError::AccessDenied);
        }
        if self.allocator.free.is_empty() {
            let start = self.allocator.capacity;
            if start > u32::MAX as usize {
                return Err(OmError::OutOfMemory);
            }
            let count = start.max(INITIAL_HANDLE_CAPACITY);
            let mut slots = Vec::new();
            slots.try_reserve_exact(count).map_err(|_| OmError::OutOfMemory)?;
            slots.resize_with(count, Rcu::empty);
            self.allocator.free.try_reserve_exact(start + count).map_err(|_| OmError::OutOfMemory)?;
            let chunk = 25u32.saturating_sub((start as u32).leading_zeros());
            self.table.chunks[chunk as usize].call_once(|| slots.into_boxed_slice());
            self.allocator.free.extend((start.max(1)..start + count).map(|i| (i as u32, 1)));
            self.allocator.capacity = start + count;
        }

        let &(index, generation) = self.allocator.free.last().unwrap();
        let immediate = match &object.payload {
            ObjectPayload::IoBufferBacking(_) | ObjectPayload::MemorySection(_)
            | ObjectPayload::MappingTarget(_) => true,
            ObjectPayload::Generic(value) => value.is::<MessageReceipt>() || value.is::<UserRangePin>(),
            _ => false,
        };
        let entry = if immediate {
            SlotEntry::Resource(Arc::downgrade(&object), rights)
        } else {
            SlotEntry::Shared(HandleEntry { object: object.clone(), rights })
        };
        let slot = Box::try_new(HandleSlot {
            generation,
            entry,
            publication: self.publication,
        }).map_err(|_| OmError::OutOfMemory)?;
        self.allocator.free.pop();
        object.user_handle_opened(rights);
        if immediate {
            self.allocator.resources.insert(index, object);
        }
        self.table.slot(index).unwrap().replace(Some(slot));
        Ok(HandleTable::encode(index, generation))
    }

    fn invalidate_transfers(&self) {
        let version = &self.table.version;
        let next = version.load(Ordering::Relaxed).checked_add(1).expect("handle version exhausted");
        version.store(next, Ordering::Release);
    }

    pub(crate) fn close(&mut self, handle: UserHandle) -> Option<ObjectRef> {
        let index = handle as u32;
        let slot = self.table.slot(index)?;
        let (generation, entry) = {
            let guard = ReadGuard::new();
            let current = slot.get(&guard)?;
            if current.generation != (handle >> 32) as u32 {
                return None;
            }
            let generation = current.generation;
            let entry = match &current.entry {
                SlotEntry::Shared(entry) => entry.clone(),
                SlotEntry::Resource(_, rights) => {
                    let rights = *rights;
                    drop(guard);
                    HandleEntry { object: self.allocator.resources.remove(&index).unwrap(), rights }
                }
            };
            (generation, entry)
        };
        let version = &self.table.version;
        let next = version.load(Ordering::Relaxed).checked_add(1).expect("handle version exhausted");
        version.store(0, Ordering::Release);
        slot.replace(None);
        version.store(next, Ordering::Release);
        entry.object.user_handle_closed(entry.rights);
        if generation < i32::MAX as u32 {
            self.allocator.free.push((index, generation + 1));
        }
        Some(entry.object)
    }

    fn handle_to_program(&self, target_pid: u64) -> Option<UserHandle> {
        (1..self.allocator.capacity).find_map(|index| {
            let (program, generation) = {
                let guard = ReadGuard::new();
                let slot = self.table.slot(index as u32)?.get(&guard)?;
                let SlotEntry::Shared(entry) = &slot.entry else { return None };
                (obj_as_program(&entry.object)?, slot.generation)
            };
            (program.read().pid == target_pid).then(|| HandleTable::encode(index as u32, generation))
        })
    }

    fn drain(&mut self) {
        self.invalidate_transfers();
        for index in 1..self.allocator.capacity {
            let generation = {
                let guard = ReadGuard::new();
                self.table.slot(index as u32).unwrap().get(&guard).map(|slot| slot.generation)
            };
            if let Some(generation) = generation {
                self.close(HandleTable::encode(index as u32, generation));
            }
        }
    }
}

impl Drop for HandleWriter<'_> {
    fn drop(&mut self) {
        self.table.published.store(self.publication, Ordering::Release);
    }
}

#[derive(Debug)]
pub struct ProcessExit {
    pub(crate) running: AtomicUsize,
    pub(crate) requested: AtomicBool,
    pub(crate) fault: Once<ProcessExitStatus>,
    pub(crate) completed: OnceCell<ProcessExitStatus>,
}

#[derive(Debug)]
pub struct Program {
    pub title: String,
    pub image_path: Path,
    pub pid: u64,
    pub image_base: VirtAddr,
    pub pe_info: Option<PeInfo>,
    pub threads: Arc<Mutex<Vec<TaskHandle>>>,
    pub(crate) address_waiters: Arc<Mutex<Vec<(u64, TaskHandle)>>>,
    pub(super) tls_templates: Vec<Option<TlsTemplate>>,
    pub(crate) tls_entry: Option<usize>,
    pub(crate) exception_dispatcher: Option<u64>,
    pub terminating: bool,
    pub(crate) exited: Arc<ProcessExit>,
    pub modules: RwLock<Vec<ModuleHandle>>,
    pub address_space_root: AddressSpaceRoot,
    pub tracker: Arc<RangeManager>,
    pub exports: Vec<Export>,

    pub handle_table: Arc<HandleTable>,
    pub working_dir: Path,

    pub security: Arc<Security>,
    pub parent: Weak<MessageQueue>,
    pub system_queue: Mutex<Option<Arc<MessageQueue>>>,
    pub queues: Mutex<Vec<Weak<MessageQueue>>>,
    pub user_memory: Arc<UserMemoryPins>,
}
impl Program {
    pub fn new(
        title: String,
        image_path: Path,
        image_base: VirtAddr,
        address_space_root: AddressSpaceRoot,
        tracker: Arc<RangeManager>,
        security: Arc<Security>,
    ) -> Self {
        let working_dir = image_path.parent().unwrap_or(image_path.clone());
        Self {
            title,
            image_path,
            pid: 0,
            image_base,
            pe_info: None,
            threads: Arc::new(Mutex::new(Vec::new())),
            address_waiters: Arc::new(Mutex::new(Vec::new())),
            tls_templates: Vec::new(),
            tls_entry: None,
            exception_dispatcher: None,
            terminating: false,
            exited: Arc::new(ProcessExit {
                running: AtomicUsize::new(0),
                requested: AtomicBool::new(false),
                fault: Once::new(),
                completed: OnceCell::new(),
            }),
            modules: RwLock::new(Vec::new()),
            exports: Vec::new(),
            // TODO: consider getting rid of this and having usermemory provide it
            address_space_root,
            tracker,
            handle_table: Arc::new(HandleTable::new()),
            working_dir,
            user_memory: Arc::new(UserMemoryPins::new(address_space_root)),
            security,
            parent: Weak::new(),
            system_queue: Mutex::new(None),
            queues: Mutex::new(Vec::new()),
        }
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

        let mut guard = self.user_memory.lock();
        if guard.is_pinned(start, end) {
            return Err(PageMapError::RangePinned);
        }

        unsafe {
            guard.unmap_range(virt_addr.into(), size)?;
            self.tracker.dealloc(start, size);
        }

        Ok(())
    }
    async fn load_driver_image(dll: &str, requested: Option<&Path>) -> Result<PELoader, LoadError> {
        if dll.contains(['/', '\\', ':', '\0']) {
            return Err(LoadError::NoFile);
        }
        let pkg = PNP_MANAGER.pkg_by_service(module_name(dll)).ok_or(LoadError::NoFile)?;
        if requested.is_some_and(|path| path != &pkg.image_path) {
            return Err(LoadError::NoFile);
        }
        let path = Path::from_string(&pkg.toml_path).map_err(|_| LoadError::NoFile)?;
        let manifest = PELoader::read_file(&path, MAX_DRIVER_MANIFEST_BYTES, None).await?;
        let integrity = driver_integrity(&pkg.name, &manifest)
            .ok_or_else(|| LoadError::Parse(format!("missing or invalid checksum for {}", pkg.name)))?;
        PELoader::new_checked(&pkg.image_path, Some(&integrity), None, None).await
    }

    pub async fn load_module_for(
        program: &ProgramHandle,
        root_path: Path,
        search_dirs: Vec<Path>,
    ) -> Result<ModuleHandle, LoadError> {
        let root_name = root_path.file_name().ok_or(LoadError::NoFile)?.to_string();
        let (search_dirs, existing, security) = program.read().module_search_state(search_dirs);
        let root = match security.as_deref() {
            None => Self::load_driver_image(&root_name, Some(&root_path)).await?,
            Some(s) if s.snapshot.is_some() || system_library(&root_name).is_some() => {
                PELoader::find_import(&root_name, &[], Some(s), false).await?
            }
            Some(s) => PELoader::new_checked(&root_path, None, Some(s), None).await?,
        };
        let loaders = Self::prepare_module_load(root, &search_dirs, existing, security.as_deref()).await?;
        program.write().commit_module_load(&root_name, loaders)
    }
    pub(super) fn module_search_state(
        &self,
        mut search_dirs: Vec<Path>,
    ) -> (Vec<Path>, BTreeSet<String>, Option<Arc<Security>>) {
        let userspace = self.address_space_root != kernel_address_space_root();
        if !userspace || self.security.snapshot.is_some() {
            search_dirs.clear();
        } else {
            if let Some(directory) = self.image_path.parent() {
                search_dirs.push(directory);
            }
            search_dirs.extend(self.security.library_paths.iter().cloned());
        }
        let mut existing = BTreeSet::new();
        existing.insert(module_name(&self.title).to_ascii_lowercase());
        for module in self.modules.read().iter() {
            existing.insert(module_name(&module.read().title).to_ascii_lowercase());
        }

        (search_dirs, existing, userspace.then(|| self.security.clone()))
    }

    pub(super) async fn prepare_module_load(
        root: PELoader,
        search_dirs: &[Path],
        mut seen: BTreeSet<String>,
        security: Option<&Security>,
    ) -> Result<Vec<PELoader>, LoadError> {
        let root_name = module_name(root.file_name()).to_ascii_lowercase();
        if seen.contains(&root_name) {
            return Ok(Vec::new());
        }
        let mut pending = vec![(root.list_import_dlls(), root)];
        seen.insert(root_name);
        let mut loaders = Vec::new();
        while let Some((mut imports, loader)) = pending.pop() {
            let Some(dll) = imports.pop() else {
                loaders.push(loader);
                continue;
            };
            let protected = security.is_some() && in_system_directory(&loader.path);
            pending.push((imports, loader));
            if !seen.insert(module_name(&dll).to_ascii_lowercase()) {
                continue;
            }
            let dependency = match security {
                Some(_) => PELoader::find_import(&dll, search_dirs, security, protected).await?,
                None => Self::load_driver_image(&dll, None).await?,
            };
            pending.push((dependency.list_import_dlls(), dependency));
        }
        loaders.reverse();
        Ok(loaders)
    }

    pub(crate) fn commit_module_load(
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
            #[cfg(feature = "kernel-bench")]
            let mapping = bench_span_guard("module.map");
            for mut loader in loaders {
                if !self.has_module(loader.file_name()) {
                    let (image, handle) = loader.reserve_dll(self)?;
                    mapped.push((loader, image, handle));
                }
            }
            #[cfg(feature = "kernel-bench")]
            {
                drop(mapping);
                Phase::PatchImports.mark();
            }
            if self.address_space_root == kernel_address_space_root() {
                for (loader, _, _) in &mut mapped {
                    loader.patch_imports(self)?;
                }
            } else {
                for (loader, _, _) in mapped.iter().rev() {
                    let pages = loader.user_pages(self)?;
                    self.user_memory.lock().map_image(
                        loader.pe.loaded_image_base, &pages, Some(loader.path.as_str()),
                    )?;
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
            #[cfg(feature = "kernel-bench")]
            Phase::PublishDrivers.mark();
            #[cfg(feature = "kernel-bench")]
            let _publish = bench_span_guard("module.publish");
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
        let mut guard = self.user_memory.lock();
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

    pub(super) fn find_import(&self, dll_name: &str, symbol_name: &str, protected: bool) -> Result<VirtAddr, LoadError> {
        let want = module_name(dll_name);
        let protected = protected || (self.security.identity != 0 && system_library(dll_name).is_some());
        if !protected && module_name(&self.title).eq_ignore_ascii_case(want)
            && let Some(export) = self.exports.iter().find(|e| e.name == symbol_name)
        {
            return Ok(VirtAddr::new(export.vaddr as u64));
        }
        for module in self.modules.read().iter() {
            let module = module.read();
            if !module_name(&module.title).eq_ignore_ascii_case(want)
                || (protected && !in_system_directory(&module.image_path))
            {
                continue;
            }
            if let Some(export) = module.exports.iter().find(|e| e.name == symbol_name) {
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
        required: ObjectRights,
    ) -> Result<HandleEntry, HandleLookupError> {
        self.handle_table
            .read()
            .resolve_for(handle, required)
    }

    pub fn resolve_handle_entry(&self, handle: UserHandle) -> Option<HandleEntry> {
        self.handle_table.read().acquire(handle).filter(|entry| entry.object.is_alive())
    }

    pub fn create_private_handle(&self, payload: ObjectPayload) -> UserHandle {
        let object = Object::new(payload);
        let rights = object.behavior().supported_rights();
        self.create_user_handle(object, rights)
    }

    pub fn create_user_handle(
        &self,
        obj: ObjectRef,
        rights: ObjectRights,
    ) -> UserHandle {
        self.handle_table
            .write()
            .insert(obj, rights)
            .unwrap_or(0)
    }

    pub fn close_user_handle(&self, handle: UserHandle) -> Option<ObjectRef> {
        self.handle_table.write().close(handle)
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
        let path = resource_path(self.pid, directory, name);
        let object = Object::owned(self.pid, payload);
        let rights = object.behavior().supported_rights();
        let mut handles = self.handle_table.write();
        let handle = handles.insert(object.clone(), rights)?;
        if let Err(error) = OBJECT_MANAGER.link(path, &object) {
            handles.close(handle);
            return Err(error);
        }
        Ok(handle)
    }

    pub fn has_handle(&self, pid: u64) -> Option<UserHandle> {
        self.handle_table.write().handle_to_program(pid)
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

    pub fn add_program(&self, mut prog: Program) -> Result<ProgramHandle, OmError> {
        let pid = self.next_pid.fetch_add(1, Ordering::SeqCst);
        if pid == 0 {
            OBJECT_MANAGER.ensure_standard_roots()?;
        }
        prog.pid = pid;
        prog.handle_table.owner_pid.store(pid, Ordering::Release);
        let entry = prog.threads.lock().first().cloned();
        if let Some(task) = &entry {
            task.inner.write().parent_pid = pid;
        }
        let handle = Arc::new(RwLock::new(prog));
        let mut entries = vec![
            (format!(r"{PROCESS_ROOT}\{pid}\Program"), Object::owned(pid, ObjectPayload::Program(handle.clone()))),
        ];
        if pid != 0 {
            entries.push((
                format!(r"{PROCESS_ROOT}\{pid}{USER_ROOT}"),
                Object::user_directory(Principal::Process(pid)),
            ));
        }
        for module in handle.read().modules.read().iter() {
            module.write().parent_pid = pid;
            let name = guid_to_string(&generate_guid());
            entries.push((
                resource_path(pid, "Modules", name),
                Object::owned(pid, ObjectPayload::Module(module.clone())),
            ));
        }
        let program = handle.read();
        if program.terminating {
            return Err(OmError::NotFound);
        }
        let publish = |thread: Option<(u64, TaskHandle)>| {
            if let Some((id, task)) = thread {
                entries.push((
                    resource_path(pid, "Threads", id),
                    Object::owned(pid, ObjectPayload::Thread(task.user_thread().ok_or(OmError::NotFound)?.clone())),
                ));
            }
            let mut programs = self.programs.write();
            if programs.contains_key(&pid) {
                return Err(OmError::AlreadyExists);
            }
            OBJECT_MANAGER.link_many(entries)?;
            programs.insert(pid, handle.clone());
            Ok(handle.clone())
        };
        if let Some(task) = entry {
            scheduler().try_add_task_on(task.clone(), None, || OmError::OutOfMemory, |id| {
                let published = publish(Some((id, task)))?;
                program.exited.running.store(1, Ordering::Release);
                Ok(published)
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
    pub fn kill_program(&'static self, pid: u64, status: ProcessExitStatus) -> impl Future<Output = Result<(), LoadError>> {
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
                program.exited.requested.store(true, Ordering::Release);
                let tasks = program.threads.lock().clone();
                let handles = program.handle_table.write();
                program.handle_table.owner_pid.store(u64::MAX, Ordering::Release);
                handles.invalidate_transfers();
                drop(handles);
                program.terminating = true;
                (tasks, program.user_memory.clone(), program.address_space_root, program.tracker.clone())
            };
            for task in &tasks {
                task.terminate();
            }
            for task in &tasks {
                if let Some(thread) = task.user_thread() {
                    thread.wait().await;
                }
            }
            {
                let program = handle.write();
                if let Some(queue) = program.system_queue.lock().take() {
                    queue.shutdown();
                }
                for queue in program.queues.lock().drain(..).filter_map(|q| q.upgrade()) {
                    queue.shutdown();
                }
                program.handle_table.write().drain();
            }
            memory.teardown_or_defer(root, tracker);
            let retired = OBJECT_MANAGER.retire_subtree(format!(r"{PROCESS_ROOT}\{pid}"));
            self.programs.write().remove(&pid);
            let (parent, exited) = {
                let program = handle.read();
                (program.parent.upgrade(), program.exited.clone())
            };
            let status = exited.fault.get().copied().unwrap_or(status);
            let _ = exited.completed.set(status).await;
            if let Some(queue) = parent {
                let _ = queue.post(Packet {
                    sender: 0, kind: SYSTEM_PROCESS_EXIT, no_overflow: false, data: pid.to_le_bytes().to_vec(), handles: Vec::new(), delivery: None,
                });
            }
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

pub(super) fn in_system_directory(path: &Path) -> bool {
    path.as_str().rsplit_once('/').is_some_and(|(dir, _)| dir.eq_ignore_ascii_case(SYSTEM_LIBRARY_DIRECTORY))
}

pub(crate) fn system_library(name: &str) -> Option<&'static str> {
    SYSTEM_LIBRARIES.iter().copied()
        .find(|path| module_name(path).eq_ignore_ascii_case(module_name(name)))
}

lazy_static! {
    pub static ref PROGRAM_MANAGER: ProgramManager = ProgramManager::new();
}
