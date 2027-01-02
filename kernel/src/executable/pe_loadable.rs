use super::boot_packages::{BootImage, SYSTEM_LIBRARY_DIRECTORY};
use super::program::{PROGRAM_MANAGER, Program, ProgramHandle, in_system_directory, system_library};
use crate::object_manager::manager::{Object, ObjectPayload};
use crate::println;
use crate::security::{Launch, Security};
use crate::structs::io_request::message::MessageQueue;
use user_types::message::QueueConfig;
use user_types::object::ObjectRights;
use user_types::security::MAX_IMAGE_BYTES;
use super::tls_entry;
use crate::file_system::access::{NAMESPACE, require};
use crate::file_system::file::File;
use crate::memory::paging::address_space::{create_user_address_space, kernel_address_space_root};
use crate::memory::paging::layout::base_page_size;
use crate::memory::user_pins::image::ImagePage;
use crate::memory::user_pins::{MappedImage, PrivateMemory, UserMemoryPins};
use crate::platform::{ActivePlatform, PagingPlatform, resolve_mapping_in_root};
use crate::scheduling::task::Task;
use crate::util::nul_position;
use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::convert::TryFrom;
use core::iter::{from_fn, once};
use core::ops::{Deref, Range};
use core::ptr::copy_nonoverlapping;
use core::slice::from_raw_parts;
use core::str::from_utf8;
use goblin::pe::PE;
use goblin::pe::dll_characteristic::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE};
use goblin::pe::tls::ImageTlsDirectory;
use kernel_abi::arch::{INSTRUCTION_ALIGNMENT, PE_MACHINE};
use user_types::startup::{ImageIntegrity, PROCESS_STARTUP_VERSION, ProcessStartup, STARTUP_INITIAL};
use kernel_types::arch::{PageFlags, VirtAddr};
use kernel_types::device::ModuleHandle;
use kernel_types::error::{ErrorKind, FileErrorKind};
use kernel_types::fs::Path;
use user_acl::FileRights;
use user_types::fs::OpenFlags;
use kernel_types::memory::{
    Export, Module, PeExportInfo, PeImportInfo, PeInfo, PePdbFormat, PePdbInfo, PeSectionInfo,
    RangeGeometry, RangeManager, RangeReservation,
};
use kernel_types::status::LoadError;
use registry_format::image_checksum;
use spin::rwlock::RwLock;

const EXCEPTION_DISPATCHER: &str = "leeward_exception_dispatch_v1";

pub(crate) fn executable_address(pe: &PeInfo, address: u64) -> bool {
    let Some(rva) = address.checked_sub(pe.loaded_image_base.as_u64()) else {
        return false;
    };
    address.is_multiple_of(INSTRUCTION_ALIGNMENT)
        && rva < u64::from(pe.size_of_image)
        && pe.sections.iter().any(|section| {
            section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
                && rva.checked_sub(u64::from(section.virtual_address))
                    .is_some_and(|offset| offset + INSTRUCTION_ALIGNMENT <= u64::from(section.raw_size))
        })
}

pub(crate) enum ImageSource {
    File(Box<[u8]>),
    Snapshot(Arc<Vec<u8>>),
    Boot(BootImage),
}

impl Deref for ImageSource {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::File(bytes) => bytes,
            Self::Snapshot(bytes) => bytes,
            Self::Boot(image) => image,
        }
    }
}

pub struct PELoader {
    buffer: ImageSource,
    pub(crate) pe: PeInfo,
    pub(super) tls: Option<ImageTlsDirectory>,
    pub(super) tls_callbacks: Vec<u64>,
    relocations: Option<Range<usize>>,
    private_directories: [Option<Range<u32>>; 2],
    pub(super) path: Path,
}

struct PendingProcess {
    memory: Arc<UserMemoryPins>,
    tracker: Option<Arc<RangeManager>>,
}

impl Drop for PendingProcess {
    fn drop(&mut self) {
        if let Some(tracker) = self.tracker.take() {
            self.memory.teardown_or_defer(self.memory.address_space_root(), tracker);
        }
    }
}

impl PELoader {
    pub(super) async fn read_file(
        path: &Path,
        limit: usize,
        security: Option<&Security>,
    ) -> Result<Box<[u8]>, LoadError> {
        let (file, info) = async {
            let _namespace = if let Some(security) = security {
                let guard = NAMESPACE.read().await;
                require(path, security, FileRights::EXECUTE, false).await?;
                Some(guard)
            } else {
                None
            };
            File::open_with_info(path, &[OpenFlags::Open, OpenFlags::ReadOnly]).await
        }
        .await
        .map_err(|error| match error.kind() {
            ErrorKind::File(FileErrorKind::PathNotFound) => LoadError::NoFile,
            _ => LoadError::Io(error),
        })?;
        if info.size > limit as u64 {
            let _ = file.close().await;
            return Err(LoadError::Parse("file size exceeds limit".to_string()));
        }
        let mut buffer = Vec::new();
        if buffer.try_reserve_exact(info.size as usize).is_err() {
            let _ = file.close().await;
            return Err(LoadError::NoMemory);
        }
        buffer.resize(info.size as usize, 0);
        let mut buffer = buffer.into_boxed_slice();
        let read = file.read_exact_at(0, &mut buffer).await;
        let close = file.close().await;
        read.map_err(|failure| LoadError::Io(failure.error))?;
        close.map_err(LoadError::Io)?;
        Ok(buffer)
    }

    pub(super) async fn new_checked(
        path: &Path,
        integrity: Option<&ImageIntegrity>,
        security: Option<&Security>,
        approved: Option<&[u8]>,
    ) -> Result<Self, LoadError> {
        let limit = if integrity.is_some() { MAX_IMAGE_BYTES } else { usize::MAX };
        let limit = approved.map_or(limit, |bytes| limit.min(bytes.len()));
        let buffer = Self::read_file(path, limit, security).await?;
        if approved.is_some_and(|bytes| bytes != buffer.as_ref()) {
            return Err(LoadError::Parse("approved image changed".to_string()));
        }
        Self::from_source(path, ImageSource::File(buffer), integrity)
    }

    pub(crate) fn from_source(
        path: &Path,
        buffer: ImageSource,
        integrity: Option<&ImageIntegrity>,
    ) -> Result<Self, LoadError> {
        if integrity.is_some_and(|expected| image_checksum(&expected.binding, &buffer) != expected.checksum) {
            println!("loader: checksum mismatch for {}", path.as_str());
            return Err(LoadError::Parse("image checksum mismatch".to_string()));
        }
        let pe = PE::parse(&buffer).map_err(|error| LoadError::Parse(error.to_string()))?;
        if !pe.is_64 {
            return Err(LoadError::Not64Bit);
        }
        if pe.header.coff_header.machine != PE_MACHINE {
            return Err(LoadError::IsNotExecutable);
        }
        let opt_hdr = pe.header.optional_header.as_ref().ok_or(LoadError::MissingSections)?;
        let image_size = opt_hdr.windows_fields.size_of_image;
        let tls = opt_hdr.data_directories.get_tls_table();
        let iat = opt_hdr.data_directories.get_import_address_table();
        let exceptions = opt_hdr.data_directories.get_exception_table();
        if tls.is_some_and(|dir| dir.size < 40)
            || [tls, iat, exceptions].into_iter().flatten().any(|dir| {
                dir.virtual_address.checked_add(dir.size).is_none_or(|end| end > image_size)
            })
        {
            return Err(LoadError::MissingSections);
        }
        if pe.sections.is_empty() || image_size == 0 {
            return Err(LoadError::MissingSections);
        }
        for section in &pe.sections {
            if section.pointer_to_raw_data.checked_add(section.size_of_raw_data)
                .is_none_or(|end| end as usize > buffer.len())
                || section.virtual_address.checked_add(section.virtual_size.max(section.size_of_raw_data))
                    .is_none_or(|end| end > image_size)
            {
                return Err(LoadError::MissingSections);
            }
        }
        if pe.imports.iter().any(|import| import.offset.checked_add(8)
            .is_none_or(|end| end > image_size as usize))
            || pe.exports.iter().any(|export| export.rva >= image_size as usize)
        {
            return Err(LoadError::MissingSections);
        }
        if let Some(dir) = exceptions {
            let stride = if cfg!(target_arch = "x86_64") { 12 } else { 8 };
            if dir.size == 0 || !dir.size.is_multiple_of(stride)
                || !dir.virtual_address.is_multiple_of(4)
                || !pe.sections.iter().any(|section| {
                    dir.virtual_address.checked_sub(section.virtual_address)
                        .and_then(|offset| offset.checked_add(dir.size))
                        .is_some_and(|end| end <= section.size_of_raw_data)
                })
            {
                return Err(LoadError::MissingSections);
            }
        }
        if !pe.is_lib {
            let mut entries = pe.exports.iter().filter(|export| export.name == Some(EXCEPTION_DISPATCHER));
            if let Some(entry) = entries.next()
                && (entry.rva == 0 || entry.reexport.is_some() || entries.next().is_some())
            {
                return Err(LoadError::NoEntryPoint);
            }
        }
        let relocations = match opt_hdr.data_directories.get_base_relocation_table() {
            Some(directory) if directory.size != 0 => {
                let start = pe.sections.iter().find_map(|section| {
                    let offset = directory.virtual_address.checked_sub(section.virtual_address)?;
                    if offset.checked_add(directory.size)? > section.size_of_raw_data {
                        return None;
                    }
                    section.pointer_to_raw_data.checked_add(offset)
                }).ok_or(LoadError::UnsupportedRelocationFormat)? as usize;
                Some(start..start + directory.size as usize)
            }
            _ => None,
        };
        let pdb = (|| {
            let debug = pe.debug_data.as_ref()?;

            if let Some(pdb) = debug.codeview_pdb70_debug_info {
                return Some(PePdbInfo {
                    format: PePdbFormat::Pdb70,
                    path: pdb_path_to_string(pdb.filename),
                    age: pdb.age,
                    guid: Some(pdb.signature),
                    signature: None,
                    codeview_offset: None,
                });
            }

            if let Some(pdb) = debug.codeview_pdb20_debug_info {
                return Some(PePdbInfo {
                    format: PePdbFormat::Pdb20,
                    path: pdb_path_to_string(pdb.filename),
                    age: pdb.age,
                    guid: None,
                    signature: Some(pdb.signature),
                    codeview_offset: Some(pdb.codeview_offset),
                });
            }

            None
        })();
        let coff = &pe.header.coff_header;
        let standard = &opt_hdr.standard_fields;
        let windows = &opt_hdr.windows_fields;

        let info = PeInfo {
            is_64: pe.is_64,
            is_dll: pe.is_lib,
            machine: coff.machine,
            characteristics: coff.characteristics,
            time_date_stamp: coff.time_date_stamp,
            optional_magic: standard.magic,
            subsystem: windows.subsystem,
            dll_characteristics: windows.dll_characteristics,
            preferred_image_base: windows.image_base,
            loaded_image_base: VirtAddr::new(windows.image_base),
            entry_rva: pe.entry,
            size_of_image: windows.size_of_image,
            size_of_headers: windows.size_of_headers,
            section_alignment: windows.section_alignment,
            file_alignment: windows.file_alignment,
            size_of_code: standard.size_of_code,
            size_of_initialized_data: standard.size_of_initialized_data,
            size_of_uninitialized_data: standard.size_of_uninitialized_data,
            stack_reserve: windows.size_of_stack_reserve,
            stack_commit: windows.size_of_stack_commit,
            heap_reserve: windows.size_of_heap_reserve,
            heap_commit: windows.size_of_heap_commit,
            exception_rva: exceptions.map_or(0, |dir| dir.virtual_address),
            exception_size: exceptions.map_or(0, |dir| dir.size),
            aslr: windows.dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0,
            relocated: false,
            sections: pe
                .sections
                .iter()
                .map(|section| PeSectionInfo {
                    name: section.name().unwrap_or("unknown").to_string(),
                    virtual_address: section.virtual_address,
                    virtual_size: section.virtual_size,
                    raw_offset: section.pointer_to_raw_data,
                    raw_size: section.size_of_raw_data,
                    characteristics: section.characteristics,
                })
                .collect(),
            imports: pe
                .imports
                .iter()
                .map(|import| PeImportInfo {
                    dll: import.dll.to_string(),
                    name: import.name.to_string(),
                    ordinal: import.ordinal,
                    import_address_table_rva: import.offset as u64,
                    hint_name_table_rva: import.rva as u64,
                    thunk_size: import.size,
                })
                .collect(),
            exports: pe
                .exports
                .iter()
                .filter(|export| export.reexport.is_none() && export.rva != 0)
                .map(|export| PeExportInfo {
                    name: export.name.map(|name| name.to_string()),
                    rva: export.rva as u64,
                })
                .collect(),
            pdb,
        };

        Ok(Self {
            pe: info,
            tls: pe.tls_data.as_ref().map(|tls| tls.image_tls_directory),
            tls_callbacks: pe.tls_data.map_or_else(Vec::new, |tls| tls.callbacks),
            buffer,
            relocations,
            private_directories: [tls, iat].map(|dir| dir.map(|d| d.virtual_address..d.virtual_address + d.size)),
            path: path.clone(),
        })
    }

    pub fn file_name(&self) -> &str {
        self.path.file_name().unwrap_or("unknown")
    }

    pub fn list_import_dlls(&self) -> Vec<String> {
        self.pe
            .imports
            .iter()
            .map(|import| import.dll.to_ascii_lowercase())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn reserve_image(
        &mut self,
        tracker: &Arc<RangeManager>,
        size: u64,
    ) -> Result<RangeReservation, LoadError> {
        let preferred = self.pe.preferred_image_base;
        let range = if (!self.pe.aslr || self.relocations.is_none())
            && let Ok(range) = tracker.reserve(preferred, size)
        {
            range
        } else if self.relocations.is_some() {
            tracker.reserve_auto(size).map_err(|_| LoadError::NoMemory)?
        } else {
            return Err(LoadError::UnsupportedRelocationFormat);
        };
        self.pe.loaded_image_base = range.start();
        self.pe.relocated = preferred != self.pe.loaded_image_base.as_u64();
        Ok(range)
    }

    fn image_allocation_size(&self) -> Result<u64, LoadError> {
        align_up(self.pe.size_of_image as u64, base_page_size()).ok_or(LoadError::NoMemory)
    }

    pub(super) fn reserve_dll(
        &mut self,
        program: &mut Program,
    ) -> Result<(MappedImage, ModuleHandle), LoadError> {
        if !self.pe.is_dll {
            return Err(LoadError::NotDLL);
        }
        let image_size = self.image_allocation_size()?;
        let range = self.reserve_image(&program.tracker, image_size)?;
        let driver = program.address_space_root == kernel_address_space_root();
        if driver {
            unsafe { program.virtual_map(range.start(), image_size as usize)? };
        }
        let mapped = MappedImage {
            range: Some(range),
            memory: program.user_memory.clone(),
        };
        if driver {
            self.load_sections(program)?;
            if self.pe.relocated {
                self.relocate(program)?;
            }
        }
        let exports = self.collect_exports();
        let module = Module {
            registrations_closed: false,
            title: self.file_name().to_string(),
            image_path: self.path.clone(),
            parent_pid: program.pid,
            image_base: self.pe.loaded_image_base,
            image_size,
            exports,
            pe_info: None,
        };

        let handle = Arc::new(RwLock::new(module));
        program.modules.write().push(handle.clone());
        Ok((mapped, handle))
    }

    pub async fn load(
        launch: Launch,
        parent: Weak<MessageQueue>,
    ) -> Result<ProgramHandle, LoadError> {
        let Launch {
            image, image_integrity, security, boot_image, bootstrap_queue,
            arguments, environment, working_directory, stdio,
        } = launch;
        let initial = boot_image.is_some();
        let integrity = image_integrity.as_ref();
        let mut loader = match (boot_image, &security.snapshot) {
            (Some(bytes), None) => Self::from_source(&image, ImageSource::Boot(bytes), integrity)?,
            (None, snapshot) => Self::new_checked(
                &image, integrity, Some(&security), snapshot.as_ref().map(|s| s.executable.as_slice()),
            ).await?,
            (Some(_), Some(_)) => return Err(LoadError::IsNotExecutable),
        };
        if loader.pe.is_dll {
            return Err(LoadError::IsNotExecutable);
        }

        let entry = loader.pe.entry_rva;
        if entry == 0 || entry >= loader.pe.size_of_image
            || !u64::from(entry).is_multiple_of(INSTRUCTION_ALIGNMENT)
        {
            return Err(LoadError::NoEntryPoint);
        }

        if loader.pe.heap_commit > loader.pe.heap_reserve {
            return Err(LoadError::Parse("PE heap commit exceeds reserve".to_string()));
        }
        let heap_reserve = align_up(loader.pe.heap_reserve, base_page_size()).ok_or(LoadError::NoMemory)?;
        let heap_commit = align_up(loader.pe.heap_commit, base_page_size()).ok_or(LoadError::NoMemory)?;
        let range_tracker = Arc::new(RangeManager::new(RangeGeometry::new::<
            { <ActivePlatform as PagingPlatform>::BASE_PAGE_SIZE },
            0x00007FFFFFFFFFFF,
            { <ActivePlatform as PagingPlatform>::BASE_PAGE_SIZE },
        >()));

        let image_size = loader.image_allocation_size()?;
        let range = loader.reserve_image(&range_tracker, image_size)?;

        let title = loader.path.file_name().unwrap_or("unknown").to_string();
        if system_library(&title).is_some() {
            return Err(LoadError::IsNotExecutable);
        }

        let new_frame = create_user_address_space()?;
        let mut program = Program::new(
            title,
            image,
            loader.pe.loaded_image_base,
            new_frame,
            range_tracker,
            security,
        );
        program.parent = parent;
        if let Some(directory) = working_directory {
            program.working_dir = directory;
        }

        let mut pending = PendingProcess {
            memory: program.user_memory.clone(),
            tracker: Some(program.tracker.clone()),
        };
        range.into_allocated_range();
        program.pe_info = Some(loader.pe.clone());

        let heap_base = if heap_reserve == 0 {
            0
        } else {
            program.user_memory.lock().private_memory(
                &program.tracker,
                PrivateMemory::Reserve {
                    bytes: heap_reserve,
                    commit: heap_commit,
                },
            )?
        };

        let entry_addr = loader.pe
            .loaded_image_base
            .as_u64()
            .checked_add(entry as u64)
            .ok_or(LoadError::NoEntryPoint)?;

        program.exports = loader.collect_exports();
        for dll in loader.list_import_dlls() {
            if !program.has_module(&dll) {
                let (directories, existing, security) = program.module_search_state(Vec::new());
                let root = Self::find_import(&dll, &directories, security.as_deref(), false).await?;
                let loaders = Program::prepare_module_load(root, &directories, existing, security.as_deref()).await?;
                program.commit_module_load(&dll, loaders)?;
            }
        }
        {
            let pages = loader.user_pages(&program)?;
            program.user_memory.lock().map_image(program.image_base, &pages, None)?;
        }
        if let Some(export) = program.exports.iter().find(|export| export.name == EXCEPTION_DISPATCHER) {
            let entry = export.vaddr as u64;
            if !executable_address(&loader.pe, entry)
                || !resolve_mapping_in_root(program.address_space_root, VirtAddr::new(entry))
                    .is_some_and(|mapping| mapping.user_executable)
            {
                return Err(LoadError::NoEntryPoint);
            }
            program.exception_dispatcher = Some(entry);
        }
        program.install_tls(&loader)?;
        program.tls_entry = tls_entry::map(&program)?;

        let queue = MessageQueue::create(
            &program.user_memory,
            &program.tracker,
            QueueConfig::new(128, 65536),
            None,
        )?;
        let system = program.create_user_handle(
            Object::new(ObjectPayload::Queue(queue.clone())),
            ObjectRights::OBSERVE | ObjectRights::CONSUME,
        );
        if system == 0 { return Err(LoadError::NoMemory); }
        let ring = queue.layout().ok_or(LoadError::NoMemory)?;
        *program.system_queue.lock() = Some(queue);
        let bootstrap_queue = match bootstrap_queue {
            Some(queue) => program.handle_table.write()
                .insert(queue, ObjectRights::SUBMIT).map_err(LoadError::Publish)?,
            None => 0,
        };
        let mut streams = [0; 3];
        for (slot, entry) in streams.iter_mut().zip(stdio) {
            if let Some(entry) = entry {
                *slot = program.handle_table.write().insert(entry.object, entry.rights)
                    .map_err(LoadError::Publish)?;
            }
        }
        const { assert!(size_of::<ProcessStartup>() == 20 * size_of::<u64>()) };
        let header_size = size_of::<ProcessStartup>() as u64;
        let arguments_length = arguments.len() as u64;
        let environment_length = environment.len() as u64;
        let (address, mut allocation) = program.allocate_user_data(
            header_size + arguments_length + environment_length,
            align_of::<ProcessStartup>() as u64,
        )?;
        let startup = ProcessStartup {
            version: PROCESS_STARTUP_VERSION,
            flags: if initial { STARTUP_INITIAL } else { 0 },
            system_queue: system,
            system_queue_layout: ring,
            bootstrap_queue,
            stdio: streams,
            arguments: if arguments.is_empty() { 0 } else { address + header_size },
            arguments_length,
            environment: if environment.is_empty() { 0 } else { address + header_size + arguments_length },
            environment_length,
            page_size: base_page_size(),
            heap_base,
            heap_reserve,
            heap_commit,
        };
        let header = unsafe { from_raw_parts((&raw const startup).cast::<u8>(), size_of::<ProcessStartup>()) };
        {
            let mut memory = program.user_memory.lock();
            memory.copy_to_user(address, header).map_err(|_| LoadError::NoMemory)?;
            if !arguments.is_empty() {
                memory.copy_to_user(startup.arguments, &arguments).map_err(|_| LoadError::NoMemory)?;
            }
            if !environment.is_empty() {
                memory.copy_to_user(startup.environment, &environment).map_err(|_| LoadError::NoMemory)?;
            }
        }
        allocation.range.take().unwrap().into_allocated_range();
        let thread = Task::new_user_mode(
            entry_addr as usize,
            address as usize,
            loader.pe.stack_reserve,
            loader.pe.stack_commit,
            &program,
            loader.path
                .parent()
                .map(|p| p.to_string())
                .unwrap_or_default(),
            0,
        )?;

        {
            let mut threads = program.threads.lock();
            threads.try_reserve(1).map_err(|_| LoadError::NoMemory)?;
            threads.push(thread);
        }

        let child = PROGRAM_MANAGER.add_program(program).map_err(LoadError::Publish)?;
        pending.tracker = None;

        Ok(child)
    }

    pub(super) async fn find_import(
        dll: &str,
        directories: &[Path],
        security: Option<&Security>,
        protected: bool,
    ) -> Result<Self, LoadError> {
        if dll.is_empty() || dll.contains(['/', '\\', ':', '\0']) || dll.ends_with([' ', '.']) {
            return Err(LoadError::NoFile);
        }
        if security.is_some() && (protected || system_library(dll).is_some()) {
            let path = Path::from_string(SYSTEM_LIBRARY_DIRECTORY)
                .and_then(|dir| dir.join(system_library(dll).unwrap_or(dll)))
                .map_err(|_| LoadError::NoFile)?;
            return Self::new_checked(&path, None, security, None).await;
        }
        if let Some(snapshot) = security.and_then(|security| security.snapshot.as_ref()) {
            let (path, bytes) = snapshot.libraries.get(&dll.to_ascii_lowercase()).ok_or(LoadError::NoFile)?;
            return Self::new_checked(path, None, security, Some(bytes)).await;
        }
        for directory in directories {
            let candidate = directory.clone().join(dll).map_err(|_| LoadError::NoFile)?;
            match Self::new_checked(&candidate, None, security, None).await {
                Err(LoadError::NoFile) => continue,
                result => return result,
            }
        }
        Err(LoadError::NoFile)
    }

    pub(super) fn user_pages(&self, program: &Program) -> Result<Vec<ImagePage<'_>>, LoadError> {
        const PAGE: usize = ActivePlatform::BASE_PAGE_SIZE as usize;
        static ZERO: [u8; PAGE] = [0; PAGE];

        let pe = &self.pe;
        let size = pe.size_of_image as usize;
        let headers = pe.size_of_headers as usize;
        if headers > size || headers > self.buffer.len() {
            return Err(LoadError::MissingSections);
        }
        let mut pages = Vec::new();
        let count = size.div_ceil(PAGE);
        pages.try_reserve_exact(count).map_err(|_| LoadError::NoMemory)?;
        pages.resize(count, ImagePage {
            bytes: Cow::Borrowed(&ZERO),
            flags: PageFlags::PRESENT | PageFlags::USER_ACCESSIBLE | PageFlags::NO_EXECUTE,
            private: false,
        });

        let mut sections: Vec<_> = pe.sections.iter().collect();
        sections.sort_unstable_by_key(|section| section.virtual_address);
        let mut previous_end = headers;
        let mut executable_entry = false;
        for section in &sections {
            let start = section.virtual_address as usize;
            let extent = section.virtual_size.max(section.raw_size) as usize;
            if extent == 0 {
                continue;
            }
            let end = start + extent;
            if start < previous_end || end > size {
                return Err(LoadError::MissingSections);
            }
            previous_end = end;
            let executable = section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
            let writable = section.characteristics & IMAGE_SCN_MEM_WRITE != 0;
            executable_entry |= executable && (start..end).contains(&(pe.entry_rva as usize));
            for page in &mut pages[start / PAGE..end.div_ceil(PAGE)] {
                if executable {
                    page.flags.remove(PageFlags::NO_EXECUTE);
                }
                if writable {
                    page.flags.insert(PageFlags::WRITABLE);
                }
                if page.flags.contains(PageFlags::WRITABLE) && !page.flags.contains(PageFlags::NO_EXECUTE) {
                    return Err(LoadError::InvalidDllCharacteristics);
                }
                page.private |= section.name == ".tls" || section.name.starts_with(".tls$");
            }
        }
        if !pe.is_dll && !executable_entry {
            return Err(LoadError::NoEntryPoint);
        }

        let raw_sections = sections.iter().map(|section| {
            let offset = section.raw_offset as usize;
            (section.virtual_address as usize, &self.buffer[offset..offset + section.raw_size as usize])
        });
        for (mut start, mut bytes) in once((0, &self.buffer[..headers])).chain(raw_sections) {
            while !bytes.is_empty() {
                let page = &mut pages[start / PAGE];
                let offset = start % PAGE;
                let length = (PAGE - offset).min(bytes.len());
                if length == PAGE {
                    page.bytes = Cow::Borrowed(&bytes[..PAGE]);
                } else {
                    page.bytes_mut()?[offset..offset + length].copy_from_slice(&bytes[..length]);
                }
                start += length;
                bytes = &bytes[length..];
            }
        }

        for directory in self.private_directories.iter().flatten() {
            if !directory.is_empty() {
                for page in &mut pages[directory.start as usize / PAGE..(directory.end as usize).div_ceil(PAGE)] {
                    page.private = true;
                }
            }
        }
        let mut patch = |rva: u64, length: usize, value: u64, add: bool| -> Result<(), LoadError> {
            let start = rva as usize;
            if start.checked_add(length).is_none_or(|end| end > size) {
                return Err(LoadError::MissingSections);
            }
            let mut bytes = [0u8; 8];
            let split = length.min(PAGE - start % PAGE);
            let index = start / PAGE;
            let offset = start % PAGE;
            if add {
                bytes[..split].copy_from_slice(&pages[index].bytes[offset..offset + split]);
                if split < length {
                    bytes[split..length].copy_from_slice(&pages[index + 1].bytes[..length - split]);
                }
            }
            let result = value.wrapping_add(u64::from_le_bytes(bytes)).to_le_bytes();
            pages[index].private = true;
            pages[index].bytes_mut()?[offset..offset + split].copy_from_slice(&result[..split]);
            if split < length {
                pages[index + 1].private = true;
                pages[index + 1].bytes_mut()?[..length - split].copy_from_slice(&result[split..length]);
            }
            Ok(())
        };
        if let Some(range) = &self.relocations {
            let delta = pe.loaded_image_base.as_u64().wrapping_sub(pe.preferred_image_base);
            for entry in parse_base_relocations(&self.buffer[range.clone()]) {
                let entry = entry?;
                match entry.relocation_type {
                    BaseRelocType::Absolute => continue,
                    BaseRelocType::Dir64 => patch(entry.virtual_address as u64, 8, delta, true)?,
                    _ => return Err(LoadError::UnsupportedRelocationFormat),
                }
            }
        }
        let protected = pe.is_dll && in_system_directory(&self.path);
        for import in &pe.imports {
            let address = program.find_import(&import.dll, &import.name, protected)?;
            patch(import.import_address_table_rva, 8, address.as_u64(), false)?;
        }
        if let Some(tls) = self.tls {
            let raw_size = tls.end_address_of_raw_data.checked_sub(tls.start_address_of_raw_data)
                .ok_or(LoadError::MissingSections)?;
            if tls.address_of_index != 0 || raw_size != 0 || tls.size_of_zero_fill != 0 {
                let index_rva = tls.address_of_index.checked_sub(pe.preferred_image_base)
                    .ok_or(LoadError::MissingSections)?;
                patch(index_rva, 4, program.next_tls_index() as u64, false)?;
            }
            if raw_size != 0 {
                let start = tls.start_address_of_raw_data.checked_sub(pe.preferred_image_base)
                    .ok_or(LoadError::MissingSections)? as usize;
                let end = start.checked_add(raw_size as usize).filter(|end| *end <= size)
                    .ok_or(LoadError::MissingSections)?;
                for page in &mut pages[start / PAGE..end.div_ceil(PAGE)] {
                    page.private = true;
                }
            }
        }
        Ok(pages)
    }

    pub fn load_sections(&self, program: &Program) -> Result<(), LoadError> {
        let base = self.pe.loaded_image_base;
        let buffer = &self.buffer;
        let image_size = self.image_allocation_size()?;
        let mut memory = program.user_memory.lock();

        for section in &self.pe.sections {
            let virt_offset = section.virtual_address as u64;
            let virt_size = section.virtual_size as usize;
            let raw_offset = section.raw_offset as usize;
            let raw_size = section.raw_size as usize;

            let raw_end = raw_offset
                .checked_add(raw_size)
                .ok_or(LoadError::MissingSections)?;

            if raw_end > buffer.len() {
                return Err(LoadError::MissingSections);
            }

            let extent = virt_size.max(raw_size);
            if virt_offset
                .checked_add(extent as u64)
                .is_none_or(|end| end > image_size)
            {
                return Err(LoadError::MissingSections);
            }
            unsafe {
                memory
                    .access_bytes(
                        base + virt_offset,
                        extent,
                        true,
                        false,
                        |dst, offset, count| {
                            let copied = count.min(raw_size.saturating_sub(offset));
                            if copied != 0 {
                                copy_nonoverlapping(
                                    buffer.as_ptr().add(raw_offset + offset),
                                    dst,
                                    copied,
                                );
                            }
                            dst.add(copied).write_bytes(0, count - copied);
                        },
                    )
                    .map_err(|_| LoadError::MissingSections)?;
            }
        }

        Ok(())
    }

    pub fn relocate(&mut self, program: &Program) -> Result<(), LoadError> {
        let delta = self.pe.loaded_image_base.as_u64().wrapping_sub(self.pe.preferred_image_base);
        let range = self.relocations.clone().ok_or(LoadError::UnsupportedRelocationFormat)?;
        let relocs = parse_base_relocations(&self.buffer[range]);
        let image_size = self.image_allocation_size()?;
        let mut memory = program.user_memory.lock();
        for entry in relocs {
            let entry = entry?;
            match entry.relocation_type {
                BaseRelocType::Absolute => continue,
                BaseRelocType::Dir64 => {
                    let offset = entry.virtual_address as u64;
                    if offset.checked_add(8).is_none_or(|end| end > image_size) {
                        return Err(LoadError::UnsupportedRelocationFormat);
                    }
                    let target = self.pe.loaded_image_base + offset;
                    let mut bytes = [0u8; 8];
                    unsafe {
                        memory
                            .access_bytes(
                                target,
                                bytes.len(),
                                false,
                                false,
                                |src, offset, count| {
                                    copy_nonoverlapping(src, bytes.as_mut_ptr().add(offset), count);
                                },
                            )
                            .map_err(|_| LoadError::UnsupportedRelocationFormat)?;
                        bytes = u64::from_le_bytes(bytes).wrapping_add(delta).to_le_bytes();
                        memory
                            .access_bytes(target, bytes.len(), true, false, |dst, offset, count| {
                                copy_nonoverlapping(bytes.as_ptr().add(offset), dst, count);
                            })
                            .map_err(|_| LoadError::UnsupportedRelocationFormat)?;
                    }
                }
                _ => return Err(LoadError::UnsupportedRelocationFormat),
            }
        }

        Ok(())
    }

    fn collect_exports(&self) -> Vec<Export> {
        self.pe
            .exports
            .iter()
            .filter_map(|export| {
                Some(Export {
                    name: export.name.clone()?,
                    vaddr: self.pe.loaded_image_base.as_u64() as usize + export.rva as usize,
                })
            })
            .collect()
    }

    pub fn patch_imports(&mut self, program: &mut Program) -> Result<(), LoadError> {
        let image_size = self.image_allocation_size()?;
        let mut memory = program.user_memory.lock();
        for imp in &self.pe.imports {
            let dll_name = imp.dll.to_ascii_lowercase();
            let symbol_name = &imp.name;

            let abs_addr =
                program.find_import(dll_name.as_str(), symbol_name.as_str(), false)?;

            let offset = imp.import_address_table_rva;
            if offset.checked_add(8).is_none_or(|end| end > image_size) {
                return Err(LoadError::MissingSections);
            }
            let bytes = abs_addr.as_u64().to_le_bytes();
            unsafe {
                memory
                    .access_bytes(
                        self.pe.loaded_image_base + offset,
                        bytes.len(),
                        true,
                        false,
                        |dst, offset, count| {
                            copy_nonoverlapping(bytes.as_ptr().add(offset), dst, count);
                        },
                    )
                    .map_err(|_| LoadError::MissingSections)?;
            }
        }

        Ok(())
    }
}

fn pdb_path_to_string(bytes: &[u8]) -> String {
    let end = nul_position(bytes).unwrap_or(bytes.len());

    from_utf8(&bytes[..end]).unwrap_or("").to_string()
}

pub struct RelocationEntry {
    pub relocation_type: BaseRelocType,
    pub virtual_address: u32,
}

pub fn parse_base_relocations(
    reloc_data: &[u8],
) -> impl Iterator<Item = Result<RelocationEntry, LoadError>> + '_ {
    let mut offset = 0usize;
    let mut block_end = 0usize;
    let mut block_rva = 0u32;
    from_fn(move || {
        let result = (|| {
            if offset == block_end {
                if offset == reloc_data.len() {
                    return None;
                }
                let header = match reloc_data.get(offset..offset.saturating_add(8)) {
                    Some(header) => header,
                    None => return Some(Err(LoadError::UnsupportedRelocationFormat)),
                };
                block_rva = u32::from_le_bytes(header[..4].try_into().unwrap());
                let size = u32::from_le_bytes(header[4..].try_into().unwrap()) as usize;
                if size < 8 || size % 2 != 0 || size > reloc_data.len() - offset {
                    return Some(Err(LoadError::UnsupportedRelocationFormat));
                }
                block_end = offset + size;
                offset += 8;
                if offset == block_end {
                    return Some(Ok(None));
                }
            }
            let raw = u16::from_le_bytes(reloc_data[offset..offset + 2].try_into().unwrap());
            offset += 2;
            let relocation_type = match BaseRelocType::try_from(raw >> 12) {
                Ok(kind) => kind,
                Err(()) => return Some(Err(LoadError::UnsupportedRelocationFormat)),
            };
            let virtual_address = match block_rva.checked_add(u32::from(raw & 0x0fff)) {
                Some(address) => address,
                None => return Some(Err(LoadError::UnsupportedRelocationFormat)),
            };
            Some(Ok(Some(RelocationEntry {
                relocation_type,
                virtual_address,
            })))
        })();
        if matches!(result, Some(Err(_))) {
            offset = reloc_data.len();
            block_end = offset;
        }
        result
    })
    .filter_map(|result| result.transpose())
}

#[repr(u16)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum BaseRelocType {
    Absolute = 0x0000,
    HighLow = 0x0003,
    Dir64 = 0x000A,
}

impl TryFrom<u16> for BaseRelocType {
    type Error = ();

    fn try_from(v: u16) -> Result<Self, Self::Error> {
        match v {
            0x0000 => Ok(BaseRelocType::Absolute),
            0x0003 => Ok(BaseRelocType::HighLow),
            0x000A => Ok(BaseRelocType::Dir64),
            _ => Err(()),
        }
    }
}

fn align_up(value: u64, align: u64) -> Option<u64> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }

    Some(value.checked_add(align - 1)? & !(align - 1))
}
