use super::boot_packages::BootImage;
use super::program::{PROGRAM_MANAGER, Program, ProgramHandle};
use super::security::Security;
use crate::object_manager::behavior::{CONSUME_BIT, OBSERVE_BIT};
use crate::object_manager::manager::{InterfaceMask, Object, ObjectPayload};
use crate::structs::io_request::message::MessageQueue;
use kernel_types::object_manager::ObjectTag;
use super::tls_entry;
use crate::file_system::file::File;
use crate::memory::paging::address_space::create_user_address_space;
use crate::memory::paging::layout::base_page_size;
use crate::memory::user_pins::{MappedImage, UserMemoryPins};
use crate::platform::{ActivePlatform, PagingPlatform};
use crate::scheduling::task::Task;
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::convert::TryFrom;
use core::iter::from_fn;
use core::ops::{Deref, Range};
use core::ptr::copy_nonoverlapping;
use core::str::from_utf8;
use goblin::pe::PE;
use goblin::pe::dll_characteristic::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
use goblin::pe::tls::ImageTlsDirectory;
use kernel_abi::arch::{INSTRUCTION_ALIGNMENT, PE_MACHINE};
use kernel_types::arch::VirtAddr;
use kernel_types::device::ModuleHandle;
use kernel_types::error::{ErrorKind, FileErrorKind};
use kernel_types::fs::{OpenFlags, Path};
use kernel_types::memory::{
    Export, Module, PeExportInfo, PeImportInfo, PeInfo, PePdbFormat, PePdbInfo, PeSectionInfo,
    RangeGeometry, RangeManager, RangeReservation,
};
use kernel_types::status::LoadError;
use spin::rwlock::RwLock;

pub(crate) enum ImageSource {
    File(Box<[u8]>),
    Boot(BootImage),
}

impl Deref for ImageSource {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::File(bytes) => bytes,
            Self::Boot(image) => image,
        }
    }
}

pub struct PELoader {
    buffer: ImageSource,
    pub(super) pe: PeInfo,
    pub(super) tls: Option<ImageTlsDirectory>,
    pub(super) tls_callbacks: Vec<u64>,
    relocations: Option<Range<usize>>,
    path: Path,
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

struct PeProcessLayout {
    image_size: u64,
    guard_size: u64,
    stack_size: u64,
    heap_size: u64,
    total_size: u64,
}

impl PeProcessLayout {
    fn stack_base(&self, image_base: VirtAddr) -> VirtAddr {
        image_base + self.image_size + self.guard_size
    }

    fn stack_top(&self, image_base: VirtAddr) -> VirtAddr {
        self.stack_base(image_base) + self.stack_size
    }
}

impl PELoader {
    pub async fn new(path: &Path) -> Result<Self, LoadError> {
        let file = File::open(path, &[OpenFlags::Open, OpenFlags::ReadOnly]).await
            .map_err(|error| match error.kind() {
                ErrorKind::File(FileErrorKind::PathNotFound) => LoadError::NoFile,
                _ => LoadError::Io(error),
            })?;
        let mut buffer = vec![0u8; file.size as usize].into_boxed_slice();
        let read = file.read_exact_at(0, &mut buffer).await;
        let close = file.close().await;
        read.map_err(|failure| LoadError::Io(failure.error))?;
        close.map_err(LoadError::Io)?;

        Self::from_source(path, ImageSource::File(buffer))
    }

    pub(crate) fn from_source(path: &Path, buffer: ImageSource) -> Result<Self, LoadError> {
        let pe = PE::parse(&buffer).map_err(|error| LoadError::Parse(error.to_string()))?;
        if !pe.is_64 {
            return Err(LoadError::Not64Bit);
        }
        if pe.header.coff_header.machine != PE_MACHINE {
            return Err(LoadError::IsNotExecutable);
        }
        let opt_hdr = pe.header.optional_header.as_ref().ok_or(LoadError::MissingSections)?;
        let image_size = opt_hdr.windows_fields.size_of_image;
        if opt_hdr.data_directories.get_tls_table().is_some_and(|dir| {
            dir.size < 40 || dir.virtual_address.checked_add(dir.size).is_none_or(|end| end > image_size)
        }) {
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

    fn process_layout(&self) -> Result<PeProcessLayout, LoadError> {
        let page_size = base_page_size();
        let image_size = self.image_allocation_size()?;
        let stack_size = align_up(self.pe.stack_reserve, page_size).ok_or(LoadError::NoMemory)?;
        let heap_size = align_up(self.pe.heap_reserve, page_size).ok_or(LoadError::NoMemory)?;
        let guard_size = page_size;

        let total_size = image_size
            .checked_add(guard_size)
            .and_then(|v| v.checked_add(stack_size))
            .and_then(|v| v.checked_add(heap_size))
            .ok_or(LoadError::NoMemory)?;

        Ok(PeProcessLayout {
            image_size,
            guard_size,
            stack_size,
            heap_size,
            total_size,
        })
    }

    pub(crate) fn map_dll_unpatched(
        &mut self,
        program: &mut Program,
    ) -> Result<(MappedImage, ModuleHandle), LoadError> {
        if !self.pe.is_dll {
            return Err(LoadError::NotDLL);
        }
        let image_size = self.image_allocation_size()?;
        let range = self.reserve_image(&program.tracker, image_size)?;
        unsafe { program.virtual_map(range.start(), image_size as usize)? };
        let mapped = MappedImage {
            range: Some(range),
            memory: program.user_memory.clone(),
        };
        self.load_sections(program)?;
        if self.pe.relocated {
            self.relocate(program)?;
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

    pub async fn load(&mut self, security: Security) -> Result<ProgramHandle, LoadError> {
        if self.pe.is_dll {
            return Err(LoadError::IsNotExecutable);
        }

        let entry = self.pe.entry_rva;
        if entry == 0 || entry >= self.pe.size_of_image
            || !u64::from(entry).is_multiple_of(INSTRUCTION_ALIGNMENT)
        {
            return Err(LoadError::NoEntryPoint);
        }

        let layout = self.process_layout()?;
        let range_tracker = Arc::new(RangeManager::new(RangeGeometry::new::<
            { <ActivePlatform as PagingPlatform>::BASE_PAGE_SIZE },
            0x00007FFFFFFFFFFF,
            { <ActivePlatform as PagingPlatform>::BASE_PAGE_SIZE },
        >()));

        let range = self.reserve_image(&range_tracker, layout.total_size)?;
        let stack_base = layout.stack_base(self.pe.loaded_image_base);
        let stack_top = layout.stack_top(self.pe.loaded_image_base);

        let title = self.path.file_name().unwrap_or("unknown").to_string();

        let new_frame = create_user_address_space()?;
        let mut program = Program::new(
            title,
            self.path.clone(),
            self.pe.loaded_image_base,
            new_frame,
            range_tracker,
        );

        let mut pending = PendingProcess {
            memory: program.user_memory.clone(),
            tracker: Some(program.tracker.clone()),
        };
        range.into_allocated_range();
        program.pe_info = Some(self.pe.clone());

        unsafe {
            program.virtual_map(program.image_base, layout.image_size as usize)?;
            if layout.heap_size != 0 {
                program.virtual_map(stack_top, layout.heap_size as usize)?;
            }
        }
        self.load_sections(&program)?;
        if self.pe.relocated {
            self.relocate(&program)?;
        }

        let entry_addr = self.pe
            .loaded_image_base
            .as_u64()
            .checked_add(entry as u64)
            .ok_or(LoadError::NoEntryPoint)?;

        program.exports = self.collect_exports();
        self.resolve_imports(&mut program).await?;
        self.patch_imports(&mut program)?;
        program.install_tls(self)?;
        program.tls_entry = tls_entry::map(&program)?;

        let queue = MessageQueue::create(&program.user_memory, &program.tracker, 128, 65536, true)?;
        let system = program.create_user_handle_with_interface(
            Object::new(ObjectPayload::Queue(queue.clone())),
            InterfaceMask::new(ObjectTag::Queue, OBSERVE_BIT | CONSUME_BIT),
        );
        if system == 0 { return Err(LoadError::NoMemory); }
        let layout = queue.layout().ok_or(LoadError::NoMemory)?;
        *program.system_queue.lock() = Some(queue);
        let role = if security.supervisor { 1u64 } else if security.service.is_some() { 2 } else { 0 };
        let name = security.service.as_ref().map_or("", |service| service.name.as_str());
        let mut startup = Vec::new();
        for field in [1, role, system, layout.consumed, layout.published, layout.descriptors,
            layout.payload, layout.slots as u64, layout.bytes as u64, name.len() as u64] {
            startup.extend_from_slice(&field.to_le_bytes());
        }
        startup.extend_from_slice(name.as_bytes());
        let (address, mut allocation) = program.allocate_user_data(startup.len() as u64, 8)?;
        program.user_memory.lock().write_user(address, &startup).map_err(|_| LoadError::NoMemory)?;
        allocation.range.take().unwrap().into_allocated_range();
        program.security = security;
        let thread = Task::new_user_mode(
            entry_addr as usize,
            address as usize,
            stack_base.as_u64()..stack_top.as_u64(),
            self.pe.stack_commit,
            &program,
            self.path
                .parent()
                .map(|p| p.to_string())
                .unwrap_or_default(),
            0,
        )?;

        program.main_thread = Some(thread);

        let child = PROGRAM_MANAGER.add_program(program).map_err(LoadError::Publish)?;
        pending.tracker = None;

        Ok(child)
    }

    pub async fn resolve_imports(&mut self, program: &mut Program) -> Result<(), LoadError> {
        for dll in self.list_import_dlls() {
            if !program.has_module(&dll) {
                program
                    .load_module(
                        Path::from_string(r"C:\BIN\MOD")
                            .expect("valid built-in path")
                            .join(&dll)
                            .map_err(|_| LoadError::NoFile)?,
                    )
                    .await?;
            }
        }
        Ok(())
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
                program.find_import(dll_name.as_str(), symbol_name.as_str())?;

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
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());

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
