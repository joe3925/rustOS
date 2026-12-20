use super::pe_loadable::PELoader;
use super::program::Program;
use crate::memory::paging::layout::base_page_size;
use crate::memory::user_pins::MappedImage;
use alloc::vec::Vec;
use core::ptr::copy_nonoverlapping;
use goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE;
use kernel_abi::arch::INSTRUCTION_ALIGNMENT;
use kernel_types::arch::VirtAddr;
use kernel_types::status::{LoadError, PageMapError};
use spin::Mutex;

const TLS_VECTOR_OFFSET: u64 = 0x80;

#[derive(Debug)]
pub(super) struct TlsTemplate {
    pub(super) image_base: VirtAddr,
    pub(super) callbacks: Vec<u64>,
    data: Vec<u8>,
    size: u64,
    alignment: u64,
}

#[derive(Debug)]
pub(crate) struct UserTls {
    pub(crate) thread_pointer: u64,
    pub(crate) storage: Mutex<Option<ThreadStorage>>,
}

#[derive(Debug)]
pub(crate) struct ThreadStorage {
    _teb: MappedImage,
    pub(crate) working_dir: Option<MappedImage>,
    blocks: Vec<Option<MappedImage>>,
}

impl UserTls {
    pub(crate) fn new(
        program: &Program,
        bottom: u64,
        top: u64,
        entry: usize,
        context: usize,
    ) -> Result<Self, PageMapError> {
        let (thread_pointer, teb) =
            program.allocate_user_data(base_page_size(), base_page_size())?;
        let vector = thread_pointer + TLS_VECTOR_OFFSET;
        let mut header = [0u8; 0x78];
        header[0x08..0x10].copy_from_slice(&top.to_le_bytes());
        header[0x10..0x18].copy_from_slice(&bottom.to_le_bytes());
        header[0x30..0x38].copy_from_slice(&thread_pointer.to_le_bytes());
        header[0x58..0x60].copy_from_slice(&vector.to_le_bytes());
        if program.tls_entry.is_some() {
            let reason = if program.main_thread.is_none() {
                1u64
            } else {
                2
            };
            header[0x60..0x68].copy_from_slice(&entry.to_le_bytes());
            header[0x68..0x70].copy_from_slice(&context.to_le_bytes());
            header[0x70..0x78].copy_from_slice(&reason.to_le_bytes());
        }
        program
            .user_memory
            .lock()
            .write_user(thread_pointer, &header)
            .map_err(|_| PageMapError::TranslationFailed)?;
        let tls = Self {
            thread_pointer,
            storage: Mutex::new(Some(ThreadStorage {
                _teb: teb,
                working_dir: None,
                blocks: Vec::new(),
            })),
        };
        for (index, template) in program.tls_templates.iter().enumerate() {
            if let Some(template) = template {
                tls.install(program, index, template)?;
            }
        }
        Ok(tls)
    }

    fn install(
        &self,
        program: &Program,
        index: usize,
        template: &TlsTemplate,
    ) -> Result<(), PageMapError> {
        let mut storage = self.storage.lock();
        let Some(storage) = storage.as_mut() else {
            return Ok(());
        };
        if storage.blocks.len() <= index {
            storage
                .blocks
                .try_reserve(index + 1 - storage.blocks.len())
                .map_err(|_| PageMapError::NoMemory)?;
            storage.blocks.resize_with(index + 1, || None);
        }
        let (base, block) = program.allocate_user_data(template.size, template.alignment)?;
        let slot = self.thread_pointer + TLS_VECTOR_OFFSET + index as u64 * 8;
        let mut memory = program.user_memory.lock();
        memory
            .write_user(base, &template.data)
            .map_err(|_| PageMapError::TranslationFailed)?;
        memory
            .write_user(slot, &base.to_le_bytes())
            .map_err(|_| PageMapError::TranslationFailed)?;
        storage.blocks[index] = Some(block);
        Ok(())
    }
}

impl Program {
    pub(super) fn install_tls(&mut self, loader: &PELoader) -> Result<(), LoadError> {
        let Some(directory) = loader.tls else {
            return Ok(());
        };
        let pe = &loader.pe;
        let image_base = pe.loaded_image_base;
        let image_address = |address: u64, size: u64| {
            let rva = address
                .checked_sub(pe.preferred_image_base)
                .ok_or(LoadError::MissingSections)?;
            if rva
                .checked_add(size)
                .is_none_or(|end| end > pe.size_of_image as u64)
            {
                return Err(LoadError::MissingSections);
            }
            Ok(image_base + rva)
        };
        let start = directory.start_address_of_raw_data;
        let raw_size = directory
            .end_address_of_raw_data
            .checked_sub(start)
            .ok_or(LoadError::MissingSections)?;
        let size = raw_size
            .checked_add(directory.size_of_zero_fill as u64)
            .ok_or(LoadError::NoMemory)?;
        let alignment = match (directory.characteristics >> 20) & 15 {
            0 => 1,
            code @ 1..=14 => 1u64 << (code - 1),
            _ => return Err(LoadError::MissingSections),
        };
        let index = self
            .tls_templates
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.tls_templates.len());
        if TLS_VECTOR_OFFSET + (index as u64 + 1) * 8 > base_page_size() {
            return Err(LoadError::NoMemory);
        }
        let mut callbacks = Vec::new();
        if !loader.tls_callbacks.is_empty() {
            if self.main_thread.is_some() {
                return Err(LoadError::NotImplemented);
            }
            callbacks
                .try_reserve_exact(loader.tls_callbacks.len())
                .map_err(|_| LoadError::NoMemory)?;
            for &callback in &loader.tls_callbacks {
                let address = image_address(callback, 1)?.as_u64();
                let rva = address - image_base.as_u64();
                if !address.is_multiple_of(INSTRUCTION_ALIGNMENT)
                    || !pe.sections.iter().any(|section| {
                        section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
                            && rva.checked_sub(section.virtual_address as u64).is_some_and(
                                |offset| offset < section.virtual_size.max(section.raw_size) as u64,
                            )
                    })
                {
                    return Err(LoadError::NoEntryPoint);
                }
                callbacks.push(address);
            }
        }
        let mut data = Vec::<u8>::new();
        let mut memory = self.user_memory.lock();
        if raw_size != 0 {
            let address = image_address(start, raw_size)?;
            data.try_reserve_exact(raw_size as usize)
                .map_err(|_| LoadError::NoMemory)?;
            unsafe {
                memory
                    .access_bytes(
                        address,
                        raw_size as usize,
                        false,
                        true,
                        |src, offset, count| {
                            copy_nonoverlapping(src, data.as_mut_ptr().add(offset), count);
                        },
                    )
                    .map_err(|_| LoadError::MissingSections)?;
                data.set_len(raw_size as usize);
            }
        }
        if directory.address_of_index != 0 || size != 0 {
            let address = image_address(directory.address_of_index, 4)?;
            memory
                .write_user(address.as_u64(), &(index as u32).to_le_bytes())
                .map_err(|_| LoadError::MissingSections)?;
        }
        drop(memory);
        let template = TlsTemplate {
            image_base,
            callbacks,
            data,
            size,
            alignment,
        };
        if index == self.tls_templates.len() {
            self.tls_templates
                .try_reserve(1)
                .map_err(|_| LoadError::NoMemory)?;
            self.tls_templates.push(None);
        }
        let managed = self.managed_threads.lock();
        self.tls_templates[index] = Some(template);
        let template = self.tls_templates[index].as_ref().unwrap();
        for thread in self.main_thread.iter().chain(managed.iter()) {
            if let Some(tls) = thread.user_tls() {
                tls.install(self, index, template)?;
            }
        }
        Ok(())
    }

    pub(super) fn remove_tls(&mut self, base: VirtAddr) {
        let Some(index) = self.tls_templates.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|template| template.image_base == base)
        }) else {
            return;
        };
        self.tls_templates[index] = None;
        let managed = self.managed_threads.lock();
        for thread in self.main_thread.iter().chain(managed.iter()) {
            let Some(tls) = thread.user_tls() else {
                continue;
            };
            let mut storage = tls.storage.lock();
            let Some(block) = storage.as_mut().and_then(|s| s.blocks.get_mut(index)) else {
                continue;
            };
            let slot = tls.thread_pointer + TLS_VECTOR_OFFSET + index as u64 * 8;
            let _ = self
                .user_memory
                .lock()
                .write_user(slot, &0u64.to_le_bytes());
            block.take();
        }
    }
}
