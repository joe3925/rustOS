use crate::framebuffer::FRAMEBUFFER;
use crate::{ActiveBootInfo, Segment, SegmentPerms, exit, pages};
use core::arch::asm;
use core::convert::Infallible;
pub use kernel_abi::arch::X86BootArchInfo as ArchInfo;
use kernel_abi::{FrameBuffer, Optional};
use uefi::boot::{self, AllocateType};
use uefi::mem::memory_map::{MemoryMapOwned, MemoryType};

pub const OFFSET: u64 = 0xffff_8300_0000_0000;
const TABLE_MASK: u64 = 0x000f_ffff_ffff_f000;
const NX: u64 = 1 << 63;

fn map(
    root: u64,
    virt: u64,
    phys: u64,
    size: u64,
    perms: SegmentPerms,
    extra: u64,
) -> Result<(), &'static str> {
    let flags = 1 | if perms.write { 2 } else { 0 } | if perms.execute { 0 } else { NX } | extra;
    let mut pos = 0;
    while pos < size {
        let address = virt + pos;
        let frame = phys + pos;
        let huge = (address | frame) & 0x1f_ffff == 0 && size - pos >= 0x20_0000;
        let mut table = root;
        for shift in [39, 30, 21, 12] {
            let index = ((address >> shift) & 511) as usize;
            let entry = unsafe { &mut *(table as *mut u64).add(index) };
            if shift == 12 || (huge && shift == 21) {
                if *entry != 0 {
                    return Err("overlapping page mappings");
                }
                *entry = frame | flags | if huge { 128 } else { 0 };
                break;
            }
            if *entry == 0 {
                *entry = pages(4096)?.as_ptr() as u64 | 3;
            }
            if *entry & 128 != 0 {
                return Err("overlapping huge page");
            }
            table = *entry & TABLE_MASK;
        }
        pos += if huge { 0x20_0000 } else { 4096 };
    }
    Ok(())
}

pub fn enter(
    info: &mut ActiveBootInfo,
    segments: &[Segment],
    stack: u64,
    loader: u64,
    len: u64,
    _: &MemoryMapOwned,
) -> Result<Infallible, &'static str> {
    let length = info.arch_info.physical_memory_len;
    if length > 0xffff_9000_0000_0000 - OFFSET {
        return Err("physical map exceeds kernel layout");
    }
    let root = boot::allocate_pages(
        AllocateType::MaxAddress(u32::MAX as u64),
        MemoryType::LOADER_DATA,
        1,
    )
    .map_err(|_| "no PML4 below 4 GiB")?;
    unsafe { root.as_ptr().write_bytes(0, 4096) };
    let root = root.as_ptr() as u64;
    let data = SegmentPerms {
        write: true,
        execute: false,
    };
    map(root, OFFSET, 0, length, data, 0)?;
    map(
        root,
        loader,
        loader,
        len,
        SegmentPerms {
            write: true,
            execute: true,
        },
        0,
    )?;
    for s in segments {
        map(root, s.virt, s.phys, s.size, s.perms, 0)?;
    }
    if let Optional::Some(fb) = &info.framebuffer {
        let start = fb.buffer_start();
        let offset = start & 4095;
        map(
            root,
            FRAMEBUFFER,
            start - offset,
            fb.info().byte_len as u64 + offset,
            data,
            16,
        )?;
        info.framebuffer =
            Optional::Some(unsafe { FrameBuffer::new(FRAMEBUFFER + offset, fb.info()) });
    }
    unsafe {
        exit(info);
        asm!(
            "cli",
            "cld",
            "mov ecx, 0xc0000080",
            "rdmsr",
            "or eax, 0x800",
            "wrmsr",
            "mov cr3, {root}",
            "mov rsp, {stack}",
            "sub rsp, 40",
            "mov qword ptr [rsp], 0",
            "mov rcx, {info}",
            "jmp {entry}",
            root=in(reg) root, stack=in(reg) stack+OFFSET, info=in(reg) info as *const ActiveBootInfo,
            entry=in(reg) info.kernel_entry,
            in("rax") 0u64, in("rcx") 0u64, in("rdx") 0u64,
            options(noreturn)
        );
    }
}
