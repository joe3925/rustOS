use core::arch::asm;
use core::fmt::{Debug, Formatter, Result};
use core::mem::MaybeUninit;
use core::ptr::write;
use x86_64::VirtAddr;
use x86_64::registers::rflags::RFlags;
use x86_64::structures::gdt::SegmentSelector;
use x86_64::structures::idt::InterruptStackFrame;

pub(crate) const XSTATE_MASK: u32 = if cfg!(target_feature = "avx512f") {
    0xe7
} else if cfg!(target_feature = "avx") {
    0x07
} else {
    0
};

pub(crate) const FPU_BYTES: usize = match XSTATE_MASK {
    0xe7 => 2688,
    0x07 => 832,
    _ => 512,
};

#[repr(C)]
#[cfg_attr(target_feature = "avx", repr(align(64)))]
#[cfg_attr(not(target_feature = "avx"), repr(align(16)))]
#[derive(Debug, Clone)]
pub struct FpuState {
    area: MaybeUninit<[u8; FPU_BYTES]>,
}

impl FpuState {
    pub fn new() -> Self {
        let mut area = [0; FPU_BYTES];
        area[..2].copy_from_slice(&0x037fu16.to_le_bytes());
        area[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
        Self { area: MaybeUninit::new(area) }
    }

    #[inline(always)]
    pub fn save(&mut self) {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            if XSTATE_MASK == 0 {
                asm!("fxsave64 [{}]", in(reg) self.area.as_mut_ptr(), options(nostack, preserves_flags));
            } else {
                asm!(
                    "xsave64 [{}]",
                    in(reg) self.area.as_mut_ptr(),
                    in("eax") XSTATE_MASK,
                    in("edx") 0u32,
                    options(nostack, preserves_flags)
                );
            }
        }
    }

    #[inline(always)]
    pub fn restore(&self) {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            if XSTATE_MASK == 0 {
                asm!("fxrstor64 [{}]", in(reg) self.area.as_ptr(), options(nostack, preserves_flags));
            } else {
                asm!(
                    "xrstor64 [{}]",
                    in(reg) self.area.as_ptr(),
                    in("eax") XSTATE_MASK,
                    in("edx") 0u32,
                    options(nostack, preserves_flags)
                );
            }
        }
    }
}

impl Default for FpuState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct State {
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,

    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}
impl State {
    #[inline(always)]
    pub fn new() -> Self {
        State {
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: 0,
            rsp: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip: 0,
            rflags: 0,
            cs: 0,
            ss: 0,
        }
    }
    pub fn update_from_interrupt(&mut self, rip: u64, rsp: u64, rflags: u64, cs: u64, ss: u64) {
        self.rip = rip;
        self.rsp = rsp;
        self.rflags = rflags;
        self.cs = cs;
        self.ss = ss;
    }

    /// Save the current CPU context into this `State` struct
    #[inline(always)]
    pub fn update(&mut self, rax: u64) {
        unsafe {
            asm!(
            "mov {0}, rbx",
            "mov {1}, rcx",
            "mov {2}, rdx",
            "mov {3}, rsi",
            "mov {4}, rdi",
            "mov {5}, rbp",
            lateout(reg) self.rbx,
            lateout(reg) self.rcx,
            lateout(reg) self.rdx,
            lateout(reg) self.rsi,
            lateout(reg) self.rdi,
            lateout(reg) self.rbp,
            options(nostack, preserves_flags, pure, readonly),
            );

            asm!(
            "mov {0}, r8",
            "mov {1}, r9",
            "mov {2}, r10",
            "mov {3}, r11",
            "mov {4}, r12",
            "mov {5}, r13",
            "mov {6}, r14",
            "mov {7}, r15",
            lateout(reg) self.r8,
            lateout(reg) self.r9,
            lateout(reg) self.r10,
            lateout(reg) self.r11,
            lateout(reg) self.r12,
            lateout(reg) self.r13,
            lateout(reg) self.r14,
            lateout(reg) self.r15,
            options(nostack, preserves_flags, pure, readonly),
            );
        }
        self.rax = rax;
    }
    #[inline(always)]
    pub unsafe extern "C" fn restore(&self, state: *mut State) { unsafe {
        write(state, *self);
    }}
    #[inline(always)]
    pub fn into_interrupt_stack_frame(self) -> InterruptStackFrame {
        InterruptStackFrame::new(
            VirtAddr::new(self.rip),
            SegmentSelector(self.cs as u16),
            RFlags::from_bits_truncate(self.rflags),
            VirtAddr::new(self.rsp),
            SegmentSelector(self.ss as u16),
        )
    }
}
impl Debug for State {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        f.debug_struct("State")
            .field("rax", &format_args!("0x{:016x}", self.rax))
            .field("rcx", &format_args!("0x{:016x}", self.rcx))
            .field("rdx", &format_args!("0x{:016x}", self.rdx))
            .field("rbx", &format_args!("0x{:016x}", self.rbx))
            .field("rbp", &format_args!("0x{:016x}", self.rbp))
            .field("rsi", &format_args!("0x{:016x}", self.rsi))
            .field("rdi", &format_args!("0x{:016x}", self.rdi))
            .field("r8", &format_args!("0x{:016x}", self.r8))
            .field("r9", &format_args!("0x{:016x}", self.r9))
            .field("r10", &format_args!("0x{:016x}", self.r10))
            .field("r11", &format_args!("0x{:016x}", self.r11))
            .field("r12", &format_args!("0x{:016x}", self.r12))
            .field("r13", &format_args!("0x{:016x}", self.r13))
            .field("r14", &format_args!("0x{:016x}", self.r14))
            .field("r15", &format_args!("0x{:016x}", self.r15))
            .field("rip", &format_args!("0x{:016x}", self.rip))
            .field("cs", &format_args!("0x{:016x}", self.cs))
            .field("rflags", &format_args!("0x{:016x}", self.rflags))
            .field("rsp", &format_args!("0x{:016x}", self.rsp))
            .field("ss", &format_args!("0x{:016x}", self.ss))
            .finish()
    }
}
