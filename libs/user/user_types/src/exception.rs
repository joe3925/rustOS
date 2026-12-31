pub const EXCEPTION_VERSION: u32 = 1;
pub const EXCEPTION_CURRENT: u64 = 0;
pub const EXCEPTION_ARCH_X64: u32 = 1;
pub const EXCEPTION_ARCH_ARM64: u32 = 2;
pub const CONTEXT_CONTROL: u32 = 1;
pub const CONTEXT_INTEGER: u32 = 2;
pub const CONTEXT_FLOAT: u32 = 4;
pub const CONTEXT_FULL: u32 = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOAT;

pub const EXCEPTION_NONCONTINUABLE: u32 = 1;
pub const EXCEPTION_SOFTWARE: u32 = 2;
pub const EXCEPTION_CONTINUE_SEARCH: u32 = 0;
pub const EXCEPTION_RESUME: u32 = 1;
pub const EXCEPTION_DISPATCH_HANDLER: u32 = 1;
pub const EXCEPTION_UNWIND_HANDLER: u32 = 2;

pub const ACCESS_READ: u64 = 0;
pub const ACCESS_WRITE: u64 = 1;
pub const ACCESS_EXECUTE: u64 = 8;
pub const EXCEPTION_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
pub const EXCEPTION_BREAKPOINT: u32 = 0x8000_0003;
pub const EXCEPTION_SINGLE_STEP: u32 = 0x8000_0004;
pub const EXCEPTION_ACCESS_VIOLATION: u32 = 0xc000_0005;
pub const EXCEPTION_ILLEGAL_INSTRUCTION: u32 = 0xc000_001d;
pub const EXCEPTION_ARRAY_BOUNDS_EXCEEDED: u32 = 0xc000_008c;
pub const EXCEPTION_FLT_DENORMAL_OPERAND: u32 = 0xc000_008d;
pub const EXCEPTION_FLT_DIVIDE_BY_ZERO: u32 = 0xc000_008e;
pub const EXCEPTION_FLT_INEXACT_RESULT: u32 = 0xc000_008f;
pub const EXCEPTION_FLT_INVALID_OPERATION: u32 = 0xc000_0090;
pub const EXCEPTION_FLT_OVERFLOW: u32 = 0xc000_0091;
pub const EXCEPTION_FLT_STACK_CHECK: u32 = 0xc000_0092;
pub const EXCEPTION_FLT_UNDERFLOW: u32 = 0xc000_0093;
pub const EXCEPTION_INT_DIVIDE_BY_ZERO: u32 = 0xc000_0094;
pub const EXCEPTION_INT_OVERFLOW: u32 = 0xc000_0095;
pub const EXCEPTION_PRIV_INSTRUCTION: u32 = 0xc000_0096;
pub const EXCEPTION_STACK_OVERFLOW: u32 = 0xc000_00fd;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ExceptionRecord {
    pub code: u32,
    pub flags: u32,
    pub instruction: u64,
    pub parameter_count: u32,
    pub reserved: u32,
    pub parameters: [u64; 15],
}

impl ExceptionRecord {
    pub fn new(code: u32, instruction: u64) -> Self {
        Self { code, instruction, ..Self::default() }
    }

    pub fn access_violation(instruction: u64, address: u64, access: u64) -> Self {
        let mut record = Self::new(EXCEPTION_ACCESS_VIOLATION, instruction);
        record.parameter_count = 2;
        record.parameters[0] = access;
        record.parameters[1] = address;
        record
    }

    pub const fn is_continuable(&self) -> bool {
        self.flags & EXCEPTION_NONCONTINUABLE == 0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Vector128 {
    pub low: u64,
    pub high: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct X64FloatState {
    pub control: u16,
    pub status: u16,
    pub tag: u8,
    pub reserved: u8,
    pub opcode: u16,
    pub instruction: u64,
    pub data: u64,
    pub mxcsr: u32,
    pub mxcsr_mask: u32,
    pub st: [Vector128; 8],
    pub xmm: [Vector128; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct X64Registers {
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
    pub rsp: u64,
    pub rflags: u64,
    pub fp: X64FloatState,
    pub reserved: [u64; 30],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Arm64Registers {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    pub q: [Vector128; 32],
    pub fpcr: u64,
    pub fpsr: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union ExceptionRegisters {
    pub x64: X64Registers,
    pub arm64: Arm64Registers,
}

impl Default for ExceptionRegisters {
    fn default() -> Self {
        Self { arm64: Arm64Registers::default() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ExceptionContext {
    pub version: u32,
    pub size: u32,
    pub architecture: u32,
    pub groups: u32,
    pub registers: ExceptionRegisters,
}

impl ExceptionContext {
    pub fn pc(&self) -> u64 {
        match self.architecture {
            EXCEPTION_ARCH_X64 => unsafe { self.registers.x64.rip },
            EXCEPTION_ARCH_ARM64 => unsafe { self.registers.arm64.pc },
            _ => 0,
        }
    }

    pub fn sp(&self) -> u64 {
        match self.architecture {
            EXCEPTION_ARCH_X64 => unsafe { self.registers.x64.rsp },
            EXCEPTION_ARCH_ARM64 => unsafe { self.registers.arm64.sp },
            _ => 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct StackBounds {
    pub low: u64,
    pub high: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ExceptionFrame {
    pub version: u32,
    pub size: u32,
    pub id: u64,
    pub parent_id: u64,
    pub record: ExceptionRecord,
    pub cause: u64,
    pub syndrome: u64,
    pub stack: StackBounds,
    pub context: ExceptionContext,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ImageInfo {
    pub base: u64,
    pub size: u64,
    pub exception_rva: u32,
    pub exception_size: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UnwindCursor {
    pub context: ExceptionContext,
    pub return_address: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UnwindFrame {
    pub image_base: u64,
    pub control_pc: u64,
    pub establisher_frame: u64,
    pub handler: u64,
    pub handler_data: u64,
    pub flags: u32,
    pub leaf: u32,
}

const _: () = {
    assert!(size_of::<X64FloatState>() == 416);
    assert!(size_of::<X64Registers>() == size_of::<Arm64Registers>());
    assert!(size_of::<ExceptionContext>() == 816);
    assert!(size_of::<ExceptionFrame>() == 1016);
};
