use super::platform::Aarch64Platform;
use super::scheduling::platform_impl::task_return_trampoline;
use super::scheduling::state::TaskContext;
use crate::arch::unwind::{PeUnwindModule, read_image_bytes, read_image_u32, read_stack_u64};
use crate::platform::UnwindPlatform;
use crate::profiling::backtrace::{BacktraceStatus, StackBounds, UnwindStart, UnwindStep};
use core::arch::asm;
use core::mem::offset_of;
use kernel_types::arch::VirtAddr;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct UnwindContext {
    pc: u64,
    sp: u64,
    registers: [u64; 10],
    fp: u64,
    lr: u64,
    pc_is_return_address: bool,
}

#[derive(Clone, Copy)]
struct RuntimeFunction {
    begin_rva: u32,
    unwind_data: u32,
}

#[derive(Clone, Copy)]
enum SavedPairKind {
    Integer,
    Float64,
    Float128,
}

#[derive(Clone, Copy)]
struct SavedPair {
    kind: SavedPairKind,
    reg: u8,
    address: u64,
    stride: u64,
}

impl UnwindPlatform for Aarch64Platform {
    type UnwindContext = UnwindContext;

    fn begin_current_unwind() -> UnwindStart<Self::UnwindContext> {
        let mut context = UnwindContext {
            pc: 0,
            sp: 0,
            registers: [0; 10],
            fp: 0,
            lr: 0,
            pc_is_return_address: false,
        };

        let pointer = &mut context as *mut UnwindContext;

        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe {
            asm!(
                "adr x16, 2f",
                "str x16, [x17, {pc}]",
                "mov x16, sp",
                "str x16, [x17, {sp}]",
                "str x19, [x17, {x19}]",
                "str x20, [x17, {x20}]",
                "str x21, [x17, {x21}]",
                "str x22, [x17, {x22}]",
                "str x23, [x17, {x23}]",
                "str x24, [x17, {x24}]",
                "str x25, [x17, {x25}]",
                "str x26, [x17, {x26}]",
                "str x27, [x17, {x27}]",
                "str x28, [x17, {x28}]",
                "str x29, [x17, {fp}]",
                "str x30, [x17, {lr}]",
                "2:",
                in("x17") pointer,
                pc = const offset_of!(UnwindContext, pc),
                sp = const offset_of!(UnwindContext, sp),
                x19 = const offset_of!(UnwindContext, registers),
                x20 = const offset_of!(UnwindContext, registers) + 8,
                x21 = const offset_of!(UnwindContext, registers) + 16,
                x22 = const offset_of!(UnwindContext, registers) + 24,
                x23 = const offset_of!(UnwindContext, registers) + 32,
                x24 = const offset_of!(UnwindContext, registers) + 40,
                x25 = const offset_of!(UnwindContext, registers) + 48,
                x26 = const offset_of!(UnwindContext, registers) + 56,
                x27 = const offset_of!(UnwindContext, registers) + 64,
                x28 = const offset_of!(UnwindContext, registers) + 72,
                fp = const offset_of!(UnwindContext, fp),
                lr = const offset_of!(UnwindContext, lr),
                lateout("x16") _,
                options(nostack, preserves_flags),
            );
        }

        UnwindStart {
            pc: VirtAddr::new(context.pc),
            context,
        }
    }

    fn begin_unwind(state: &TaskContext) -> UnwindStart<Self::UnwindContext> {
        let context = UnwindContext::from_state(state);

        UnwindStart {
            pc: VirtAddr::new(context.pc),
            context,
        }
    }

    fn unwind_next(
        context: &mut Self::UnwindContext,
        module: Option<PeUnwindModule>,
        stack_bounds: StackBounds,
    ) -> UnwindStep {
        if context.pc_is_return_address && context.pc == task_return_trampoline as *const () as u64 {
            return UnwindStep {
                pc: None,
                status: BacktraceStatus::empty(),
            };
        }
        let original = *context;
        let control_pc = context.control_pc();

        let status = match module {
            Some(module) if module.pdata_len() >= 8 => {
                unwind_pe(context, stack_bounds, control_pc, &module)
            }
            Some(_) => fallback(context, false),
            None => fallback(context, true),
        };

        if status.intersects(
            BacktraceStatus::BAD_STACK_READ
                | BacktraceStatus::BAD_UNWIND_INFO
                | BacktraceStatus::UNSUPPORTED_OPERATION,
        ) {
            *context = original;

            return UnwindStep {
                pc: None,
                status,
            };
        }

        let pc = (context.pc != 0
            && context.pc & 3 == 0
            && valid_address(context.pc)
            && (context.pc, context.sp) != (original.pc, original.sp))
            .then(|| VirtAddr::new(context.pc));

        UnwindStep { pc, status }
    }
}

fn fallback(context: &mut UnwindContext, unknown: bool) -> BacktraceStatus {
    context.pc = context.lr;
    context.pc_is_return_address = true;

    BacktraceStatus::NO_UNWIND_INFO
        | BacktraceStatus::LEAF_FALLBACK
        | if unknown {
            BacktraceStatus::UNKNOWN_FRAME
        } else {
            BacktraceStatus::empty()
        }
}

fn unwind_pe(
    context: &mut UnwindContext,
    bounds: StackBounds,
    pc: u64,
    module: &PeUnwindModule,
) -> BacktraceStatus {
    if pc < module.image_base() || pc >= module.image_end() {
        return fallback(context, false);
    }

    let rva = (pc - module.image_base()) as u32;

    let Some(function) = lookup_function(module, rva) else {
        return fallback(context, false);
    };

    let offset = rva - function.begin_rva;

    let result = if function.unwind_data & 3 == 0 {
        unwind_full(context, bounds, module, function.unwind_data, offset)
    } else {
        unwind_packed(context, bounds, function.unwind_data, offset)
    };

    BacktraceStatus::PE_UNWIND | result.err().unwrap_or_default()
}

fn lookup_function(module: &PeUnwindModule, rva: u32) -> Option<RuntimeFunction> {
    let mut low = 0usize;
    let mut high = module.pdata_len() / 8;

    while low < high {
        let middle = (low + high) / 2;

        let begin = read_image_u32(module, module.pdata_base() + (middle * 8) as u64)?;

        if begin <= rva {
            low = middle + 1;
        } else {
            high = middle;
        }
    }

    let address = module.pdata_base() + (low.checked_sub(1)? * 8) as u64;

    let function = RuntimeFunction {
        begin_rva: read_image_u32(module, address)?,
        unwind_data: read_image_u32(module, address + 4)?,
    };

    let length = if function.unwind_data & 3 == 0 {
        let header = read_image_u32(
            module,
            module.image_base() + (function.unwind_data & !3) as u64,
        )?;

        (header & 0x3ffff) * 4
    } else {
        ((function.unwind_data >> 2) & 0x7ff) * 4
    };

    (length != 0 && rva < function.begin_rva.checked_add(length)?).then_some(function)
}

fn unwind_full(
    context: &mut UnwindContext,
    bounds: StackBounds,
    module: &PeUnwindModule,
    data: u32,
    function_offset: u32,
) -> Result<(), BacktraceStatus> {
    let xdata = module
        .image_base()
        .checked_add((data & !3) as u64)
        .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

    let header = read_image_u32(module, xdata).ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

    if (header >> 18) & 3 != 0 {
        return Err(BacktraceStatus::BAD_UNWIND_INFO);
    }

    let packed_epilog = header & (1 << 21) != 0;
    let mut epilogs = ((header >> 22) & 0x1f) as usize;
    let mut words = ((header >> 27) & 0x1f) as usize;
    let mut header_size = 4u64;

    if epilogs == 0 && words == 0 {
        let extension =
            read_image_u32(module, xdata + 4).ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

        if extension >> 24 != 0 {
            return Err(BacktraceStatus::BAD_UNWIND_INFO);
        }

        epilogs = (extension & 0xffff) as usize;
        words = ((extension >> 16) & 0xff) as usize;
        header_size = 8;
    }

    if words == 0 {
        return Err(BacktraceStatus::BAD_UNWIND_INFO);
    }

    let scope_count = if packed_epilog { 0 } else { epilogs };
    let scopes = xdata + header_size;

    let codes_address = scopes
        .checked_add((scope_count * 4) as u64)
        .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

    let codes = read_image_bytes(module, codes_address, words * 4)
        .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

    let instruction = (function_offset / 4) as usize;

    let mut start = 0usize;
    let mut skip = 0usize;
    let mut in_epilog = false;

    if packed_epilog {
        let count = code_count(codes, epilogs)?;
        let function_length = (header & 0x3ffff) as usize;
        let epilog_start = function_length.saturating_sub(count);

        if instruction >= epilog_start {
            start = epilogs;
            skip = instruction - epilog_start;
            in_epilog = true;
        }
    } else {
        for index in 0..epilogs {
            let scope = read_image_u32(module, scopes + (index * 4) as u64)
                .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

            if scope & 0x003c0000 != 0 {
                return Err(BacktraceStatus::BAD_UNWIND_INFO);
            }

            let epilog_start = (scope & 0x3ffff) as usize;
            let code_start = (scope >> 22) as usize;
            let count = code_count(codes, code_start)?;

            if instruction >= epilog_start && instruction - epilog_start < count {
                start = code_start;
                skip = instruction - epilog_start;
                in_epilog = true;
                break;
            }
        }
    }

    if !in_epilog {
        let count = code_count(codes, 0)?;

        if instruction < count {
            skip = count - instruction;
        }
    }

    execute_codes(context, bounds, codes, start, skip)
}

fn unwind_packed(
    context: &mut UnwindContext,
    bounds: StackBounds,
    data: u32,
    function_offset: u32,
) -> Result<(), BacktraceStatus> {
    let flag = data & 3;
    let function_length = ((data >> 2) & 0x7ff) * 4;
    let reg_f = (data >> 13) & 7;
    let reg_i = (data >> 16) & 0xf;
    let homes = (data >> 20) & 1;
    let chain = (data >> 21) & 3;
    let frame_size = ((data >> 23) & 0x1ff) * 16;

    if flag == 3 || function_length == 0 || reg_i > 10 || frame_size == 0 {
        return Err(BacktraceStatus::BAD_UNWIND_INFO);
    }

    let int_size = reg_i * 8 + u32::from(chain == 1) * 8;
    let fp_size = if reg_f == 0 { 0 } else { (reg_f + 1) * 8 };
    let save_size = (int_size + fp_size + homes * 64 + 15) & !15;
    let local_size = frame_size
        .checked_sub(save_size)
        .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;
    let instruction_count = packed_code_count(reg_i, reg_f, homes, chain, local_size);

    if flag == 1 {
        let instruction = function_offset / 4;
        let epilog_size = instruction_count
            .checked_mul(4)
            .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;
        let epilog_start = function_length
            .checked_sub(epilog_size)
            .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;
        if instruction < instruction_count || function_offset >= epilog_start {
            return Err(BacktraceStatus::UNSUPPORTED_OPERATION);
        }
    }

    let save_base = context
        .sp
        .checked_add(local_size as u64)
        .ok_or(BacktraceStatus::BAD_STACK_READ)?;

    for index in 0..reg_i {
        restore_reg(
            context,
            bounds,
            (19 + index) as u8,
            save_base + (index * 8) as u64,
        )?;
    }

    if chain == 1 {
        context.lr = read_stack_u64(bounds, save_base + (reg_i * 8) as u64)
            .ok_or(BacktraceStatus::BAD_STACK_READ)?;
    } else if chain >= 2 {
        restore_fplr(context, bounds, context.sp)?;
    }

    context.sp = context
        .sp
        .checked_add(frame_size as u64)
        .ok_or(BacktraceStatus::BAD_STACK_READ)?;

    finish(context);

    Ok(())
}

fn packed_code_count(reg_i: u32, reg_f: u32, homes: u32, chain: u32, local: u32) -> u32 {
    let fp_count = if reg_f == 0 { 0 } else { (reg_f + 2) / 2 };

    let mut count = (reg_i + 1) / 2 + fp_count + homes * 4;

    count += u32::from(chain == 1 && reg_i & 1 == 0) + u32::from(chain == 2);

    count += if chain >= 2 {
        2 + u32::from(local > 512) + u32::from(local > 4080)
    } else if local == 0 {
        0
    } else {
        1 + u32::from(local > 4080)
    };

    count
}

fn code_count(codes: &[u8], start: usize) -> Result<usize, BacktraceStatus> {
    let mut index = start;
    let mut count = 0usize;

    while index < codes.len() && count < 256 {
        let opcode = codes[index];

        if opcode == 0xe4 || opcode == 0xe5 {
            return Ok(count);
        }

        index = index
            .checked_add(opcode_len(opcode))
            .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

        if index > codes.len() {
            return Err(BacktraceStatus::BAD_UNWIND_INFO);
        }

        count += 1;
    }

    Err(BacktraceStatus::BAD_UNWIND_INFO)
}

fn opcode_len(opcode: u8) -> usize {
    match opcode {
        0xc0..=0xdf | 0xe2 | 0xf8 => 2,
        0xe7 | 0xf9 => 3,
        0xe0 | 0xfa => 4,
        0xfb => 5,
        _ => 1,
    }
}

fn execute_codes(
    context: &mut UnwindContext,
    bounds: StackBounds,
    codes: &[u8],
    start: usize,
    mut skip: usize,
) -> Result<(), BacktraceStatus> {
    let mut index = start;

    for _ in 0..256 {
        let opcode = *codes.get(index).ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

        let length = opcode_len(opcode);

        let bytes = codes
            .get(index..index + length)
            .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

        index += length;

        if opcode == 0xe4 {
            finish(context);
            return Ok(());
        }

        if opcode == 0xe5 {
            continue;
        }

        if skip != 0 {
            skip -= 1;
            continue;
        }

        match opcode {
            0x00..=0x1f => {
                context.sp = add_sp(context.sp, (opcode & 31) as u64 * 16)?;
            }

            0x20..=0x3f | 0xc8..=0xcf => {
                let pair = decode_pair_base(context, codes, index - length)?;
                restore_pair(context, bounds, pair.reg, pair.address)?;
                let advance = match opcode {
                    0x20..=0x3f => (opcode & 31) as u64 * 8,
                    0xcc..=0xcf => ((bytes[1] & 63) as u64 + 1) * 8,
                    _ => 0,
                };
                context.sp = add_sp(context.sp, advance)?;
            }

            0x40..=0x7f => {
                let address = context
                    .sp
                    .checked_add((opcode & 63) as u64 * 8)
                    .ok_or(BacktraceStatus::BAD_STACK_READ)?;

                restore_fplr(context, bounds, address)?;
            }

            0x80..=0xbf => {
                restore_fplr(context, bounds, context.sp)?;

                context.sp = add_sp(context.sp, ((opcode & 63) as u64 + 1) * 8)?;
            }

            0xc0..=0xc7 => {
                let amount = ((((opcode & 7) as u64) << 8) | bytes[1] as u64) * 16;

                context.sp = add_sp(context.sp, amount)?;
            }

            0xd0..=0xd3 => {
                let reg = 19 + ((opcode & 3) << 2) + (bytes[1] >> 6);

                let address = context
                    .sp
                    .checked_add((bytes[1] & 63) as u64 * 8)
                    .ok_or(BacktraceStatus::BAD_STACK_READ)?;

                restore_reg(context, bounds, reg, address)?;
            }

            0xd4..=0xd5 => {
                let reg = 19 + ((opcode & 1) << 3) + (bytes[1] >> 5);

                restore_reg(context, bounds, reg, context.sp)?;

                context.sp = add_sp(context.sp, ((bytes[1] & 31) as u64 + 1) * 8)?;
            }

            0xd6..=0xd7 => {
                let x = ((opcode & 1) << 2) | (bytes[1] >> 6);

                let reg = 19 + x * 2;

                let address = context
                    .sp
                    .checked_add((bytes[1] & 63) as u64 * 8)
                    .ok_or(BacktraceStatus::BAD_STACK_READ)?;

                restore_reg(context, bounds, reg, address)?;

                context.lr =
                    read_stack_u64(bounds, address + 8).ok_or(BacktraceStatus::BAD_STACK_READ)?;
            }

            0xd8..=0xd9 => {}

            0xda..=0xdb => {
                context.sp = add_sp(context.sp, ((bytes[1] & 63) as u64 + 1) * 8)?;
            }

            0xdc..=0xdd => {}

            0xde => {
                context.sp = add_sp(context.sp, ((bytes[1] & 31) as u64 + 1) * 8)?;
            }

            0xdf => {
                return Err(BacktraceStatus::UNSUPPORTED_OPERATION);
            }

            0xe0 => {
                let amount = u32::from_be_bytes([0, bytes[1], bytes[2], bytes[3]]) as u64 * 16;

                context.sp = add_sp(context.sp, amount)?;
            }

            0xe1 => {
                context.sp = context.fp;
            }

            0xe2 => {
                context.sp = context
                    .fp
                    .checked_sub(bytes[1] as u64 * 8)
                    .ok_or(BacktraceStatus::BAD_STACK_READ)?;
            }

            0xe3 | 0xfc => {}

            0xe6 => {
                let pair = save_next_target(context, codes, index)?;

                if matches!(pair.kind, SavedPairKind::Integer) {
                    restore_pair(context, bounds, pair.reg, pair.address)?;
                }
            }

            0xe7 => {
                execute_save_any(context, bounds, bytes)?;
            }

            _ => {
                return Err(BacktraceStatus::UNSUPPORTED_OPERATION);
            }
        }
    }

    Err(BacktraceStatus::BAD_UNWIND_INFO)
}

fn save_next_target(
    context: &UnwindContext,
    codes: &[u8],
    mut index: usize,
) -> Result<SavedPair, BacktraceStatus> {
    let mut distance = 1u8;

    while *codes.get(index).ok_or(BacktraceStatus::BAD_UNWIND_INFO)? == 0xe6 {
        distance = distance
            .checked_add(1)
            .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

        index = index
            .checked_add(1)
            .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;
    }

    let base = decode_pair_base(context, codes, index)?;

    let register_offset = distance
        .checked_mul(2)
        .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

    let reg = base
        .reg
        .checked_add(register_offset)
        .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

    let address_offset = base
        .stride
        .checked_mul(distance as u64)
        .ok_or(BacktraceStatus::BAD_STACK_READ)?;

    let address = base
        .address
        .checked_add(address_offset)
        .ok_or(BacktraceStatus::BAD_STACK_READ)?;

    Ok(SavedPair {
        kind: base.kind,
        reg,
        address,
        stride: base.stride,
    })
}

fn decode_pair_base(
    context: &UnwindContext,
    codes: &[u8],
    index: usize,
) -> Result<SavedPair, BacktraceStatus> {
    let opcode = *codes.get(index).ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

    let length = opcode_len(opcode);

    let bytes = codes
        .get(index..index + length)
        .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;

    match opcode {
        0x20..=0x3f => Ok(SavedPair {
            kind: SavedPairKind::Integer,
            reg: 19,
            address: context.sp,
            stride: 16,
        }),

        0xc8..=0xcb => {
            let reg = 19 + ((opcode & 3) << 2) + (bytes[1] >> 6);

            let address = context
                .sp
                .checked_add((bytes[1] & 63) as u64 * 8)
                .ok_or(BacktraceStatus::BAD_STACK_READ)?;

            Ok(SavedPair {
                kind: SavedPairKind::Integer,
                reg,
                address,
                stride: 16,
            })
        }

        0xcc..=0xcf => {
            let reg = 19 + ((opcode & 3) << 2) + (bytes[1] >> 6);

            Ok(SavedPair {
                kind: SavedPairKind::Integer,
                reg,
                address: context.sp,
                stride: 16,
            })
        }

        0xd8..=0xd9 => {
            let x = ((opcode & 1) << 2) | (bytes[1] >> 6);

            let reg = 8 + x;

            let address = context
                .sp
                .checked_add((bytes[1] & 63) as u64 * 8)
                .ok_or(BacktraceStatus::BAD_STACK_READ)?;

            Ok(SavedPair {
                kind: SavedPairKind::Float64,
                reg,
                address,
                stride: 16,
            })
        }

        0xda..=0xdb => {
            let x = ((opcode & 1) << 2) | (bytes[1] >> 6);

            Ok(SavedPair {
                kind: SavedPairKind::Float64,
                reg: 8 + x,
                address: context.sp,
                stride: 16,
            })
        }

        0xe7 => {
            if bytes[1] & 0x40 == 0 {
                return Err(BacktraceStatus::BAD_UNWIND_INFO);
            }
            let saved = decode_save_any(context.sp, bytes)?;
            Ok(SavedPair {
                kind: saved.kind,
                reg: saved.reg,
                address: saved.address,
                stride: if matches!(saved.kind, SavedPairKind::Float128) {
                    32
                } else {
                    16
                },
            })
        }

        _ => Err(BacktraceStatus::BAD_UNWIND_INFO),
    }
}

struct SavedAny {
    kind: SavedPairKind,
    reg: u8,
    pair: bool,
    preindexed: bool,
    offset: u64,
    address: u64,
}

fn decode_save_any(sp: u64, bytes: &[u8]) -> Result<SavedAny, BacktraceStatus> {
    if bytes.len() != 3 || bytes[1] & 0x80 != 0 {
        return Err(BacktraceStatus::BAD_UNWIND_INFO);
    }
    let pair = bytes[1] & 0x40 != 0;
    let preindexed = bytes[1] & 0x20 != 0;
    let kind = match bytes[2] >> 6 {
        0 => SavedPairKind::Integer,
        1 => SavedPairKind::Float64,
        2 => SavedPairKind::Float128,
        _ => return Err(BacktraceStatus::UNSUPPORTED_OPERATION),
    };
    let scale = if pair || preindexed || matches!(kind, SavedPairKind::Float128) {
        16
    } else {
        8
    };
    let offset = (bytes[2] & 0x3f) as u64 * scale;
    let address = if preindexed {
        sp
    } else {
        sp.checked_add(offset)
            .ok_or(BacktraceStatus::BAD_STACK_READ)?
    };
    Ok(SavedAny {
        kind,
        reg: bytes[1] & 0x1f,
        pair,
        preindexed,
        offset,
        address,
    })
}

fn execute_save_any(
    context: &mut UnwindContext,
    bounds: StackBounds,
    bytes: &[u8],
) -> Result<(), BacktraceStatus> {
    let saved = decode_save_any(context.sp, bytes)?;
    if matches!(saved.kind, SavedPairKind::Integer) {
        restore_reg(context, bounds, saved.reg, saved.address)?;
        if saved.pair {
            let next_reg = saved
                .reg
                .checked_add(1)
                .ok_or(BacktraceStatus::BAD_UNWIND_INFO)?;
            restore_reg(context, bounds, next_reg, saved.address + 8)?;
        }
    }
    if saved.preindexed {
        context.sp = add_sp(context.sp, saved.offset)?;
    }
    Ok(())
}

fn restore_pair(
    context: &mut UnwindContext,
    bounds: StackBounds,
    reg: u8,
    address: u64,
) -> Result<(), BacktraceStatus> {
    restore_reg(context, bounds, reg, address)?;

    restore_reg(context, bounds, reg + 1, address + 8)
}

fn restore_reg(
    context: &mut UnwindContext,
    bounds: StackBounds,
    reg: u8,
    address: u64,
) -> Result<(), BacktraceStatus> {
    let value = read_stack_u64(bounds, address).ok_or(BacktraceStatus::BAD_STACK_READ)?;

    context.set_reg(reg, value);

    Ok(())
}

fn restore_fplr(
    context: &mut UnwindContext,
    bounds: StackBounds,
    address: u64,
) -> Result<(), BacktraceStatus> {
    context.fp = read_stack_u64(bounds, address).ok_or(BacktraceStatus::BAD_STACK_READ)?;

    context.lr = read_stack_u64(bounds, address + 8).ok_or(BacktraceStatus::BAD_STACK_READ)?;

    Ok(())
}

fn add_sp(sp: u64, size: u64) -> Result<u64, BacktraceStatus> {
    sp.checked_add(size).ok_or(BacktraceStatus::BAD_STACK_READ)
}

fn finish(context: &mut UnwindContext) {
    context.pc = context.lr;

    context.pc_is_return_address = true;
}

fn valid_address(address: u64) -> bool {
    address >> 56 == 0 || address >> 56 == 0xff
}

impl UnwindContext {
    fn from_state(state: &TaskContext) -> Self {
        Self {
            pc: state.elr,
            sp: state.sp,

            registers: [
                state.x[19],
                state.x[20],
                state.x[21],
                state.x[22],
                state.x[23],
                state.x[24],
                state.x[25],
                state.x[26],
                state.x[27],
                state.x[28],
            ],

            fp: state.x[29],
            lr: state.x[30],

            pc_is_return_address: false,
        }
    }

    fn control_pc(&self) -> u64 {
        if self.pc_is_return_address {
            self.pc.saturating_sub(4)
        } else {
            self.pc
        }
    }

    fn set_reg(&mut self, reg: u8, value: u64) {
        match reg {
            19..=28 => {
                self.registers[(reg - 19) as usize] = value;
            }

            29 => {
                self.fp = value;
            }

            30 => {
                self.lr = value;
            }

            _ => {}
        }
    }
}
