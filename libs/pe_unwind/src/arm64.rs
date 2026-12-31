use crate::{Error, Image, Stack};
use user_types::exception::{
    Arm64Registers, EXCEPTION_DISPATCH_HANDLER, EXCEPTION_UNWIND_HANDLER, UnwindFrame,
};

#[derive(Clone, Copy)]
enum Register {
    Integer,
    Double,
    Vector,
}

fn restore(
    regs: &mut Arm64Registers,
    stack: &Stack,
    kind: Register,
    first: usize,
    count: usize,
    mut address: u64,
) -> Result<(), Error> {
    let limit = match kind {
        Register::Integer => regs.x.len(),
        Register::Double | Register::Vector => regs.q.len(),
    };
    if first + count > limit {
        return Err(Error::BadImage);
    }
    for index in first..first + count {
        let low = stack.u64(address)?;
        address = address.checked_add(8).ok_or(Error::BadStack)?;
        match kind {
            Register::Integer => regs.x[index] = low,
            Register::Double => regs.q[index].low = low,
            Register::Vector => {
                regs.q[index].low = low;
                regs.q[index].high = stack.u64(address)?;
                address = address.checked_add(8).ok_or(Error::BadStack)?;
            }
        }
    }
    Ok(())
}

pub(super) fn unwind(
    regs: &mut Arm64Registers,
    image: &Image,
    stack: &Stack,
    frame: &mut UnwindFrame,
) -> Result<(), Error> {
    if !image.len.is_multiple_of(8) || frame.control_pc & 3 != 0 {
        return Err(Error::BadImage);
    }
    let rva = frame
        .control_pc
        .checked_sub(image.base)
        .ok_or(Error::BadImage)?;
    let mut low = 0;
    let mut high = image.len / 8;
    while low < high {
        let middle = (low + high) / 2;
        let start = image.u32(image.pdata + (middle * 8) as u64)?;
        if start & 3 != 0 || u64::from(start) >= image.end - image.base {
            return Err(Error::BadImage);
        }
        if u64::from(start) <= rva {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    if low == 0 {
        frame.leaf = 1;
        regs.pc = regs.x[30];
        return Ok(());
    }

    let mut entry = image.pdata + ((low - 1) * 8) as u64;
    let mut data = image.u32(entry + 4)?;
    let linked = data & 3 == 3;
    for _ in 0..8 {
        if data & 3 != 3 {
            break;
        }
        entry = image
            .base
            .checked_add(u64::from(data & !3))
            .ok_or(Error::BadImage)?;
        let offset = entry.checked_sub(image.pdata).ok_or(Error::BadImage)?;
        if offset & 7 != 0 || offset >= image.len as u64 {
            return Err(Error::BadImage);
        }
        data = image.u32(entry + 4)?;
    }
    let start = u64::from(image.u32(entry)?);
    if start & 3 != 0 || data == 0 || data & 3 == 3 {
        return Err(Error::BadImage);
    }
    let xdata = if data & 3 == 0 {
        let address = image
            .base
            .checked_add(u64::from(data))
            .ok_or(Error::BadImage)?;
        Some((address, image.u32(address)?))
    } else {
        None
    };
    let length = match xdata {
        Some((_, header)) => header & 0x3ffff,
        None => (data >> 2) & 0x7ff,
    };
    if length == 0 || start + u64::from(length) * 4 > image.end - image.base {
        return Err(Error::BadImage);
    }
    let position = if linked {
        None
    } else {
        let index = rva.checked_sub(start).ok_or(Error::BadImage)? / 4;
        if index >= u64::from(length) {
            frame.leaf = 1;
            regs.pc = regs.x[30];
            return Ok(());
        }
        Some(index as usize)
    };

    if let Some((address, header)) = xdata {
        unwind_full(regs, image, stack, frame, address, header, position)?;
    } else {
        let reg_i = (data >> 16 & 15) as usize;
        let reg_f = (data >> 13 & 7) as usize;
        let chain = data >> 21 & 3;
        let chained = chain >= 2;
        let signed = usize::from(chain == 2);
        let integers = reg_i + usize::from(chain == 1);
        let floats = reg_f + usize::from(reg_f != 0);
        let homed = data & (1 << 20) != 0;
        let homes = usize::from(homed && integers + floats != 0) * 4;
        let saved = ((integers + floats) * 8 + homes * 16).next_multiple_of(16);
        let size = (data >> 23) as usize * 16;
        let local = size.checked_sub(saved).ok_or(Error::BadImage)?;
        if reg_i > 10 || (chained && local < 16) || (homed && size < 64) {
            return Err(Error::BadImage);
        }
        let separate_alloc = usize::from(chain == 1 && reg_i == 1);
        let int_ops = integers.div_ceil(2);
        let fp_ops = floats.div_ceil(2);
        let allocation = if chained && local <= 512 {
            0
        } else {
            usize::from(local != 0) + usize::from(local > 4080)
        };
        let save_ops = separate_alloc + int_ops + fp_ops;
        let prolog = signed + save_ops + homes + allocation + 2 * usize::from(chained);
        let epilog = prolog - homes - usize::from(chained) + 1;
        let mut executed = prolog - homes;
        if let Some(index) = position.filter(|_| data & 3 == 1) {
            let end = (length as usize)
                .checked_sub(epilog)
                .ok_or(Error::BadImage)?;
            if prolog > end {
                return Err(Error::BadImage);
            }
            if index >= end {
                executed = length as usize - 1 - index;
            } else if index < prolog {
                executed = index - index.saturating_sub(signed + save_ops).min(homes);
            }
        }
        let active = executed.saturating_sub(signed);
        let local_ops = active.saturating_sub(save_ops);
        if chained && local_ops > allocation + 1 {
            regs.sp = regs.x[29];
        }
        if chained && local_ops > allocation {
            let address = regs.sp;
            restore(regs, stack, Register::Integer, 29, 2, address)?;
        }
        let active_local = match local_ops {
            0 => 0,
            1 if local > 4080 => 4080,
            _ => local,
        };
        let base = regs
            .sp
            .checked_add(active_local as u64)
            .ok_or(Error::BadStack)?;
        if active != 0 {
            let spilled = active.saturating_sub(separate_alloc);
            let count = (spilled * 2).min(integers);
            restore(regs, stack, Register::Integer, 19, count.min(reg_i), base)?;
            if count > reg_i {
                regs.x[30] = stack.u64(
                    base.checked_add((reg_i * 8) as u64)
                        .ok_or(Error::BadStack)?,
                )?;
            }
            let count = (spilled.saturating_sub(int_ops) * 2).min(floats);
            let address = base
                .checked_add((integers * 8) as u64)
                .ok_or(Error::BadStack)?;
            restore(regs, stack, Register::Double, 8, count, address)?;
            regs.sp = base.checked_add(saved as u64).ok_or(Error::BadStack)?;
        }
    }
    frame.establisher_frame = regs.sp;
    regs.pc = regs.x[30];
    Ok(())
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

fn code_count(codes: &[u8], start: usize) -> Result<usize, Error> {
    let mut index = start;
    let mut count = 0;
    while let Some(&op) = codes.get(index) {
        if matches!(op, 0xe4 | 0xe5) {
            return Ok(count);
        }
        index += opcode_len(op);
        count += 1;
    }
    Err(Error::BadImage)
}

fn unwind_full(
    regs: &mut Arm64Registers,
    image: &Image,
    stack: &Stack,
    frame: &mut UnwindFrame,
    address: u64,
    header: u32,
    position: Option<usize>,
) -> Result<(), Error> {
    if header >> 18 & 3 != 0 {
        return Err(Error::Unsupported);
    }
    let length = (header & 0x3ffff) as usize;
    let packed_epilog = header & (1 << 21) != 0;
    let mut epilogs = (header >> 22 & 31) as usize;
    let mut words = (header >> 27) as usize;
    let mut scopes = address.checked_add(4).ok_or(Error::BadImage)?;
    if epilogs == 0 && words == 0 {
        let extended = image.u32(scopes)?;
        if extended >> 24 != 0 {
            return Err(Error::BadImage);
        }
        epilogs = (extended & 0xffff) as usize;
        words = (extended >> 16) as usize;
        scopes = scopes.checked_add(4).ok_or(Error::BadImage)?;
    }
    if words == 0 {
        return Err(Error::BadImage);
    }
    let count = if packed_epilog { 0 } else { epilogs };
    let codes_address = scopes
        .checked_add((count * 4) as u64)
        .ok_or(Error::BadImage)?;
    let mut buffer = [0u8; 255 * 4];
    let codes = &mut buffer[..words * 4];
    image.read(codes_address, codes)?;
    let mut cursor = 0;
    let mut skip = 0;
    let mut body = true;

    if let Some(index) = position {
        let prolog = code_count(codes, 0)?;
        if prolog > length {
            return Err(Error::BadImage);
        }
        if index < prolog {
            skip = prolog - index;
            body = false;
        } else if packed_epilog {
            let epilog = code_count(codes, epilogs)? + 1;
            let start = length.checked_sub(epilog).ok_or(Error::BadImage)?;
            if start < prolog {
                return Err(Error::BadImage);
            }
            if index >= start {
                cursor = epilogs;
                skip = index - start;
                body = false;
            }
        } else {
            let mut low = 0;
            let mut high = epilogs;
            let mut candidate = None;
            while low < high {
                let middle = (low + high) / 2;
                let scope = image.u32(scopes + (middle * 4) as u64)?;
                let start = (scope & 0x3ffff) as usize;
                let offset = (scope >> 22) as usize;
                if scope & 0x003c0000 != 0 || start >= length || offset >= codes.len() {
                    return Err(Error::BadImage);
                }
                if start <= index {
                    candidate = Some((start, offset));
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            if let Some((start, offset)) = candidate {
                let end = start + code_count(codes, offset)? + 1;
                if end > length || start < prolog {
                    return Err(Error::BadImage);
                }
                if index < end {
                    cursor = offset;
                    skip = index - start;
                    body = false;
                }
            }
        }
    }

    if body && header & (1 << 20) != 0 {
        let handler_info = codes_address
            .checked_add(codes.len() as u64)
            .ok_or(Error::BadImage)?;
        let rva = image.u32(handler_info)?;
        if rva == 0 || rva & 3 != 0 || u64::from(rva) >= image.end - image.base {
            return Err(Error::BadImage);
        }
        frame.handler = image.base + u64::from(rva);
        frame.handler_data = handler_info.checked_add(4).ok_or(Error::BadImage)?;
        frame.flags = EXCEPTION_DISPATCH_HANDLER | EXCEPTION_UNWIND_HANDLER;
    }

    let mut extra = 0;
    loop {
        let opcode = *codes.get(cursor).ok_or(Error::BadImage)?;
        let len = opcode_len(opcode);
        let bytes = codes.get(cursor..cursor + len).ok_or(Error::BadImage)?;
        cursor += len;
        if skip != 0 {
            skip -= 1;
            continue;
        }
        if opcode == 0xe6 {
            extra += 2;
            if extra > 30 {
                return Err(Error::BadImage);
            }
            continue;
        }
        let mut advance = 0;
        let mut save = None;
        let second = usize::from(bytes.get(1).copied().unwrap_or(0));
        let off = (second & 63) as u64 * 8;
        match opcode {
            0x00..=0x1f => advance = u64::from(opcode) * 16,
            0x20..=0x3f => {
                save = Some((Register::Integer, 19, 2, 0));
                advance = u64::from(opcode & 31) * 8;
            }
            0x40..=0x7f => save = Some((Register::Integer, 29, 2, u64::from(opcode & 63) * 8)),
            0x80..=0xbf => {
                save = Some((Register::Integer, 29, 2, 0));
                advance = (u64::from(opcode & 63) + 1) * 8;
            }
            0xc0..=0xc7 => advance = (u64::from(opcode & 7) * 256 + second as u64) * 16,
            0xc8..=0xcf => {
                let reg = 19 + usize::from(opcode & 3) * 4 + (second >> 6);
                if opcode >= 0xcc {
                    advance = off + 8;
                }
                save = Some((
                    Register::Integer,
                    reg,
                    2,
                    if advance == 0 { off } else { 0 },
                ));
            }
            0xd0..=0xd3 => {
                let reg = 19 + usize::from(opcode & 3) * 4 + (second >> 6);
                save = Some((Register::Integer, reg, 1, off));
            }
            0xd4..=0xd5 => {
                let reg = 19 + usize::from(opcode & 1) * 8 + (second >> 5);
                save = Some((Register::Integer, reg, 1, 0));
                advance = ((second & 31) as u64 + 1) * 8;
            }
            0xd6..=0xd7 => {
                let reg = 19 + (usize::from(opcode & 1) * 4 + (second >> 6)) * 2;
                let base = regs.sp.checked_add(off).ok_or(Error::BadStack)?;
                restore(regs, stack, Register::Integer, reg, 1, base)?;
                regs.x[30] = stack.u64(base.checked_add(8).ok_or(Error::BadStack)?)?;
            }
            0xd8..=0xdd => {
                let reg = 8 + usize::from(opcode & 1) * 4 + (second >> 6);
                if matches!(opcode, 0xda | 0xdb) {
                    advance = off + 8;
                }
                let n = if opcode < 0xdc { 2 } else { 1 };
                save = Some((Register::Double, reg, n, if advance == 0 { off } else { 0 }));
            }
            0xde => {
                save = Some((Register::Double, 8 + (second >> 5), 1, 0));
                advance = ((second & 31) as u64 + 1) * 8;
            }
            0xe0 => advance = u64::from(u32::from_be_bytes([0, bytes[1], bytes[2], bytes[3]])) * 16,
            0xe1 => regs.sp = regs.x[29],
            0xe2 => {
                regs.sp = regs.x[29]
                    .checked_sub(second as u64 * 8)
                    .ok_or(Error::BadStack)?
            }
            0xe3 | 0xe5 | 0xfc => {}
            0xe4 if extra == 0 => return Ok(()),
            0xe4 => return Err(Error::BadImage),
            0xe7 if second & 0x80 == 0 => {
                let kind = match bytes[2] >> 6 {
                    0 => Register::Integer,
                    1 => Register::Double,
                    2 => Register::Vector,
                    _ => return Err(Error::Unsupported),
                };
                let n = if second & 0x40 == 0 { 1 } else { 2 };
                let preindexed = second & 0x20 != 0;
                let scale = if n == 2 || preindexed || matches!(kind, Register::Vector) {
                    16
                } else {
                    8
                };
                let offset = u64::from(bytes[2] & 63) * scale;
                if preindexed {
                    advance = offset + scale;
                }
                save = Some((kind, second & 31, n, if preindexed { 0 } else { offset }));
            }
            _ => return Err(Error::Unsupported),
        }
        if extra > 0 && !matches!(opcode, 0x20..=0x3f | 0xc8..=0xcf | 0xd8..=0xdb | 0xe7) {
            return Err(Error::BadImage);
        }
        if let Some((kind, index, n, offset)) = save {
            if extra != 0 && n != 2 {
                return Err(Error::BadImage);
            }
            let address = regs.sp.checked_add(offset).ok_or(Error::BadStack)?;
            restore(regs, stack, kind, index, n + extra, address)?;
            extra = 0;
        }
        regs.sp = regs.sp.checked_add(advance).ok_or(Error::BadStack)?;
    }
}
