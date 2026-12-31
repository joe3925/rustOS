use crate::{Error, Image, Stack};
use user_types::exception::{UnwindFrame, Vector128, X64Registers};

const UNW_FLAG_EHANDLER: u8 = 1;
const UNW_FLAG_UHANDLER: u8 = 2;
const UNW_FLAG_CHAININFO: u8 = 4;

const UWOP_PUSH_NONVOL: u8 = 0;
const UWOP_ALLOC_LARGE: u8 = 1;
const UWOP_ALLOC_SMALL: u8 = 2;
const UWOP_SET_FPREG: u8 = 3;
const UWOP_SAVE_NONVOL: u8 = 4;
const UWOP_SAVE_NONVOL_FAR: u8 = 5;
const UWOP_SAVE_XMM128: u8 = 8;
const UWOP_SAVE_XMM128_FAR: u8 = 9;
const UWOP_PUSH_MACHFRAME: u8 = 10;

struct RuntimeFunction {
    begin: u64,
    end: u64,
    info: u64,
}

fn runtime_function(image: &Image, address: u64) -> Result<RuntimeFunction, Error> {
    let data = image.bytes::<12>(address)?;
    let [begin, end, info] = data.as_chunks::<4>().0 else {
        return Err(Error::BadImage);
    };
    let resolve = |bytes| {
        let rva = u64::from(u32::from_le_bytes(bytes));
        image.base.checked_add(rva).ok_or(Error::BadImage)
    };
    let function = RuntimeFunction {
        begin: resolve(*begin)?,
        end: resolve(*end)?,
        info: resolve(*info)?,
    };
    if function.begin >= function.end
        || function.end > image.end
        || function.info == image.base
        || function.info >= image.end
        || function.info & 3 != 0
    {
        return Err(Error::BadImage);
    }
    Ok(function)
}

fn register(context: &mut X64Registers, number: u8) -> Result<&mut u64, Error> {
    match number {
        3 => Ok(&mut context.rbx),
        5 => Ok(&mut context.rbp),
        6 => Ok(&mut context.rsi),
        7 => Ok(&mut context.rdi),
        12 => Ok(&mut context.r12),
        13 => Ok(&mut context.r13),
        14 => Ok(&mut context.r14),
        15 => Ok(&mut context.r15),
        _ => Err(Error::BadImage),
    }
}

fn pop_return(context: &mut X64Registers, stack: &Stack, extra: u16) -> Result<(), Error> {
    context.rip = stack.u64(context.rsp)?;
    context.rsp = context
        .rsp
        .checked_add(8 + u64::from(extra))
        .ok_or(Error::BadStack)?;
    Ok(())
}

pub(super) fn unwind(
    context: &mut X64Registers,
    image: &Image,
    stack: &Stack,
    frame: &mut UnwindFrame,
    return_address: &mut u32,
) -> Result<(), Error> {
    if !image.len.is_multiple_of(12) {
        return Err(Error::BadImage);
    }
    let mut low = 0;
    let mut high = image.len / 12;
    let mut function = loop {
        if low == high {
            frame.leaf = 1;
            return pop_return(context, stack, 0);
        }
        let mid = low + (high - low) / 2;
        let function = runtime_function(image, image.pdata + (mid * 12) as u64)?;
        if frame.control_pc < function.begin {
            high = mid;
        } else if frame.control_pc >= function.end {
            low = mid + 1;
        } else {
            break function;
        }
    };

    let mut codes = [0u8; 510];
    let mut frame_spec = 0;
    let mut in_prolog = false;
    let mut in_epilog = false;
    let mut base = Some(context.rsp);
    for depth in 0..32 {
        let [version_flags, prolog, count, fp] = image.bytes::<4>(function.info)?;
        let flags = version_flags >> 3;
        let chained = flags & UNW_FLAG_CHAININFO != 0;
        let fp_reg = fp & 15;
        if version_flags & 7 != 1 {
            return Err(Error::Unsupported);
        }
        if flags > UNW_FLAG_CHAININFO
            || (fp_reg == 0 && fp != 0)
            || u64::from(prolog) > function.end - function.begin
        {
            return Err(Error::BadImage);
        }
        let executed = if depth == 0 {
            let offset = frame.control_pc - function.begin;
            in_prolog = offset < u64::from(prolog);
            in_epilog = !in_prolog
                && context.rip == frame.control_pc
                && epilog(context, image, stack, &function, fp_reg)?;
            frame_spec = fp;
            if fp_reg != 0 {
                base = register(context, fp_reg)?.checked_sub(u64::from(fp >> 4) * 16);
            }
            offset
        } else {
            if fp != frame_spec {
                return Err(Error::BadImage);
            }
            u64::MAX
        };

        let code_bytes = usize::from(count) * 2;
        let data = function.info.checked_add(4).ok_or(Error::BadImage)?;
        let tail = data
            .checked_add(code_bytes.next_multiple_of(4) as u64)
            .ok_or(Error::BadImage)?;
        if tail > image.end {
            return Err(Error::BadImage);
        }
        if code_bytes > 0 {
            image.read(data, &mut codes[..code_bytes])?;
        }
        let mut previous = prolog;
        let mut frame_set = false;
        let mut slots = codes[..code_bytes].chunks_exact(2);
        while let Some(code) = slots.next() {
            let offset = code[0];
            let operation = code[1] & 15;
            let operand = code[1] >> 4;
            if offset > previous {
                return Err(Error::BadImage);
            }
            previous = offset;
            let apply = !in_epilog && u64::from(offset) <= executed;
            let mut word = || {
                let slot = slots.next().ok_or(Error::BadImage)?;
                Ok::<_, Error>(u64::from(u16::from_le_bytes([slot[0], slot[1]])))
            };
            match operation {
                UWOP_PUSH_NONVOL => {
                    let sp = context.rsp;
                    let dest = register(context, operand)?;
                    if apply {
                        *dest = stack.u64(sp)?;
                        context.rsp = sp.checked_add(8).ok_or(Error::BadStack)?;
                    }
                }
                UWOP_ALLOC_LARGE | UWOP_ALLOC_SMALL => {
                    let size = match (operation, operand) {
                        (UWOP_ALLOC_SMALL, _) => (u64::from(operand) + 1) * 8,
                        (_, 0) => word()? * 8,
                        (_, 1) => word()? | (word()? << 16),
                        _ => return Err(Error::BadImage),
                    };
                    if size == 0 || size & 7 != 0 {
                        return Err(Error::BadImage);
                    }
                    if apply {
                        context.rsp = context.rsp.checked_add(size).ok_or(Error::BadStack)?;
                    }
                }
                UWOP_SET_FPREG => {
                    if fp_reg == 0 || operand != 0 || frame_set {
                        return Err(Error::BadImage);
                    }
                    frame_set = true;
                    if apply {
                        context.rsp = base.ok_or(Error::BadStack)?;
                    } else {
                        base = Some(context.rsp);
                    }
                }
                UWOP_SAVE_NONVOL | UWOP_SAVE_NONVOL_FAR | UWOP_SAVE_XMM128
                | UWOP_SAVE_XMM128_FAR => {
                    let vector = matches!(operation, UWOP_SAVE_XMM128 | UWOP_SAVE_XMM128_FAR);
                    let scale = if vector { 16 } else { 8 };
                    let disp = if matches!(operation, UWOP_SAVE_NONVOL_FAR | UWOP_SAVE_XMM128_FAR) {
                        word()? | (word()? << 16)
                    } else {
                        word()? * scale
                    };
                    if !disp.is_multiple_of(scale) {
                        return Err(Error::BadImage);
                    }
                    if vector {
                        if operand < 6 {
                            return Err(Error::BadImage);
                        }
                    } else {
                        register(context, operand)?;
                    }
                    if !apply {
                        continue;
                    }
                    let address = base
                        .and_then(|b| b.checked_add(disp))
                        .ok_or(Error::BadStack)?;
                    let low = stack.u64(address)?;
                    if vector {
                        let high = stack.u64(address.checked_add(8).ok_or(Error::BadStack)?)?;
                        context.fp.xmm[usize::from(operand)] = Vector128 { low, high };
                    } else {
                        *register(context, operand)? = low;
                    }
                }
                UWOP_PUSH_MACHFRAME => {
                    if operand > 1 || slots.len() != 0 || chained {
                        return Err(Error::BadImage);
                    }
                    if apply {
                        let sp = context
                            .rsp
                            .checked_add(8 * u64::from(operand))
                            .ok_or(Error::BadStack)?;
                        if sp.checked_add(40).is_none_or(|end| end > stack.high) {
                            return Err(Error::BadStack);
                        }
                        context.rip = stack.u64(sp)?;
                        context.rflags = stack.u64(sp + 16)?;
                        context.rsp = stack.u64(sp + 24)?;
                        *return_address = 0;
                        return Ok(());
                    }
                }
                _ => return Err(Error::Unsupported),
            }
        }
        if chained {
            function = runtime_function(image, tail)?;
            continue;
        }
        if fp_reg != 0 && !frame_set {
            return Err(Error::BadImage);
        }
        if !in_epilog {
            frame.establisher_frame = base.ok_or(Error::BadStack)?;
        }
        if flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) != 0 {
            let rva = image.u32(tail)?;
            let handler = image
                .base
                .checked_add(u64::from(rva))
                .ok_or(Error::BadImage)?;
            if rva == 0 || handler >= image.end {
                return Err(Error::BadImage);
            }
            if !in_prolog && !in_epilog {
                frame.flags = u32::from(flags);
                frame.handler = handler;
                frame.handler_data = tail + 4;
            }
        }
        if in_epilog {
            return Ok(());
        }
        return pop_return(context, stack, 0);
    }
    Err(Error::BadImage)
}

fn epilog(
    context: &mut X64Registers,
    image: &Image,
    stack: &Stack,
    function: &RuntimeFunction,
    frame_reg: u8,
) -> Result<bool, Error> {
    let mut buffer = [0u8; 32];
    let count = (function.end - context.rip).min(buffer.len() as u64) as usize;
    image.read(context.rip, &mut buffer[..count])?;
    let mut code = &buffer[..count];
    let mut rsp = Some(context.rsp);

    match code {
        [0x48, 0x83, 0xc4, immediate, rest @ ..] => {
            rsp = context.rsp.checked_add_signed(*immediate as i8 as i64);
            code = rest;
        }
        [0x48, 0x81, 0xc4, a, b, c, d, rest @ ..] => {
            let offset = i32::from_le_bytes([*a, *b, *c, *d]);
            rsp = context.rsp.checked_add_signed(i64::from(offset));
            code = rest;
        }
        [rex @ (0x48 | 0x49), 0x8d, modrm, rest @ ..] if frame_reg != 0 && modrm & 0x38 == 0x20 => {
            let mode = modrm >> 6;
            let mut base = modrm & 7;
            code = rest;
            if base == 4 {
                let Some((&sib, rest)) = code.split_first() else {
                    return Ok(false);
                };
                if sib & 0x38 != 0x20 {
                    return Ok(false);
                }
                base = sib & 7;
                code = rest;
            }
            if base | ((rex & 1) << 3) != frame_reg {
                return Ok(false);
            }
            let immediate = match (mode, code) {
                (0, _) if base != 5 => 0,
                (1, [byte, rest @ ..]) => {
                    code = rest;
                    *byte as i8 as i64
                }
                (2, [a, b, c, d, rest @ ..]) => {
                    code = rest;
                    i64::from(i32::from_le_bytes([*a, *b, *c, *d]))
                }
                _ => return Ok(false),
            };
            rsp = register(context, frame_reg)?.checked_add_signed(immediate);
        }
        _ => {}
    }

    let mut popped = [0; 8];
    let mut len = 0;
    loop {
        let number = match code {
            [opcode @ 0x58..=0x5f, rest @ ..] => {
                code = rest;
                opcode & 7
            }
            [rex @ 0x40..=0x4f, opcode @ 0x58..=0x5f, rest @ ..] => {
                code = rest;
                (opcode & 7) | ((rex & 1) << 3)
            }
            _ => break,
        };
        if len == popped.len() || register(context, number).is_err() {
            return Ok(false);
        }
        popped[len] = number;
        len += 1;
    }

    let extra = match code {
        [0xc3, ..] | [0xf3, 0xc3, ..] => 0,
        [0xc2, a, b, ..] => u16::from_le_bytes([*a, *b]),
        [0xeb, _, ..] | [0xe9, _, _, _, _, ..] => {
            let (length, offset) = if code[0] == 0xeb {
                (2, code[1] as i8 as i64)
            } else {
                let imm = i32::from_le_bytes([code[1], code[2], code[3], code[4]]);
                (5, i64::from(imm))
            };
            let next = context.rip + (count - code.len() + length) as u64;
            let target = next.checked_add_signed(offset).ok_or(Error::BadImage)?;
            if (function.begin..function.end).contains(&target) {
                return Ok(false);
            }
            0
        }
        [0x48..=0x4f, 0xff, 0xe0..=0xe7, ..] => 0,
        [0xff, modrm, rest @ ..] | [0x40..=0x4f, 0xff, modrm, rest @ ..]
            if modrm & 0xf8 == 0x20 =>
        {
            match modrm & 7 {
                4 if rest.is_empty() || (rest[0] & 7 == 5 && rest.len() < 5) => return Ok(false),
                5 if rest.len() < 4 => return Ok(false),
                _ => {}
            }
            0
        }
        _ => return Ok(false),
    };
    let mut sp = rsp.ok_or(Error::BadStack)?;
    if sp < context.rsp {
        return Err(Error::BadStack);
    }
    for &number in &popped[..len] {
        *register(context, number)? = stack.u64(sp)?;
        sp = sp.checked_add(8).ok_or(Error::BadStack)?;
    }
    context.rsp = sp;
    pop_return(context, stack, extra)?;
    Ok(true)
}
