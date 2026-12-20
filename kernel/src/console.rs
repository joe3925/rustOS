use core::fmt;
use core::convert::Infallible;
use core::fmt::{Arguments, Write};
use core::str::from_utf8;
use alloc::sync::Weak;
use alloc::vec::Vec;
use kernel_types::device::DevNode;
use kernel_types::arch::{PhysAddr, VirtAddr};
use kernel_types::memory::{KernelMapping, PhysicalMappingCache};
use crate::memory::paging::address_space::kernel_address_space_root;
use crate::memory::paging::layout::{align_up_to_base_page, base_page_size, kernel_space_base};
use crate::memory::paging::mmio::map_physical_pages;
use kernel_types::protocol::display::DisplayMode;
use crate::platform::{ActivePlatform, ConsolePlatform, resolve_mapping_in_root};
use crate::util::take_framebuffer;
use embedded_graphics::Drawable;
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::mono_font::iso_8859_5::FONT_9X18;
use embedded_graphics::pixelcolor::Rgb888;
use embedded_graphics::prelude::{DrawTarget, OriginDimensions, Pixel, Point, RgbColor, Size};
use embedded_graphics::text::{Baseline, Text, TextStyle, TextStyleBuilder};
use kernel_abi::{FrameBuffer, PixelFormat};
use spin::mutex::SpinMutex;

const FRAMEBUFFER_CONSOLE: bool = true;
const FONT_HEIGHT: usize = 18;
const FONT_WIDTH: usize = 9;
const TAB_SPACES: usize = 4;

const PRINT_SLOT_SIZE: usize = 1024;
const PRINT_SLOT_PAYLOAD: usize = PRINT_SLOT_SIZE - 1;

pub(crate) struct Cursor {
    pub x: usize,
    pub y: usize,
}

struct ConsoleWriter<'a> {
    console: &'a mut Option<Console>,
}

impl fmt::Write for ConsoleWriter<'_> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        ActivePlatform::serial_write_bytes(value.as_bytes());
        if FRAMEBUFFER_CONSOLE {
            if let Some(console) = self.console.as_mut() {
                console.push_bytes(value.as_bytes());
            }
        }
        Ok(())
    }
}

pub struct Screen {
    _mapping: Option<KernelMapping>,
    pub(crate) physical: u64,
    pub(crate) cache: Option<PhysicalMappingCache>,
    pub buffer_start: &'static mut [u8],
    pub width: usize,
    pub height: usize,
    pub total_size: usize,
    pub bytes_per_pixel: usize,
    pub pixel_format: PixelFormat,

    pub(crate) stride: usize,

    red_offset: usize,
    green_offset: usize,
    blue_offset: usize,
    is_greyscale: bool,
}

impl Screen {
    #[cfg_attr(irq_check, irq::forbidden)]
    pub fn clear_framebuffer() {
        let mut console = CONSOLE.lock();
        if console.is_none() {
            *console = Console::new();
        }
        if let Some(console) = console.as_mut() {
            console.screen.buffer_start.fill(0);
        }
    }

    pub fn new() -> Option<Self> {
        let mut fb = take_framebuffer()?;
        let info = fb.info();

        let mut red_offset = 0usize;
        let mut green_offset = 0usize;
        let mut blue_offset = 0usize;
        let mut is_greyscale = false;

        match info.pixel_format {
            PixelFormat::Rgb => {
                red_offset = 0;
                green_offset = 1;
                blue_offset = 2;
            }
            PixelFormat::Bgr => {
                blue_offset = 0;
                green_offset = 1;
                red_offset = 2;
            }
            PixelFormat::U8 => {
                is_greyscale = true;
            }
            PixelFormat::Unknown {
                red_position,
                green_position,
                blue_position,
            } => {
                red_offset = red_position as usize;
                green_offset = green_position as usize;
                blue_offset = blue_position as usize;
            }
        }

        let width = info.width as usize;
        let height = info.height as usize;
        let stride = info.stride as usize;
        let bpp = info.bytes_per_pixel as usize;

        let size = info.byte_len as u64;
        if size == 0 || width < FONT_WIDTH || height < FONT_HEIGHT || width > stride
            || bpp == 0 || stride.checked_mul(bpp)?.checked_mul(height)? > info.byte_len {
            return None;
        }
        let root = kernel_address_space_root();
        let start = VirtAddr::new(fb.buffer_start());
        let mapping = resolve_mapping_in_root(root, start)?;
        let physical = mapping.phys_addr.as_u64();
        let page = base_page_size();
        let offset = physical % page;
        let span = align_up_to_base_page(size.checked_add(offset)?)?;
        let base = physical - offset;
        let first = start.as_u64().checked_sub(offset)?;
        base.checked_add(span)?;
        first.checked_add(span)?;
        for index in (0..span).step_by(page as usize) {
            let entry = resolve_mapping_in_root(root, VirtAddr::new(first + index))?;
            if entry.phys_addr.as_u64() != base + index || entry.cache != mapping.cache {
                return None;
            }
        }
        let owned = if start < kernel_space_base() {
            let alias = map_physical_pages(PhysAddr::new(base), span, mapping.cache?).ok()?;
            fb = unsafe { FrameBuffer::new(alias.address().as_u64() + offset, info) };
            Some(alias)
        } else {
            None
        };
        let buffer_start = unsafe { fb.into_buffer_mut() };
        buffer_start.fill(0);

        Some(Self {
            _mapping: owned,
            physical,
            cache: mapping.cache,
            width,
            height,
            stride,
            bytes_per_pixel: bpp,
            total_size: info.byte_len as usize,
            pixel_format: info.pixel_format,
            buffer_start,
            red_offset,
            green_offset,
            blue_offset,
            is_greyscale,
        })
    }

    #[inline(always)]
    fn pixel_index_unchecked(&self, x: usize, y: usize) -> usize {
        (y * self.stride + x) * self.bytes_per_pixel
    }

    #[inline(always)]
    fn write_pixel_unchecked(&mut self, x: usize, y: usize, r: u8, g: u8, b: u8) {
        let idx = self.pixel_index_unchecked(x, y);
        let buf = &mut self.buffer_start;

        if self.is_greyscale {
            let v = ((r as u16 + g as u16 + b as u16) / 3) as u8;
            if idx < buf.len() {
                buf[idx] = v;
            }
            return;
        }

        if idx + self.bytes_per_pixel > buf.len() {
            return;
        }

        if self.bytes_per_pixel >= 3 {
            let ro = idx + self.red_offset;
            let go = idx + self.green_offset;
            let bo = idx + self.blue_offset;

            if ro < buf.len() {
                buf[ro] = r;
            }
            if go < buf.len() {
                buf[go] = g;
            }
            if bo < buf.len() {
                buf[bo] = b;
            }
        } else if self.bytes_per_pixel == 2 {
            buf[idx] = r;
            if idx + 1 < buf.len() {
                buf[idx + 1] = g;
            }
        } else if self.bytes_per_pixel == 1 {
            buf[idx] = r;
        }
    }

    #[inline(always)]
    pub fn set(&mut self, x: usize, y: usize, r: u8, g: u8, b: u8) {
        if x >= self.width || y >= self.height {
            return;
        }

        self.write_pixel_unchecked(x, y, r, g, b);
    }

    pub fn clear_all(&mut self) {
        self.buffer_start.fill(0);
    }

    pub fn clear_cell(&mut self, start_x: usize, start_y: usize) {
        if start_x >= self.width || start_y >= self.height {
            return;
        }

        let end_x = (start_x + FONT_WIDTH).min(self.width);
        let end_y = (start_y + FONT_HEIGHT).min(self.height);

        let line_bytes = self.stride * self.bytes_per_pixel;

        for y in start_y..end_y {
            let row_start = y * line_bytes;
            let px_start = row_start + start_x * self.bytes_per_pixel;
            let px_end = row_start + end_x * self.bytes_per_pixel;

            if px_start < self.buffer_start.len() {
                let end = px_end.min(self.buffer_start.len());
                self.buffer_start[px_start..end].fill(0);
            }
        }
    }

    pub fn scroll_up_pixels(&mut self, px_rows: usize) {
        if px_rows == 0 {
            return;
        }

        let line_bytes = self.stride * self.bytes_per_pixel;
        let scroll_bytes = px_rows.saturating_mul(line_bytes);
        let total_bytes = self.buffer_start.len();

        if scroll_bytes >= total_bytes {
            self.buffer_start.fill(0);
            return;
        }

        self.buffer_start.copy_within(scroll_bytes..total_bytes, 0);
        self.buffer_start[total_bytes - scroll_bytes..].fill(0);
    }
}

impl OriginDimensions for Screen {
    fn size(&self) -> Size {
        Size::new(self.width as u32, self.height as u32)
    }
}

impl DrawTarget for Screen {
    type Color = Rgb888;
    type Error = Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        for Pixel(coord, color) in pixels {
            if coord.x < 0 || coord.y < 0 {
                continue;
            }

            let x = coord.x as usize;
            let y = coord.y as usize;

            if x >= self.width || y >= self.height {
                continue;
            }

            self.write_pixel_unchecked(x, y, color.r(), color.g(), color.b());
        }

        Ok(())
    }
}

pub struct Console {
    pub screen: Screen,
    pub cursor_pose: Cursor,

    style: MonoTextStyle<'static, Rgb888>,
    text_style: TextStyle,

    pending: [u8; PRINT_SLOT_SIZE],
    pending_len: usize,
}

impl Console {
    pub fn new() -> Option<Self> {
        let screen = Screen::new()?;

        let style = MonoTextStyle::new(&FONT_9X18, Rgb888::new(52, 100, 235));
        let text_style = TextStyleBuilder::new().baseline(Baseline::Top).build();

        Some(Self {
            screen,
            cursor_pose: Cursor { x: 0, y: 0 },
            style,
            text_style,
            pending: [0; PRINT_SLOT_SIZE],
            pending_len: 0,
        })
    }

    #[inline(always)]
    fn newline(&mut self) {
        self.cursor_pose.x = 0;
        self.cursor_pose.y = self.cursor_pose.y.saturating_add(FONT_HEIGHT);

        if self.cursor_pose.y + FONT_HEIGHT > self.screen.height {
            self.screen.scroll_up_pixels(FONT_HEIGHT);
            self.cursor_pose.y = self.screen.height.saturating_sub(FONT_HEIGHT);
        }
    }

    #[inline(always)]
    fn carriage_return(&mut self) {
        self.cursor_pose.x = 0;
    }

    #[inline(always)]
    fn backspace(&mut self) {
        if self.cursor_pose.x >= FONT_WIDTH {
            self.cursor_pose.x -= FONT_WIDTH;
            self.screen
                .clear_cell(self.cursor_pose.x, self.cursor_pose.y);
        }
    }

    #[inline(always)]
    fn tab(&mut self) {
        let col = self.cursor_pose.x / FONT_WIDTH;
        let next = ((col / TAB_SPACES) + 1) * TAB_SPACES;
        let spaces = next.saturating_sub(col).max(1).min(TAB_SPACES);

        let mut i = 0;
        while i < spaces {
            self.pending_push(b' ');
            i += 1;
        }
    }

    #[inline(always)]
    fn pending_push(&mut self, b: u8) {
        if self.pending_len == PRINT_SLOT_PAYLOAD {
            self.flush_pending();
        }

        self.pending[self.pending_len] = b;
        self.pending_len += 1;
        self.pending[self.pending_len] = 0;
    }

    fn push_printable_byte(&mut self, b: u8) {
        self.pending_push(b);

        let max_cols = self.screen.width / FONT_WIDTH;
        let col = self.cursor_pose.x / FONT_WIDTH;
        let avail = max_cols.saturating_sub(col);

        if avail == 0 {
            self.flush_pending();
            self.newline();
        } else if self.pending_len >= avail {
            self.flush_pending();
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            match b {
                b'\n' => {
                    self.flush_pending();
                    self.newline();
                }
                b'\r' => {
                    self.flush_pending();
                    self.carriage_return();
                }
                b'\x08' => {
                    self.flush_pending();
                    self.backspace();
                }
                b'\t' => {
                    self.flush_pending();
                    self.tab();
                    self.flush_pending();
                }
                0x20..=0x7E => {
                    self.push_printable_byte(b);
                }
                _ => {
                    self.push_printable_byte(b'?');
                }
            }
        }
    }

    fn flush_pending(&mut self) {
        if self.pending_len == 0 {
            return;
        }

        let max_cols = self.screen.width / FONT_WIDTH;
        if max_cols == 0 {
            self.pending_len = 0;
            self.pending[0] = 0;
            return;
        }

        while self.pending_len != 0 {
            let col = self.cursor_pose.x / FONT_WIDTH;
            let avail = max_cols.saturating_sub(col);

            if avail == 0 {
                self.newline();
                continue;
            }

            let take = self.pending_len.min(avail);
            let chunk = &self.pending[..take];

            let s = from_utf8(chunk).unwrap_or("?");

            let p = Point::new(self.cursor_pose.x as i32, self.cursor_pose.y as i32);
            let _ = Text::with_text_style(s, p, self.style, self.text_style).draw(&mut self.screen);

            self.cursor_pose.x = self.cursor_pose.x.saturating_add(take * FONT_WIDTH);

            self.pending.copy_within(take..self.pending_len, 0);
            self.pending_len -= take;
            self.pending[self.pending_len] = 0;

            if self.cursor_pose.x + FONT_WIDTH > self.screen.width {
                self.newline();
            }
        }
    }
}

impl fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_bytes(s.as_bytes());
        Ok(())
    }
}

pub static CONSOLE: SpinMutex<Option<Console>> = SpinMutex::new(None);
pub(crate) struct FirmwareDisplay {
    pub info: Option<(u64, DisplayMode)>,
    pub cache: Option<PhysicalMappingCache>,
    pub adapters: Vec<Weak<DevNode>>,
    pub region: Option<u64>,
    pub retired: bool,
}

pub(crate) static FIRMWARE_DISPLAY: SpinMutex<FirmwareDisplay> = SpinMutex::new(FirmwareDisplay {
    info: None, cache: None, adapters: Vec::new(), region: None, retired: false,
});

#[derive(Clone, Copy)]
pub(crate) enum OutputKind {
    Console,
    Serial,
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{
        $crate::console::_print(core::format_args!($($arg)*))
    }};
}

#[macro_export]
macro_rules! println {
    () => {
        $crate::print!("\n")
    };
    ($($arg:tt)*) => {
        $crate::print!("{}\n", core::format_args!($($arg)*))
    };
}

macro_rules! panic_println {
    (serial_only, $($arg:tt)*) => {{
        unsafe {
            $crate::console::_panic_print(
                core::format_args!("{}\n", core::format_args!($($arg)*)),
                false,
            )
        }
    }};
    ($($arg:tt)*) => {{
        unsafe {
            $crate::console::_panic_print(
                core::format_args!("{}\n", core::format_args!($($arg)*)),
                true,
            )
        }
    }};
}

pub(crate) use panic_println;

#[cfg_attr(irq_check, irq::forbidden)]
pub(crate) fn write_output(bytes: &[u8], kind: OutputKind) {
    let mut console = CONSOLE.lock();
    match kind {
        OutputKind::Serial | OutputKind::Console => ActivePlatform::serial_write_bytes(bytes),
    }
    if FRAMEBUFFER_CONSOLE && matches!(kind, OutputKind::Console) {
        if let Some(console) = console.as_mut() {
            console.push_bytes(bytes);
            console.flush_pending();
        }
    }
}

#[cfg_attr(irq_check, irq::forbidden)]
pub(crate) fn write_metadata_bytes(bytes: &[u8]) -> bool {
    let _console = CONSOLE.lock();
    ActivePlatform::serial_write_metadata_bytes(bytes)
}

#[cfg_attr(irq_check, irq::forbidden)]
pub(crate) fn _print(args: Arguments) {
    let mut console = CONSOLE.lock();
    let _ = ConsoleWriter { console: &mut console }.write_fmt(args);
    if let Some(console) = console.as_mut() {
        console.flush_pending();
    }
}

#[cfg_attr(irq_check, irq::forbidden)]
pub(crate) fn _print_atomic(message: &str) {
    write_output(message.as_bytes(), OutputKind::Console);
}

pub(crate) unsafe fn _panic_print(args: Arguments, framebuffer: bool) {
    let mut unavailable = None;
    let mut guard = if framebuffer { CONSOLE.try_lock() } else { None };
    let console = guard.as_deref_mut().unwrap_or(&mut unavailable);
    if let Some(console) = console.as_mut() {
        console.pending_len = 0;
        console.cursor_pose.x = console.cursor_pose.x.min(console.screen.width.saturating_sub(FONT_WIDTH));
        console.cursor_pose.y = console.cursor_pose.y.min(console.screen.height.saturating_sub(FONT_HEIGHT));
    }
    let _ = ConsoleWriter { console }.write_fmt(args);
    if let Some(console) = console.as_mut() {
        console.flush_pending();
    }
}
