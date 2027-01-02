use crate::error::{DriverErrorKind, KernelError, error};
use crate::memory::{KernelMapping, PhysAddr, base_page_size, map_physical_pages};
use crate::pnp::{get_boot_framebuffer, release_boot_framebuffer, withdraw_boot_framebuffer};
use crate::protocol::display::{
    Allocation, BootFramebufferInfo, DisplayAdapterProtocol, DisplayInfo, GraphicsMemoryProtocol,
};
use crate::runtime::{monotonic_ns, timeout};
use crate::shared_memory::SharedMemory;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::poll_fn;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};
use core::task::{Poll, Waker};
use core::time::Duration;
use spin::Mutex;
use user_types::device::display::{
    AllocateImages, BILINEAR, CURSOR_ENABLED, CURSOR_PLANE, CURSOR_SHAPE, CursorUpdate, DISABLE,
    DISPLAY_VERSION, DamageRect, DisplayCaps, DisplayCommit, FENCE_FAILED, FIFO, FORMAT_ARGB,
    FORMAT_BGR, FORMAT_U8, FencePoint, HEADLESS, IMMEDIATE, IOCTL_DISPLAY_ALLOCATE,
    IOCTL_DISPLAY_CAPS, IOCTL_DISPLAY_CAPTURE, IOCTL_DISPLAY_CLEAR, IOCTL_DISPLAY_COMMIT,
    IOCTL_DISPLAY_CONNECT, IOCTL_DISPLAY_CURSOR, IOCTL_DISPLAY_PRESENT, IOCTL_DISPLAY_RAW,
    IOCTL_DISPLAY_SIGNAL, ImageDesc, LayerState, MAX_DAMAGE, MAX_LAYERS, MAX_SLOTS, MONITOR_ACTIVE,
    MONITOR_CONNECTED, ModeTiming, PRODUCER_FENCE, Present, RAW_SCANOUT, REFLECT_X, REFLECT_Y,
    RELEASE_FENCE, SOFTWARE_CLOCK, SOFTWARE_LAYERS, TARGET_TIME, TEST_ONLY, TIMELINE_FENCES,
    TRANSFER, WRITEBACK,
};

pub struct SoftwareDisplay {
    state: Mutex<Output>,
}

struct Output {
    info: DisplayInfo,
    firmware: Option<BootFramebufferInfo>,
    mapping: Option<KernelMapping>,
    raw: Option<u64>,
    raw_active: bool,
    lease: Option<Images>,
    snapshot: Option<SharedMemory>,
    primary: Vec<u32>,
    layers: Vec<LayerState>,
    cursor: CursorUpdate,
    shape: Vec<u32>,
    next: u64,
}

struct Images {
    memory: SharedMemory,
    request: AllocateImages,
    image: ImageDesc,
    sequence: u64,
    producer: u64,
    failed: bool,
    waiters: Vec<Weak<Mutex<Option<Waker>>>>,
}

fn invalid() -> KernelError {
    error(DriverErrorKind::InvalidParameter)
}

fn allocate(bytes: usize, writable: bool) -> Result<SharedMemory, KernelError> {
    let page = base_page_size() as usize;
    let bytes = bytes.checked_add(page - 1).ok_or_else(invalid)? & !(page - 1);
    SharedMemory::allocate(bytes, if writable { bytes } else { 0 })
        .map_err(|_| error(DriverErrorKind::InsufficientResources))
}

fn blend(bg: u32, fg: u32, opacity: u32) -> u32 {
    let a = 255 - ((fg >> 24) * opacity + 127) / 255;
    let c = |shift: u32| {
        let b = (bg >> shift) & 255;
        let f = (fg >> shift) & 255;
        ((b * a + f * opacity + 127) / 255).min(255) << shift
    };
    c(16) | c(8) | c(0)
}

fn mix(a: u32, b: u32, t: u32) -> u32 {
    let pair = |x: u32, y: u32| (((x & 0xff00ff) * (256 - t) + (y & 0xff00ff) * t) >> 8) & 0xff00ff;
    pair(a, b) | (pair(a >> 8, b >> 8) << 8)
}

impl Images {
    fn wake(&mut self) {
        for waiter in self.waiters.drain(..).filter_map(|w| w.upgrade()) {
            if let Some(waker) = waiter.lock().take() {
                waker.wake();
            }
        }
    }

    fn sample(&self, layer: &LayerState, x: u32, y: u32) -> Option<u32> {
        let dx = (x as i64 - layer.x as i64) as u64;
        let dy = (y as i64 - layer.y as i64) as u64;
        if dx >= layer.width as u64 || dy >= layer.height as u64 {
            return None;
        }
        let mut u = (dx << 32) / layer.width as u64;
        let mut v = (dy << 32) / layer.height as u64;
        let max = u32::MAX as u64;
        if layer.transform & REFLECT_X != 0 {
            u = max - u;
        }
        if layer.transform & REFLECT_Y != 0 {
            v = max - v;
        }
        let (u, v) = match layer.transform & 3 {
            1 => (v, max - u),
            2 => (max - u, max - v),
            3 => (max - v, u),
            _ => (u, v),
        };
        let sx = layer.src_x as u64 + ((u * layer.src_width as u64) >> 32);
        let sy = layer.src_y as u64 + ((v * layer.src_height as u64) >> 32);
        let px = (sx >> 16) as usize;
        let py = (sy >> 16) as usize;
        let read = |px: usize, py: usize| {
            let start = layer.slot as usize * self.image.size as usize;
            let offset = start + py * self.image.pitch as usize + px * 4;
            let pixel = unsafe { read_volatile(self.memory.as_ptr().add(offset).cast::<u32>()) };
            if self.request.format == FORMAT_ARGB {
                pixel
            } else {
                pixel | 0xff000000
            }
        };
        let first = read(px, py);
        if layer.transform & BILINEAR == 0 {
            return Some(first);
        }
        let right =
            (px + 1).min(((layer.src_x as u64 + layer.src_width as u64 - 1) >> 16) as usize);
        let below =
            (py + 1).min(((layer.src_y as u64 + layer.src_height as u64 - 1) >> 16) as usize);
        let t = (sx >> 8) as u32 & 255;
        Some(mix(
            mix(first, read(right, py), t),
            mix(read(px, below), read(right, below), t),
            (sy >> 8) as u32 & 255,
        ))
    }
}

impl Output {
    fn mode(&self) -> ModeTiming {
        self.info.modes[self.info.current as usize]
    }

    fn clear(&mut self) {
        if self.raw_active {
            unsafe { withdraw_boot_framebuffer() };
            self.raw = None;
            self.raw_active = false;
        }
        if let Some(mut lease) = self.lease.take() {
            lease.wake();
        }
        self.layers.clear();
        self.cursor = CursorUpdate::default();
        self.shape.clear();
        self.snapshot = None;
        self.primary = Vec::new();
        self.next = 0;
        if let (Some(fw), Some(mapping)) = (self.firmware, &self.mapping) {
            let offset = fw.physical % base_page_size();
            let base = (mapping.address().as_u64() + offset) as *mut u8;
            unsafe { base.write_bytes(0, fw.image.size as usize) };
            fence(Ordering::SeqCst);
        }
    }

    fn flush(&self, rect: DamageRect, target: Option<&SharedMemory>, cursor: bool) {
        let Some(images) = &self.lease else { return };
        let (dst, layout) = if let Some(buffer) = target {
            (buffer.as_ptr(), images.image)
        } else if let (Some(fw), Some(map)) = (self.firmware, &self.mapping) {
            (
                (map.address().as_u64() + fw.physical % base_page_size()) as *mut u8,
                fw.image,
            )
        } else {
            return;
        };
        let width = layout.width as usize;
        let channels = layout.channels();
        let shape = &self.cursor;
        let cx = shape.x as i64 - shape.hot_x as i64;
        let cy = shape.y as i64 - shape.hot_y as i64;
        let show = cursor && shape.flags & CURSOR_ENABLED != 0;
        for y in rect.y..rect.y + rect.height {
            let row = y as usize * layout.pitch as usize;
            let sy = (y as i64 - cy) as u64;
            let intersects = show
                && sy < shape.height as u64
                && (rect.x as i64) < cx + shape.width as i64
                && cx < (rect.x + rect.width) as i64;
            if !intersects && layout.format == FORMAT_BGR && layout.bytes_per_pixel == 4 {
                let start = y as usize * width + rect.x as usize;
                unsafe {
                    self.primary
                        .as_ptr()
                        .add(start)
                        .cast::<u8>()
                        .copy_to_nonoverlapping(
                            dst.add(row + rect.x as usize * 4),
                            rect.width as usize * 4,
                        );
                }
                continue;
            }
            for x in rect.x..rect.x + rect.width {
                let mut color = self.primary[y as usize * width + x as usize];
                let sx = (x as i64 - cx) as u64;
                if intersects && sx < shape.width as u64 {
                    color = blend(
                        color,
                        self.shape[sy as usize * shape.width as usize + sx as usize],
                        255,
                    );
                }
                let offset = row + x as usize * layout.bytes_per_pixel as usize;
                let [b, g, r, _] = color.to_le_bytes();
                if layout.format == FORMAT_U8 {
                    unsafe {
                        write_volatile(
                            dst.add(offset),
                            ((r as u32 * 77 + g as u32 * 150 + b as u32 * 29) >> 8) as u8,
                        )
                    };
                } else {
                    for (channel, value) in channels.into_iter().zip([r, g, b]) {
                        if channel < layout.bytes_per_pixel as u8 {
                            unsafe { write_volatile(dst.add(offset + channel as usize), value) };
                        }
                    }
                }
            }
        }
        fence(Ordering::SeqCst);
    }

    fn cursor_area(&self) -> DamageRect {
        let c = &self.cursor;
        let left = c.x as i64 - c.hot_x as i64;
        let top = c.y as i64 - c.hot_y as i64;
        let right = (left + c.width as i64).min(self.mode().width as i64);
        let bottom = (top + c.height as i64).min(self.mode().height as i64);
        DamageRect {
            x: left.max(0).min(self.mode().width as i64) as u32,
            y: top.max(0).min(self.mode().height as i64) as u32,
            width: (right - left.max(0)).max(0) as u32,
            height: (bottom - top.max(0)).max(0) as u32,
        }
    }
}

impl SoftwareDisplay {
    pub fn new(
        firmware: Option<BootFramebufferInfo>,
        modes: Vec<ModeTiming>,
        connected: bool,
    ) -> Self {
        let flags = CURSOR_PLANE
            | WRITEBACK
            | SOFTWARE_LAYERS
            | TIMELINE_FENCES
            | TARGET_TIME
            | TRANSFER
            | if firmware.is_none() {
                SOFTWARE_CLOCK | HEADLESS
            } else {
                0
            }
            | if connected {
                MONITOR_ACTIVE | MONITOR_CONNECTED
            } else {
                0
            };
        Self {
            state: Mutex::new(Output {
                info: DisplayInfo {
                    flags,
                    generation: 1,
                    current: 0,
                    layers: MAX_LAYERS,
                    modes,
                },
                firmware,
                mapping: None,
                raw: None,
                raw_active: false,
                lease: None,
                snapshot: None,
                primary: Vec::new(),
                layers: Vec::new(),
                cursor: CursorUpdate::default(),
                shape: Vec::new(),
                next: 0,
            }),
        }
    }

    pub fn start(&self) -> Result<(), KernelError> {
        let mut state = self.state.lock();
        if let Some(fw) = state.firmware {
            if !fw.image.valid() || unsafe { get_boot_framebuffer() }.is_none() {
                return Err(invalid());
            }
            let page = base_page_size();
            let offset = fw.physical % page;
            let len = fw
                .image
                .size
                .checked_add(offset + page - 1)
                .ok_or_else(invalid)?
                & !(page - 1);
            let map = map_physical_pages(PhysAddr::new(fw.physical - offset), len, fw.cache)
                .map_err(|_| error(DriverErrorKind::InsufficientResources))?;
            state.raw = unsafe { release_boot_framebuffer() };
            if state.raw.is_some() {
                state.info.flags |= RAW_SCANOUT;
            }
            state.mapping = Some(map);
        }
        Ok(())
    }

    pub fn retire(&self) {
        let mut state = self.state.lock();
        state.info.flags &= !(MONITOR_ACTIVE | MONITOR_CONNECTED);
        state.info.generation += 1;
        state.mapping = None;
        state.clear();
        if state.raw.take().is_some() {
            unsafe { withdraw_boot_framebuffer() };
        }
    }

    pub async fn wait(&self, pid: u64, point: FencePoint) -> Result<(), KernelError> {
        if point.version != DISPLAY_VERSION
            || !matches!(point.fence, PRODUCER_FENCE | RELEASE_FENCE)
            || point.flags != 0
        {
            return Err(invalid());
        }
        let registered = Arc::new(Mutex::new(None));
        let wait = poll_fn(|cx| {
            let mut state = self.state.lock();
            let Some(lease) = state
                .lease
                .as_mut()
                .filter(|l| l.request.writer == pid && l.request.epoch == point.epoch)
            else {
                return Poll::Ready(Err(error(DriverErrorKind::NoSuchDevice)));
            };
            let current = if point.fence == PRODUCER_FENCE {
                lease.producer
            } else {
                lease.sequence
            };
            if current >= point.value {
                return Poll::Ready(Ok(()));
            }
            if lease.failed {
                return Poll::Ready(Err(error(DriverErrorKind::DeviceError)));
            }
            if point.timeout_ns == 0 {
                return Poll::Ready(Err(error(DriverErrorKind::Timeout)));
            }
            let mut waker = registered.lock();
            if waker.is_none() {
                lease.waiters.retain(|w| w.strong_count() > 0);
                if lease.waiters.len() >= 64 {
                    return Poll::Ready(Err(error(DriverErrorKind::InsufficientResources)));
                }
                lease.waiters.push(Arc::downgrade(&registered));
            }
            *waker = Some(cx.waker().clone());
            Poll::Pending
        });
        if point.timeout_ns == u64::MAX {
            wait.await
        } else {
            timeout(Duration::from_nanos(point.timeout_ns), wait)
                .await
                .map_err(error)?
        }
    }

    pub fn control(
        &self,
        code: u32,
        pid: u64,
        input: &[u8],
    ) -> Result<(Vec<u8>, Option<u64>), KernelError> {
        let mut output = Vec::new();
        let mut memory = None;
        match code {
            IOCTL_DISPLAY_CAPS if input.is_empty() => {
                let state = self.state.lock();
                output.extend_from_slice(
                    &DisplayCaps {
                        version: DISPLAY_VERSION,
                        flags: state.info.flags,
                        generation: state.info.generation,
                        layers: state.info.layers,
                        max_slots: MAX_SLOTS,
                        max_cursor: 64,
                        formats: 1 << FORMAT_BGR | 1 << FORMAT_ARGB,
                        transforms: 31,
                        policies: 7,
                    }
                    .to_le_bytes(),
                );
            }
            IOCTL_DISPLAY_COMMIT => self.commit(input)?,
            IOCTL_DISPLAY_ALLOCATE => {
                let mut request =
                    AllocateImages::from_le_bytes(input.try_into().map_err(|_| invalid())?);
                if request.writer == 0 {
                    request.writer = pid;
                }
                if request.desktop == 0 {
                    request.desktop = pid;
                }
                let Allocation { id, image } = self.allocate(&request.to_le_bytes())?;
                memory = Some(id);
                output.extend_from_slice(&image.to_le_bytes());
            }
            IOCTL_DISPLAY_PRESENT => self.present(pid, input)?,
            IOCTL_DISPLAY_SIGNAL => {
                let point = FencePoint::from_le_bytes(input.try_into().map_err(|_| invalid())?);
                let mut state = self.state.lock();
                let lease = state.lease.as_mut().ok_or_else(invalid)?;
                if point.version != DISPLAY_VERSION
                    || point.fence != PRODUCER_FENCE
                    || point.flags & !FENCE_FAILED != 0
                    || point.timeout_ns != 0
                    || lease.request.writer != pid
                    || lease.request.epoch != point.epoch
                    || lease.failed
                    || point.value <= lease.producer
                {
                    return Err(invalid());
                }
                if point.flags == FENCE_FAILED {
                    lease.failed = true;
                } else {
                    lease.producer = point.value;
                }
                lease.wake();
            }
            IOCTL_DISPLAY_CURSOR => self.update_cursor(pid, input)?,
            IOCTL_DISPLAY_CAPTURE if matches!(input, [0] | [1]) => {
                memory = Some(self.capture(input[0] != 0)?);
            }
            IOCTL_DISPLAY_CLEAR if input.is_empty() => self.state.lock().clear(),
            IOCTL_DISPLAY_RAW if input.is_empty() => {
                let mut state = self.state.lock();
                if state.lease.is_some()
                    || state.raw_active
                    || state.info.flags & (RAW_SCANOUT | MONITOR_ACTIVE)
                        != (RAW_SCANOUT | MONITOR_ACTIVE)
                {
                    return Err(invalid());
                }
                let id = state
                    .raw
                    .or_else(|| unsafe { release_boot_framebuffer() })
                    .ok_or_else(invalid)?;
                memory = Some(id);
                state.raw_active = true;
                output.extend_from_slice(&state.firmware.ok_or_else(invalid)?.image.to_le_bytes());
            }
            IOCTL_DISPLAY_CONNECT if matches!(input, [0] | [1]) => {
                let mut state = self.state.lock();
                if state.firmware.is_some() {
                    return Err(invalid());
                }
                state.clear();
                state.info.flags &= !(MONITOR_ACTIVE | MONITOR_CONNECTED);
                if input[0] == 1 {
                    state.info.flags |= MONITOR_ACTIVE | MONITOR_CONNECTED;
                }
                state.info.generation += 1;
            }
            _ => return Err(invalid()),
        }
        Ok((output, memory))
    }

    pub fn deadline(&self, pid: u64, input: &[u8]) -> Result<Option<u64>, KernelError> {
        let Some((bytes, _)) = input.split_first_chunk::<{ Present::SIZE }>() else {
            return Err(invalid());
        };
        let req = Present::from_le_bytes(*bytes);
        let mut state = self.state.lock();
        let images = state.lease.as_ref().ok_or_else(invalid)?;
        if images.request.writer != pid || images.request.epoch != req.epoch {
            return Err(invalid());
        }
        let rate = state.mode().refresh_millihertz();
        let now = monotonic_ns();
        if req.target_ns > now.saturating_add(1_000_000_000)
            || req.version != DISPLAY_VERSION
            || req.slot >= images.request.slots
            || req.sequence <= images.sequence
            || images.failed
        {
            return Err(invalid());
        }
        if images.request.policy == IMMEDIATE {
            return Ok(req.target_ns.checked_sub(now));
        }
        let interval = if rate == 0 {
            16_666_667
        } else {
            1_000_000_000_000u64 / rate as u64
        };
        let next = (now.saturating_add(1).max(req.target_ns)).div_ceil(interval) * interval;
        if images.request.policy == FIFO {
            state.next = next.max(state.next.saturating_add(interval));
        } else {
            state.next = next;
        }
        Ok(Some(state.next.saturating_sub(now)))
    }
}

impl GraphicsMemoryProtocol for SoftwareDisplay {
    fn allocate(&self, input: &[u8]) -> Result<Allocation, KernelError> {
        let request = AllocateImages::from_le_bytes(input.try_into().map_err(|_| invalid())?);
        let mut state = self.state.lock();
        if request.version != DISPLAY_VERSION
            || request.generation != state.info.generation
            || state.info.flags & MONITOR_ACTIVE == 0
            || request.epoch == 0
            || request.writer == 0
            || request.policy > IMMEDIATE
            || !matches!(request.format, FORMAT_BGR | FORMAT_ARGB)
        {
            return Err(invalid());
        }
        let mode = state.mode();
        let mut image = ImageDesc::linear(mode.width, mode.height).ok_or_else(invalid)?;
        image.format = request.format;
        let memory = allocate(
            image.allocation_bytes(request.slots).ok_or_else(invalid)?,
            true,
        )?;
        let mut pixels = Vec::new();
        let count = mode.width as usize * mode.height as usize;
        pixels
            .try_reserve_exact(count)
            .map_err(|_| error(DriverErrorKind::InsufficientResources))?;
        pixels.resize(count, 0);
        let id = memory.id();
        state.clear();
        state.primary = pixels;
        state.lease = Some(Images {
            memory,
            request,
            image,
            sequence: 0,
            producer: 0,
            failed: false,
            waiters: Vec::new(),
        });
        Ok(Allocation { id, image })
    }

    fn capture(&self, cursor: bool) -> Result<u64, KernelError> {
        let mut state = self.state.lock();
        let image = state.lease.as_ref().ok_or_else(invalid)?.image;
        let memory = allocate(image.size as usize, false)?;
        let id = memory.id();
        state.flush(
            DamageRect {
                x: 0,
                y: 0,
                width: image.width,
                height: image.height,
            },
            Some(&memory),
            cursor,
        );
        state.snapshot = Some(memory);
        Ok(id)
    }
}

impl DisplayAdapterProtocol for SoftwareDisplay {
    fn snapshot(&self) -> Result<DisplayInfo, KernelError> {
        Ok(self.state.lock().info.clone())
    }

    fn commit(&self, input: &[u8]) -> Result<(), KernelError> {
        let (head, rest) = input
            .split_first_chunk::<{ DisplayCommit::SIZE }>()
            .ok_or_else(invalid)?;
        let req = DisplayCommit::from_le_bytes(*head);
        let mut state = self.state.lock();
        if req.version != DISPLAY_VERSION
            || req.generation != state.info.generation
            || req.flags & !(TEST_ONLY | DISABLE) != 0
            || state.info.flags & MONITOR_CONNECTED == 0
            || req.layers > state.info.layers
            || rest.len() != req.layers as usize * LayerState::SIZE
        {
            return Err(invalid());
        }
        let mode = *state
            .info
            .modes
            .get(req.mode as usize)
            .ok_or_else(invalid)?;
        let mut layers = Vec::<LayerState>::new();
        for data in rest.as_chunks::<{ LayerState::SIZE }>().0 {
            let layer = LayerState::from_le_bytes(*data);
            if layer.enabled == 0 {
                continue;
            }
            if layer.enabled != 1
                || layer.transform > 31
                || layer.alpha > 255
                || layer.width == 0
                || layer.height == 0
                || layer.src_width == 0
                || layer.src_height == 0
                || layer.src_x as u64 + layer.src_width as u64 > (mode.width as u64) << 16
                || layer.src_y as u64 + layer.src_height as u64 > (mode.height as u64) << 16
                || req.mode != state.info.current
                || layer.slot >= state.lease.as_ref().ok_or_else(invalid)?.request.slots
                || layers.iter().any(|l| l.id == layer.id || l.z == layer.z)
            {
                return Err(invalid());
            }
            layers.push(layer);
        }
        if req.flags & TEST_ONLY != 0 {
            return Ok(());
        }
        if req.flags & DISABLE != 0 || req.mode != state.info.current {
            state.clear();
            state.info.current = req.mode;
            state.info.generation += 1;
        }
        if req.flags & DISABLE != 0 {
            state.info.flags &= !MONITOR_ACTIVE;
            return Ok(());
        }
        state.info.flags |= MONITOR_ACTIVE;
        layers.sort_unstable_by_key(|l| l.z);
        state.layers = layers;
        Ok(())
    }

    fn present(&self, pid: u64, input: &[u8]) -> Result<(), KernelError> {
        let (head, rest) = input
            .split_first_chunk::<{ Present::SIZE }>()
            .ok_or_else(invalid)?;
        let req = Present::from_le_bytes(*head);
        let mut state = self.state.lock();
        let mode = state.mode();
        let full = DamageRect {
            x: 0,
            y: 0,
            width: mode.width,
            height: mode.height,
        };
        let Output {
            lease,
            primary,
            layers,
            ..
        } = &mut *state;
        let images = lease.as_mut().ok_or_else(invalid)?;
        if images.request.writer != pid
            || req.version != DISPLAY_VERSION
            || req.epoch != images.request.epoch
            || req.sequence <= images.sequence
            || req.slot >= images.request.slots
            || req.damage_count as usize > MAX_DAMAGE
            || images.failed
            || !matches!((req.fence, req.value), (0, 0) | (PRODUCER_FENCE, 1..))
            || req.value > images.producer
            || rest.len() != req.damage_count as usize * DamageRect::SIZE
        {
            return Err(invalid());
        }
        let damage = rest.as_chunks::<{ DamageRect::SIZE }>().0;
        for bytes in damage {
            let r = DamageRect::from_le_bytes(*bytes);
            if r.width == 0
                || r.height == 0
                || r.x.checked_add(r.width).is_none_or(|x| x > mode.width)
                || r.y.checked_add(r.height).is_none_or(|y| y > mode.height)
            {
                return Err(invalid());
            }
        }
        let all = damage.is_empty()
            || images.sequence.checked_add(1) != Some(req.sequence)
            || images.sequence == 0
            || !layers.is_empty();
        if !layers.is_empty() {
            let layer = layers
                .iter_mut()
                .find(|l| l.id == req.layer)
                .ok_or_else(invalid)?;
            layer.slot = req.slot;
        } else if req.layer != 0 {
            return Err(invalid());
        }
        let src = unsafe {
            images
                .memory
                .as_ptr()
                .add(req.slot as usize * images.image.size as usize)
        };
        let stride = images.image.pitch as usize;
        let width = mode.width as usize;
        let mut read = |rect: DamageRect| {
            for y in rect.y..rect.y + rect.height {
                let start = y as usize * width + rect.x as usize;
                let dst = &mut primary[start..start + rect.width as usize];
                if layers.is_empty() {
                    let row = unsafe {
                        src.add(y as usize * stride + rect.x as usize * 4)
                            .cast::<u32>()
                    };
                    for (i, pixel) in dst.iter_mut().enumerate() {
                        *pixel = unsafe { read_volatile(row.add(i)) };
                    }
                } else {
                    for (i, pixel) in dst.iter_mut().enumerate() {
                        *pixel = 0;
                        for layer in layers.iter() {
                            if let Some(color) = images.sample(layer, rect.x + i as u32, y) {
                                *pixel = blend(*pixel, color, layer.alpha);
                            }
                        }
                    }
                }
            }
        };
        if all {
            read(full);
        } else {
            for rect in damage {
                read(DamageRect::from_le_bytes(*rect));
            }
        }
        images.sequence = req.sequence;
        images.wake();
        if all {
            state.flush(full, None, true);
        } else {
            for rect in damage {
                state.flush(DamageRect::from_le_bytes(*rect), None, true);
            }
        }
        Ok(())
    }

    fn update_cursor(&self, pid: u64, input: &[u8]) -> Result<(), KernelError> {
        let (head, rest) = input
            .split_first_chunk::<{ CursorUpdate::SIZE }>()
            .ok_or_else(invalid)?;
        let mut next = CursorUpdate::from_le_bytes(*head);
        let mut state = self.state.lock();
        let lease = state.lease.as_ref().ok_or_else(invalid)?;
        if next.version != DISPLAY_VERSION
            || next.epoch != lease.request.epoch
            || pid != lease.request.desktop
            || next.flags & !(CURSOR_ENABLED | CURSOR_SHAPE) != 0
        {
            return Err(invalid());
        }
        if next.sequence <= state.cursor.sequence {
            return Ok(());
        }
        let old = state.cursor_area();
        if next.flags & CURSOR_SHAPE != 0 {
            if !(1..=64).contains(&next.width)
                || !(1..=64).contains(&next.height)
                || next.hot_x >= next.width
                || next.hot_y >= next.height
                || rest.len() != (next.width * next.height * 4) as usize
            {
                return Err(invalid());
            }
            state.shape = rest
                .as_chunks::<4>()
                .0
                .iter()
                .map(|p| u32::from_le_bytes(*p))
                .collect();
        } else {
            if !rest.is_empty() || (next.flags & CURSOR_ENABLED != 0 && state.shape.is_empty()) {
                return Err(invalid());
            }
            next.width = state.cursor.width;
            next.height = state.cursor.height;
            next.hot_x = state.cursor.hot_x;
            next.hot_y = state.cursor.hot_y;
        }
        state.cursor = next;
        state.flush(old, None, true);
        state.flush(state.cursor_area(), None, true);
        Ok(())
    }
}
