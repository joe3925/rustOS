use super::runner::write_output_file;
use super::used_memory;
use crate::executable::program::PROGRAM_MANAGER;
use crate::file_system::file::File;
use crate::memory::heap::heap::heap_capacity_bytes;
use crate::memory::paging::frame_alloc::{total_usable_bytes, used_bytes};
use crate::platform::{ActivePlatform, BenchmarkPlatform, CpuPlatform, TimerPlatform};
use crate::profiling::backtrace::{Backtrace, BacktraceStatus, MAX_BACKTRACE_DEPTH};
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::state::State;
use crate::util::{TOTAL_TIME, boot_info};
use crate::vec;
use alloc::collections::BinaryHeap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::fmt::Write;
use core::hint::spin_loop;
use core::mem::{size_of, take};
use core::str::from_utf8;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use bench_format::{
    BENCH_ARCHIVE_FORMAT, MAX_TRACE_INDEX, MAX_TRACE_PAYLOAD, MAX_TRACE_RECORD, MAX_TRACE_REGIONS,
};
use kernel_types::Message;
use kernel_types::benchmark::{
    BENCH_FRAME_KIND_UNKNOWN,
    BENCH_SAMPLE_PROTO_SCHEMA_VERSION, BENCH_UNWIND_STATUS_BAD_STACK_READ,
    BENCH_UNWIND_STATUS_BAD_UNWIND_INFO, BENCH_UNWIND_STATUS_LEAF_FALLBACK,
    BENCH_UNWIND_STATUS_MODULE_LOOKUP_UNAVAILABLE, BENCH_UNWIND_STATUS_NO_UNWIND_INFO,
    BENCH_UNWIND_STATUS_OK, BENCH_UNWIND_STATUS_PE_UNWIND,
    BENCH_UNWIND_STATUS_STACK_BOUNDS_MISSING, BENCH_UNWIND_STATUS_TRUNCATED,
    BENCH_UNWIND_STATUS_UNKNOWN_FRAME, BENCH_UNWIND_STATUS_UNSUPPORTED_OPCODE,
    BenchDroppedSampleCounterProto, BenchRunHandle, BenchSampleChunkProto, BenchSampleProto,
};
use kernel_types::fs::Path;
use user_types::fs::OpenFlags;
use kernel_types::memory::{PeInfo, PePdbFormat, PePdbInfo};
use serde_json::{Value, json, to_vec};
use spin::{Mutex, MutexGuard, RwLock};

const TAG_BITS: u32 = 9;
const MAX_TAGS: usize = 1 << TAG_BITS;
const CHUNK_EVENTS: usize = 4096;
static TRACE: RwLock<Option<Trace>> = RwLock::new(None);
static ACTIVE_REGION: AtomicU64 = AtomicU64::new(0);
static NEXT_SPAN: AtomicU32 = AtomicU32::new(1);

const MAX_CALLCHAIN_DEPTH: usize = MAX_BACKTRACE_DEPTH;

#[derive(Clone, Copy)]
struct BenchCallchain {
    frames: [u64; MAX_CALLCHAIN_DEPTH],
    depth: u8,
    status: u32,
    stack_low: u64,
    stack_high: u64,
}

impl Default for BenchCallchain {
    fn default() -> Self {
        Self {
            frames: [0; MAX_CALLCHAIN_DEPTH],
            depth: 0,
            status: BENCH_UNWIND_STATUS_OK,
            stack_low: 0,
            stack_high: 0,
        }
    }
}

impl From<Backtrace> for BenchCallchain {
    fn from(backtrace: Backtrace) -> Self {
        let mut callchain = Self::default();
        for (index, frame) in backtrace.frames().iter().enumerate() {
            let ip = frame.instruction_pointer().as_u64();
            callchain.frames[index] = ip;
            callchain.depth += 1;
        }
        if let Some(bounds) = backtrace.stack_bounds() {
            callchain.stack_low = bounds.low.as_u64();
            callchain.stack_high = bounds.high.as_u64();
        }
        callchain.status = bench_unwind_status(backtrace.status());
        callchain
    }
}

fn bench_unwind_status(status: BacktraceStatus) -> u32 {
    let mut wire = BENCH_UNWIND_STATUS_OK;
    for (semantic, encoded) in [
        (BacktraceStatus::TRUNCATED, BENCH_UNWIND_STATUS_TRUNCATED),
        (
            BacktraceStatus::NO_UNWIND_INFO,
            BENCH_UNWIND_STATUS_NO_UNWIND_INFO,
        ),
        (
            BacktraceStatus::BAD_STACK_READ,
            BENCH_UNWIND_STATUS_BAD_STACK_READ,
        ),
        (
            BacktraceStatus::BAD_UNWIND_INFO,
            BENCH_UNWIND_STATUS_BAD_UNWIND_INFO,
        ),
        (
            BacktraceStatus::UNSUPPORTED_OPERATION,
            BENCH_UNWIND_STATUS_UNSUPPORTED_OPCODE,
        ),
        (
            BacktraceStatus::LEAF_FALLBACK,
            BENCH_UNWIND_STATUS_LEAF_FALLBACK,
        ),
        (BacktraceStatus::PE_UNWIND, BENCH_UNWIND_STATUS_PE_UNWIND),
        (
            BacktraceStatus::UNKNOWN_FRAME,
            BENCH_UNWIND_STATUS_UNKNOWN_FRAME,
        ),
        (
            BacktraceStatus::STACK_BOUNDS_MISSING,
            BENCH_UNWIND_STATUS_STACK_BOUNDS_MISSING,
        ),
        (
            BacktraceStatus::MODULE_LOOKUP_UNAVAILABLE,
            BENCH_UNWIND_STATUS_MODULE_LOOKUP_UNAVAILABLE,
        ),
    ] {
        if status.contains(semantic) {
            wire |= encoded;
        }
    }
    wire
}

#[derive(Clone, Copy, Default)]
struct Metric {
    ns: u64,
    core: usize,
    used: u64,
    heap: u64,
    scheduled: u64,
    switches: u64,
}

impl Metric {
    fn read(core: usize, ns: u64) -> Self {
        Self {
            ns,
            core,
            used: used_bytes().saturating_add(boot_info().kernel_len as u64),
            heap: used_memory() as u64,
            scheduled: ActivePlatform::scheduler_time_ns(core),
            switches: ActivePlatform::context_switch_count(core),
        }
    }

    fn write(self, rows: &mut String, run: u32, total: u64, heap: u64) {
        let _ = writeln!(
            rows,
            "{run},{},{},{},{total},{},{heap},{},{}",
            self.ns, self.core, self.used, self.heap, self.scheduled, self.switches
        );
    }
}

struct Sample {
    metrics: Metric,
    task: u64,
    rip: u64,
    stack: BenchCallchain,
}

#[derive(Default)]
struct Span {
    start_and_tag: AtomicU64,
    end: AtomicU64,
}

impl Span {
    fn start(&self) -> u64 {
        self.start_and_tag.load(Ordering::Acquire) >> TAG_BITS
    }
}

struct Label {
    bytes: [u8; 128],
    len: usize,
}

impl Label {
    fn new(value: &str) -> Self {
        let mut bytes = [0; 128];
        bytes[..value.len()].copy_from_slice(value.as_bytes());
        Self {
            bytes,
            len: value.len(),
        }
    }

    fn text(&self) -> &str {
        from_utf8(&self.bytes[..self.len]).unwrap_or_default()
    }
}

struct Region {
    case: Label,
    label: Label,
    trial: usize,
    start: Metric,
    end: Metric,
}

struct Boundary {
    samples: usize,
    spans: usize,
    drops: BenchDroppedSampleCounterProto,
    spans_dropped: u64,
}

struct SpanBuffer {
    tags: Vec<Label>,
    count: usize,
    limit: usize,
}

struct SampleBuffer {
    events: Vec<Sample>,
    limit: usize,
    full: u64,
    bad_context: u64,
    unwind_failures: u64,
}

struct Core {
    samples: Mutex<SampleBuffer>,
    spans: Mutex<SpanBuffer>,
    slots: Vec<Span>,
    sample_busy: AtomicU64,
    spans_dropped: AtomicU64,
}

impl Core {
    fn try_spans(&self) -> Option<MutexGuard<'_, SpanBuffer>> {
        for _ in 0..32 {
            if let Some(buffer) = self.spans.try_lock() {
                return Some(buffer);
            }
            spin_loop();
        }
        None
    }
}

struct Trace {
    handle: BenchRunHandle,
    base: u32,
    cores: Vec<Core>,
    regions: Vec<Region>,
    boundaries: Vec<Boundary>,
    modules: Vec<Value>,
    ranges: Vec<(u64, u64)>,
    single_region: bool,
}

fn reserve<T>(count: usize) -> Result<Vec<T>, String> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| format!("Cannot reserve {count} trace entries"))?;
    Ok(values)
}

pub(super) fn allocate_trace(handle: BenchRunHandle, suite: &str) -> Result<(), String> {
    let ncores = ActivePlatform::processor_count().max(1);
    let region_count = if suite == "boot" { 1 } else { MAX_TRACE_REGIONS };
    let budget = (total_usable_bytes() as usize / 6).min(256 * 1024 * 1024);
    let fixed = region_count * size_of::<Region>()
        + ncores * (MAX_TAGS * size_of::<Label>() + region_count * size_of::<Boundary>());
    let available = budget
        .checked_sub(fixed)
        .ok_or("Insufficient memory for trace metadata")?
        / ncores;
    let available = if suite == "boot" { available.min(1024 * 1024) } else { available };
    let sample_bytes = match suite {
        "boot" => available * 3 / 4,
        "io.multi-file" => available / 4,
        "io.c-drive" => available / 3,
        _ if suite.starts_with("scheduler.") || suite == "irq.wake" => available * 7 / 8,
        _ => available / 2,
    };
    let sample_count = sample_bytes / size_of::<Sample>();
    let span_count = (available - sample_count * size_of::<Sample>()) / size_of::<Span>();
    if sample_count < 128 || span_count < 128 {
        return Err("Insufficient memory for capture buffers".into());
    }
    let slots = u32::try_from(span_count * ncores).map_err(|_| "Too many span slots")?;
    let base = NEXT_SPAN
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
            old.checked_add(slots)
        })
        .map_err(|_| "Span ID space exhausted")?;
    let mut cores = reserve(ncores)?;
    for _ in 0..ncores {
        let mut slots = reserve(span_count)?;
        slots.resize_with(span_count, Span::default);
        cores.push(Core {
            slots,
            spans: Mutex::new(SpanBuffer {
                tags: reserve(MAX_TAGS)?,
                count: 0,
                limit: 0,
            }),
            samples: Mutex::new(SampleBuffer {
                events: reserve(sample_count)?,
                limit: 0,
                full: 0,
                bad_context: 0,
                unwind_failures: 0,
            }),
            sample_busy: AtomicU64::new(0),
            spans_dropped: AtomicU64::new(0),
        });
    }
    let trace = Trace {
        handle,
        base,
        cores,
        regions: reserve(region_count)?,
        boundaries: reserve(region_count * ncores)?,
        modules: Vec::new(),
        ranges: Vec::new(),
        single_region: matches!(suite, "io.multi-file" | "boot"),
    };
    let mut slot = TRACE.write();
    if slot.is_some() {
        return Err("Another suite is capturing".into());
    }
    *slot = Some(trace);
    Ok(())
}

pub(super) fn prepare_trace(handle: BenchRunHandle, suite: &str) -> Result<bool, String> {
    if suite != "boot" {
        allocate_trace(handle, suite)?;
    }
    let mut modules = Vec::new();
    let mut ranges = Vec::new();
    let program = PROGRAM_MANAGER.get(0).ok_or("No kernel program")?;
    let loaded = {
        let primary = program.read();
        let pe = primary
            .pe_info
            .as_ref()
            .ok_or("Missing kernel PE information")?;
        let address = primary.image_base.as_u64();
        modules.push(module_json("kernel.exe", "", address, Some(pe)));
        ranges.push((address, u64::from(pe.size_of_image)));
        let loaded = primary.modules.read().clone();
        loaded
    };
    for module in loaded {
        let module = module.read();
        let address = module.image_base.as_u64();
        if address == ranges[0].0 {
            continue;
        }
        modules.push(module_json(
            &module.title,
            &module.image_path.to_string(),
            address,
            module.pe_info.as_ref(),
        ));
        ranges.push((address, module.image_size));
    }

    let mut slot = TRACE.write();
    let trace = slot.as_mut().ok_or("Missing boot capture")?;
    if suite == "boot" {
        if trace.handle.0 != 0 || trace.regions.len() != 1 || trace.boundaries.len() != trace.cores.len() {
            return Err("Incomplete boot capture".into());
        }
        trace.handle = handle;
    } else if trace.handle != handle {
        return Err("Mismatched capture handle".into());
    }
    trace.modules = modules;
    trace.ranges = ranges;
    Ok(!trace.regions.is_empty())
}

pub(super) fn begin_region(
    handle: BenchRunHandle,
    case: &str,
    label: &'static str,
    trial: usize,
) -> u64 {
    let mut slot = TRACE.write();
    let Some(trace) = slot.as_mut() else { return 0 };
    if handle != trace.handle
        || trace.regions.len() == MAX_TRACE_REGIONS
        || ACTIVE_REGION.load(Ordering::Relaxed) != 0
        || case.len() > 128
        || label.len() > 128
    {
        return 0;
    }
    for core in &mut trace.cores {
        let samples = core.samples.get_mut();
        let spans = core.spans.get_mut();
        let sample_room = samples.events.capacity() - samples.events.len();
        samples.limit = samples.events.capacity();
        spans.limit = core.slots.len();
        if !trace.single_region {
            samples.limit -= sample_room.saturating_sub(128) / 4;
            spans.limit -= (core.slots.len() - spans.count).saturating_sub(256) / 4;
        }
    }
    trace.regions.push(Region {
        case: Label::new(case),
        label: Label::new(label),
        trial,
        start: Metric::read(
            ActivePlatform::current_cpu_id(),
            TOTAL_TIME.wait().elapsed_nanos(),
        ),
        end: Metric::default(),
    });
    let token = (u64::from(handle.0) << 32) | trace.regions.len() as u64;
    ACTIVE_REGION.store(token, Ordering::Release);
    token
}

pub(super) fn end_region(handle: BenchRunHandle, token: u64) -> bool {
    if token == 0
        || token >> 32 != u64::from(handle.0)
        || ACTIVE_REGION
            .compare_exchange(token, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return false;
    }
    let mut slot = TRACE.write();
    let Some(trace) = slot.as_mut() else {
        return false;
    };
    if trace.handle != handle || trace.regions.len() != token as u32 as usize {
        return false;
    }
    let Some(region) = trace.regions.last_mut() else {
        return false;
    };
    region.end = Metric::read(
        ActivePlatform::current_cpu_id(),
        TOTAL_TIME.wait().elapsed_nanos(),
    );
    for (id, core) in trace.cores.iter_mut().enumerate() {
        let samples = core.samples.get_mut();
        let spans = core.spans.get_mut();
        let ring_lock_busy = core.sample_busy.swap(0, Ordering::Relaxed);
        let ring_full = take(&mut samples.full);
        trace.boundaries.push(Boundary {
            samples: samples.events.len(),
            spans: spans.count,
            drops: BenchDroppedSampleCounterProto {
                core_id: id as u32,
                ring_full,
                ring_lock_busy,
                bad_context: take(&mut samples.bad_context),
                unwind_failures: take(&mut samples.unwind_failures),
                samples_dropped: ring_full + ring_lock_busy,
                ..Default::default()
            },
            spans_dropped: core.spans_dropped.swap(0, Ordering::Relaxed),
        });
    }
    true
}

pub(super) fn abort_trace(handle: BenchRunHandle) {
    let mut trace = TRACE.write();
    if trace.as_ref().is_some_and(|t| t.handle == handle) {
        ACTIVE_REGION.store(0, Ordering::Release);
        let old = trace.take();
        drop(trace);
        drop(old);
    }
}

fn record_sample(token: u64, core_id: usize, rip: u64, task: u64, stack: BenchCallchain) {
    let Some(slot) = TRACE.try_read() else { return };
    let Some(core) = slot.as_ref().and_then(|trace| trace.cores.get(core_id)) else {
        return;
    };
    if ACTIVE_REGION.load(Ordering::Acquire) != token {
        return;
    }
    let Some(mut samples) = core.samples.try_lock() else {
        core.sample_busy.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if ACTIVE_REGION.load(Ordering::Acquire) != token {
        return;
    }
    if samples.events.len() >= samples.limit {
        samples.full += 1;
        return;
    }
    if task == 0 {
        samples.bad_context += 1;
    }
    if stack.status
        & (BENCH_UNWIND_STATUS_BAD_STACK_READ
            | BENCH_UNWIND_STATUS_BAD_UNWIND_INFO
            | BENCH_UNWIND_STATUS_UNSUPPORTED_OPCODE)
        != 0
    {
        samples.unwind_failures += 1;
    }
    samples.events.push(Sample {
        metrics: Metric::read(core_id, TOTAL_TIME.wait().elapsed_nanos()),
        task,
        rip,
        stack,
    });
}

pub fn bench_submit_rip_sample(core_id: usize, rip: u64, stack: &[u64]) {
    let token = ACTIVE_REGION.load(Ordering::Acquire);
    if token == 0 {
        return;
    }
    let mut chain = BenchCallchain::default();
    let len = stack.len().min(MAX_CALLCHAIN_DEPTH);
    if len == 0 {
        chain.frames[0] = rip;
    } else {
        chain.frames[..len].copy_from_slice(&stack[..len]);
    }
    chain.depth = len.max(1) as u8;
    if stack.len() > len {
        chain.status |= BENCH_UNWIND_STATUS_TRUNCATED;
    }
    record_sample(token, core_id, rip, 0, chain);
}

pub fn bench_submit_interrupt_sample_current_core(state: &State) {
    let token = ACTIVE_REGION.load(Ordering::Acquire);
    if token == 0 {
        return;
    }
    let core = ActivePlatform::current_cpu_id();
    let task = scheduler().try_get_current_task(core);
    let task_id = task.as_ref().map(|t| t.task_id()).unwrap_or(0);
    let stack = BenchCallchain::from(Backtrace::from_state_limited(
        state, task.as_deref(), MAX_CALLCHAIN_DEPTH,
    ));
    record_sample(token, core, stack.frames[0], task_id, stack);
}

pub fn bench_span_begin(tag: &'static str) -> Option<u32> {
    let token = ACTIVE_REGION.load(Ordering::Acquire);
    if token == 0 {
        return None;
    }
    let slot = TRACE.try_read()?;
    let trace = slot.as_ref()?;
    let cpu = ActivePlatform::current_cpu_id();
    let core = trace.cores.get(cpu)?;
    if ACTIVE_REGION.load(Ordering::Acquire) != token {
        return None;
    }
    let Some(mut spans) = core.try_spans() else {
        core.spans_dropped.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    if ACTIVE_REGION.load(Ordering::Acquire) != token {
        return None;
    }
    if spans.count >= spans.limit || tag.len() > 128 {
        core.spans_dropped.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let tag = match spans
        .tags
        .iter()
        .position(|name| &name.bytes[..name.len] == tag.as_bytes())
    {
        Some(index) => index,
        None if spans.tags.len() < MAX_TAGS => {
            spans.tags.push(Label::new(tag));
            spans.tags.len() - 1
        }
        None => {
            core.spans_dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
    };
    let id = trace.base + (spans.count * trace.cores.len() + cpu) as u32;
    let start = TOTAL_TIME.wait().elapsed_nanos();
    if start == 0 || start > u64::MAX >> TAG_BITS {
        core.spans_dropped.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    core.slots[spans.count]
        .start_and_tag
        .store((start << TAG_BITS) | tag as u64, Ordering::Release);
    spans.count += 1;
    Some(id)
}

pub fn bench_log_span_end(span_id: u32, _: &'static str) {
    let token = ACTIVE_REGION.load(Ordering::Acquire);
    if token == 0 {
        return;
    }
    let now = TOTAL_TIME.wait().elapsed_nanos();
    let Some(slot) = TRACE.try_read() else { return };
    let Some(trace) = slot.as_ref() else { return };
    let Some(offset) = span_id.checked_sub(trace.base) else {
        return;
    };
    let ncores = trace.cores.len();
    let cpu = offset as usize % ncores;
    let index = offset as usize / ncores;
    if trace.boundaries.len() >= ncores
        && index < trace.boundaries[trace.boundaries.len() - ncores + cpu].spans
    {
        return;
    }
    let Some(span) = trace.cores[cpu].slots.get(index) else {
        return;
    };
    let start = span.start();
    if start != 0 && now >= start && ACTIVE_REGION.load(Ordering::Acquire) == token {
        let _ = span
            .end
            .compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed);
    }
}

#[must_use]
pub struct BenchSpanGuard {
    tag: &'static str,
    span_id: Option<u32>,
}

impl Drop for BenchSpanGuard {
    fn drop(&mut self) {
        if let Some(id) = self.span_id {
            bench_log_span_end(id, self.tag);
        }
    }
}

pub fn bench_span_guard(tag: &'static str) -> BenchSpanGuard {
    BenchSpanGuard {
        tag,
        span_id: bench_span_begin(tag),
    }
}

fn pdb_format_name(format: PePdbFormat) -> &'static str {
    match format {
        PePdbFormat::Pdb70 => "RSDS",
        PePdbFormat::Pdb20 => "NB10",
    }
}

fn pdb_guid_string(guid: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid[3],
        guid[2],
        guid[1],
        guid[0],
        guid[5],
        guid[4],
        guid[7],
        guid[6],
        guid[8],
        guid[9],
        guid[10],
        guid[11],
        guid[12],
        guid[13],
        guid[14],
        guid[15]
    )
}

fn pdb_info_json(pdb: Option<&PePdbInfo>) -> Value {
    match pdb {
        Some(pdb) => {
            let guid = pdb.guid.map(|guid| pdb_guid_string(&guid));
            let guid_bytes = pdb.guid.map(|guid| guid.to_vec());
            json!({
                "format": pdb_format_name(pdb.format),
                "path": pdb.path.as_str(),
                "age": pdb.age,
                "guid": guid,
                "guid_bytes": guid_bytes,
                "signature": pdb.signature,
                "codeview_offset": pdb.codeview_offset,
            })
        }
        None => Value::Null,
    }
}

fn module_json(name: &str, path: &str, address: u64, pe: Option<&PeInfo>) -> Value {
    json!({
        "name": name,
        "image_path": path,
        "image_base": format!("0x{address:016x}"),
        "debug": pdb_info_json(pe.and_then(|info| info.pdb.as_ref())),
        "pe": pe.map(|info| json!({
            "is_64": info.is_64,
            "is_dll": info.is_dll,
            "machine": info.machine,
            "preferred_image_base": format!("0x{:016x}", info.preferred_image_base),
            "loaded_image_base": format!("0x{:016x}", info.loaded_image_base.as_u64()),
            "entry_rva": format!("0x{:x}", info.entry_rva),
            "size_of_image": info.size_of_image,
            "aslr": info.aslr,
            "relocated": info.relocated,
        })),
    })
}

async fn write_trace_record(
    file: &mut File,
    offset: &mut u64,
    kind: &str,
    chunk: u32,
    data: &[u8],
) -> Result<Value, String> {
    let start = *offset;
    let len = data.len() as u64;
    if len > MAX_TRACE_RECORD || start + len > MAX_TRACE_PAYLOAD {
        return Err("Trace exceeds the disk protocol limit".into());
    }
    let hash = BENCH_ARCHIVE_FORMAT.hash_bytes(data);
    let mut bytes = data;
    while !bytes.is_empty() {
        let count = file
            .write_at(*offset, &bytes[..bytes.len().min(1024 * 1024)])
            .await
            .map_err(|error| format!("Cannot write trace payload: {error:?}"))?;
        if count == 0 || count > bytes.len() {
            return Err("Incomplete trace payload".into());
        }
        *offset += count as u64;
        bytes = &bytes[count..];
    }
    Ok(json!({
        "kind": kind, "chunk": chunk, "offset": start, "length": len, "hash": hash,
        "timestamp_ns": TOTAL_TIME.wait().elapsed_nanos()
    }))
}

pub(super) async fn stage_trace(
    handle: BenchRunHandle,
    output_id: &str,
    suite: &str,
    repetition: usize,
) -> Result<Value, String> {
    let trace = {
        let mut slot = TRACE.write();
        if slot.as_ref().is_none_or(|trace| trace.handle != handle) {
            return Err("No matching capture".into());
        }
        ACTIVE_REGION.store(0, Ordering::Release);
        slot.take().ok_or("Missing capture")?
    };
    let ncores = trace.cores.len();
    if trace.regions.is_empty() || trace.boundaries.len() != trace.regions.len() * ncores {
        return Err("Missing or incomplete critical regions".into());
    }
    let directory = format!("C:\\bench\\{output_id}");
    File::make_dir(
        &Path::from_string(&directory).map_err(|error| format!("Trace directory: {error:?}"))?,
    )
    .await
    .map_err(|error| format!("Cannot create trace directory: {error:?}"))?;
    let path = Path::from_string(&format!("{directory}\\trace.bin"))
        .map_err(|error| format!("Trace path: {error:?}"))?;
    let mut file = File::open(&path, &[OpenFlags::CreateNew, OpenFlags::ReadWrite])
        .await
        .map_err(|error| format!("Cannot open trace payload: {error:?}"))?;
    let mut offset = 0;
    let run_id = handle.0;
    let region_count = trace.regions.len();
    let streams: Vec<_> = trace
        .cores
        .into_iter()
        .map(|core| {
            (
                core.samples.into_inner().events,
                core.slots,
                core.spans.into_inner().tags,
            )
        })
        .collect();
    let result: Result<Vec<u8>, String> = async {
        let debug = to_vec(&json!({
            "run_id": run_id,
            "program": {"pid": 0, "name": "kernel", "image_path": "kernel.exe"},
            "modules": trace.modules,
        })).map_err(|error| format!("Trace module list: {error}"))?;
        let debug_record = write_trace_record(&mut file, &mut offset, "debug", 0, &debug).await?;
        let total = total_usable_bytes();
        let heap = heap_capacity_bytes();
        let mut regions = Vec::with_capacity(region_count);
        let mut sample_pos = vec![0usize; ncores];
        let mut span_pos = vec![0usize; ncores];
        for (index, region) in trace.regions.iter().enumerate() {
            let cuts = &trace.boundaries[index * ncores..(index + 1) * ncores];
            let mut cursors = BinaryHeap::with_capacity(ncores * 2);
            let mut records = Vec::new();
            let mut unmatched = 0u64;
            let mut chunk = 0;
            let mut dropped = Vec::with_capacity(ncores);
            let mut spans_dropped = 0u64;
            let mut samples_dropped = 0u64;
            for (cpu, cut) in cuts.iter().enumerate() {
                let (sample_rows, span_rows, _) = &streams[cpu];
                if sample_pos[cpu] < cut.samples {
                    cursors.push(Reverse((sample_rows[sample_pos[cpu]].metrics.ns, cpu, false)));
                }
                if span_pos[cpu] < cut.spans {
                    cursors.push(Reverse((span_rows[span_pos[cpu]].start(), cpu, true)));
                }
                samples_dropped += cut.drops.samples_dropped;
                spans_dropped += cut.spans_dropped;
                dropped.push(cut.drops.clone());
            }
            loop {
                let mut samples = Vec::new();
                let mut spans = String::new();
                let mut memory = String::new();
                if chunk == 0 {
                    region.start.write(&mut memory, run_id, total, heap);
                }
                let mut max_seq = vec![0u64; ncores];
                for _ in 0..CHUNK_EVENTS {
                    let Some(Reverse((ns,cpu,is_span))) = cursors.pop() else { break };
                    let (sample_rows, span_rows, tags) = &streams[cpu];
                    if is_span {
                        let position = span_pos[cpu];
                        let span = &span_rows[position];
                        span_pos[cpu] += 1;
                        if span_pos[cpu] < cuts[cpu].spans {
                            cursors.push(Reverse((span_rows[span_pos[cpu]].start(),cpu,true)));
                        }
                        let end = span.end.load(Ordering::Relaxed);
                        if end < ns || end == 0 {
                            unmatched += 1;
                            continue;
                        }
                        let id = trace.base + (position * ncores + cpu) as u32;
                        let tag = span.start_and_tag.load(Ordering::Relaxed) as usize & (MAX_TAGS - 1);
                        let label = tags[tag].text();
                        let duration = end - ns;
                        if spans.is_empty() {
                            spans.push_str("run_id,tag,span_id,core,start_ns,duration_ns\n");
                        }
                        if label.contains([',','"','\n','\r']) {
                            let escaped = label.replace('"', "\"\"");
                            let _ = writeln!(spans,"{run_id},\"{escaped}\",{id},{cpu},{ns},{duration}");
                        } else {
                            let _ = writeln!(spans,"{run_id},{label},{id},{cpu},{ns},{duration}");
                        }
                    } else {
                        let sample = &sample_rows[sample_pos[cpu]];
                        sample_pos[cpu] += 1;
                        if sample_pos[cpu] < cuts[cpu].samples {
                            cursors.push(Reverse((sample_rows[sample_pos[cpu]].metrics.ns,cpu,false)));
                        }
                        let seq = sample_pos[cpu] as u64;
                        max_seq[cpu] = seq;
                        let frames = &sample.stack.frames[..sample.stack.depth as usize];
                        let frame_kinds = frames.iter().map(|&ip| {
                            if trace.ranges.iter().any(|&(start,size)| ip >= start && ip - start < size) {
                                ActivePlatform::PE_FRAME_KIND
                            } else {
                                BENCH_FRAME_KIND_UNKNOWN
                            }
                        }).collect();
                        samples.push(BenchSampleProto {
                            seq,
                            timestamp_ns: ns,
                            core_id: cpu as u32,
                            task_id: sample.task,
                            sampled_rip: sample.rip,
                            unwind_status: sample.stack.status,
                            frames: frames.to_vec(),
                            frame_kinds,
                            stack_low: sample.stack.stack_low,
                            stack_high: sample.stack.stack_high,
                            adjusted_timestamp_ns: None,
                        });
                        sample.metrics.write(&mut memory,run_id,total,heap);
                    }
                }
                if !samples.is_empty() {
                    let bytes = BenchSampleChunkProto {
                        schema_version: BENCH_SAMPLE_PROTO_SCHEMA_VERSION,
                        run_id,
                        chunk_index: chunk,
                        target_core_id: u32::MAX,
                        aggregate: true,
                        start_ns: region.start.ns,
                        end_ns: region.end.ns,
                        frame_limit: MAX_CALLCHAIN_DEPTH as u32,
                        samples,
                        dropped: dropped.clone(),
                        max_seq_by_core: max_seq,
                    }.encode_to_vec();
                    records.push(write_trace_record(&mut file, &mut offset, "samples", chunk, &bytes).await?);
                }
                if !spans.is_empty() {
                    records.push(write_trace_record(&mut file, &mut offset, "spans", chunk, spans.as_bytes()).await?);
                }
                if cursors.is_empty() {
                    region.end.write(&mut memory, run_id, total, heap);
                }
                if !memory.is_empty() {
                    memory.insert_str(0, "run_id,timestamp_ns,core,used_bytes,total_bytes,heap_used_bytes,heap_total_bytes,core_sched_ns,core_switches\n");
                    records.push(write_trace_record(&mut file, &mut offset, "memory", chunk, memory.as_bytes()).await?);
                }
                if cursors.is_empty() { break; }
                chunk += 1;
            }
            regions.push(json!({
                "ordinal": index + 1, "case": region.case.text(), "label": region.label.text(),
                "trial": region.trial, "start_ns": region.start.ns, "to_ns": region.end.ns,
                "quality": {
                    "samples_dropped": samples_dropped, "samples_overwritten": 0,
                    "sampling_truncated": samples_dropped != 0,
                    "spans_dropped": spans_dropped, "metrics_dropped": samples_dropped,
                    "unmatched_spans": unmatched
                },
                "records": records
            }));
        }
        file.flush().await.map_err(|error| format!("Cannot flush trace payload: {error:?}"))?;
        let mut report = json!({
            "schema": "rustos.bench-trace.v1", "output_id": output_id, "suite": suite,
            "run_id": run_id, "cpus": ncores, "repetition": repetition, "debug": debug_record
        });
        report["regions"] = Value::Array(regions);
        to_vec(&report).map_err(|error| format!("Cannot encode trace index: {error}"))
    }.await;
    let closed = file.close().await;
    let index = result?;
    closed.map_err(|error| format!("Cannot close trace payload: {error:?}"))?;
    if index.len() as u64 > MAX_TRACE_INDEX {
        return Err("Trace index exceeds the disk protocol limit".into());
    }
    write_output_file(&directory, "trace.json", &index).await?;
    Ok(json!({
        "version": 1, "index_bytes": index.len(), "index_hash": BENCH_ARCHIVE_FORMAT.hash_bytes(&index),
        "payload_bytes": offset, "region_count": region_count,
    }))
}
