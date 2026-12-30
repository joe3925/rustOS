use alloc::string::String;
use alloc::vec::Vec;
use arrayfmt::ArrayFmt;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use crate::platform::{ActivePlatform, DebugTransportPlatform};
use spin::Mutex;

#[derive(Clone, Copy)]
pub struct DebugLoadedSection<'a> {
    pub name: &'a str,
    pub runtime_addr: u64,
    pub size: u64,
}

pub struct DebugLoadedModule<'a> {
    pub name: &'a str,
    pub path: Option<&'a str>,
    pub preferred_image_base: u64,
    pub loaded_image_base: u64,
    pub sections: &'a [DebugLoadedSection<'a>],
}

pub enum DebugModuleEvent<'a> {
    Loaded(DebugLoadedModule<'a>),
}

const MAX_SNAPSHOT_MODULES: usize = 64;

struct SnapshotSection {
    name: String,
    runtime_addr: u64,
    size: u64,
}

struct SnapshotModule {
    id: u32,
    sent: bool,
    name: String,
    path: Option<String>,
    preferred_image_base: u64,
    loaded_image_base: u64,
    sections: Vec<SnapshotSection>,
}

static SNAPSHOT: Mutex<Vec<SnapshotModule>> = Mutex::new(Vec::new());
static MODULE_EMIT_LOCK: Mutex<()> = Mutex::new(());

static NEXT_MODULE_ID: AtomicU32 = AtomicU32::new(1);
static HOST_HELLO_RECEIVED: AtomicBool = AtomicBool::new(false);

type MetaSinkFn = fn(&[u8]) -> bool;

static META_SINK: Mutex<Option<MetaSinkFn>> = Mutex::new(None);

#[inline(always)]
pub fn debug_metadata_host_ready() -> bool {
    HOST_HELLO_RECEIVED.load(Ordering::Acquire)
}

pub fn register_sink(sink: MetaSinkFn) {
    *META_SINK.lock() = Some(sink);
}

pub fn host_hello_received() {
    if HOST_HELLO_RECEIVED.swap(true, Ordering::AcqRel) {
        return;
    }

    let _ = sink_write(b"LEEWARD_META_HELLO_ACK version=1\n");

    replay_snapshot();
}

fn sink_write(bytes: &[u8]) -> core::fmt::Result {
    if !debug_metadata_host_ready() {
        return Err(core::fmt::Error);
    }
    let sink = *META_SINK.lock();
    if sink.is_some_and(|sink| sink(bytes)) {
        Ok(())
    } else {
        Err(core::fmt::Error)
    }
}

fn poll_sink() {
    let sink = *META_SINK.lock();

    if let Some(sink) = sink {
        sink(&[]);
    }
}

fn write_quoted(buf: &mut impl Write, value: &str) -> core::fmt::Result {
    if value.bytes().any(|byte| matches!(byte, b'"' | b'\\' | b'\n' | b'\r')) {
        return Err(core::fmt::Error);
    }
    write!(buf, "\"{}\"", value)
}

fn emit_module<'a>(
    id: u32,
    module: &DebugLoadedModule<'_>,
    sections: impl IntoIterator<Item = DebugLoadedSection<'a>>,
) -> core::fmt::Result {
    if !debug_metadata_host_ready() {
        return Err(core::fmt::Error);
    }
    let _emit_guard = MODULE_EMIT_LOCK.lock();
    {
        let mut buf = ArrayFmt::<512>::new();
        write!(&mut buf, "LEEWARD_MODULE_BEGIN id={} name=", id)?;
        write_quoted(&mut buf, module.name)?;
        buf.write_str(" path=")?;
        write_quoted(&mut buf, module.path.unwrap_or(""))?;
        write!(&mut buf, " preferred={:#018x} loaded={:#018x}\n",
            module.preferred_image_base, module.loaded_image_base)?;
        sink_write(buf.as_bytes())?;
    }
    for section in sections {
        let mut buf = ArrayFmt::<256>::new();
        write!(&mut buf, "LEEWARD_MODULE_SECTION id={} name=", id)?;
        write_quoted(&mut buf, section.name)?;
        write!(&mut buf, " addr={:#018x} size={:#018x}\n", section.runtime_addr, section.size)?;
        sink_write(buf.as_bytes())?;
    }
    let mut buf = ArrayFmt::<64>::new();
    write!(&mut buf, "LEEWARD_MODULE_END id={}\n", id)?;
    sink_write(buf.as_bytes())
}

pub fn module_loaded(module: &DebugLoadedModule<'_>) {
    let id = NEXT_MODULE_ID.fetch_add(1, Ordering::Relaxed);

    {
        let mut snapshot = SNAPSHOT.lock();

        if snapshot.len() < MAX_SNAPSHOT_MODULES {
            snapshot.push(SnapshotModule {
                id,
                sent: false,
                name: String::from(module.name),
                path: module.path.map(String::from),
                preferred_image_base: module.preferred_image_base,
                loaded_image_base: module.loaded_image_base,
                sections: module
                    .sections
                    .iter()
                    .map(|section| SnapshotSection {
                        name: String::from(section.name),
                        runtime_addr: section.runtime_addr,
                        size: section.size,
                    })
                    .collect(),
            });
        }
    }

    poll_sink();
    if !debug_metadata_host_ready() {
        return;
    }
    let sent = {
        let mut snapshot = SNAPSHOT.lock();
        if let Some(saved) = snapshot.iter_mut().find(|saved| saved.id == id) {
            if !saved.sent {
                saved.sent = emit_module(id, module, module.sections.iter().copied()).is_ok();
            }
            saved.sent
        } else {
            drop(snapshot);
            emit_module(id, module, module.sections.iter().copied()).is_ok()
        }
    };
    if sent {
        ActivePlatform::sync_debug_module_load(id);
    }
}

pub fn replay_snapshot() {
    if !debug_metadata_host_ready() {
        return;
    }

    let mut snapshot = SNAPSHOT.lock();

    for module in snapshot.iter_mut() {
        if module.sent {
            continue;
        }
        let sections = module
            .sections
            .iter()
            .map(|section| DebugLoadedSection {
                name: section.name.as_str(),
                runtime_addr: section.runtime_addr,
                size: section.size,
            });

        module.sent = emit_module(
            module.id,
            &DebugLoadedModule {
                name: module.name.as_str(),
                path: module.path.as_deref(),
                preferred_image_base: module.preferred_image_base,
                loaded_image_base: module.loaded_image_base,
                sections: &[],
            },
            sections,
        ).is_ok();
    }
}

mod arrayfmt {
    use core::fmt::{Result, Write};

    pub struct ArrayFmt<const N: usize> {
        buf: [u8; N],
        len: usize,
    }

    impl<const N: usize> ArrayFmt<N> {
        pub const fn new() -> Self {
            Self {
                buf: [0u8; N],
                len: 0,
            }
        }

        pub fn as_bytes(&self) -> &[u8] {
            &self.buf[..self.len]
        }
    }

    impl<const N: usize> Write for ArrayFmt<N> {
        fn write_str(&mut self, s: &str) -> Result {
            let end = self.len.checked_add(s.len()).ok_or(core::fmt::Error)?;
            let output = self.buf.get_mut(self.len..end).ok_or(core::fmt::Error)?;
            output.copy_from_slice(s.as_bytes());
            self.len = end;
            Ok(())
        }
    }
}
