use alloc::format;
use alloc::collections::btree_map::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use crate::console::_print_atomic;
use crate::executable::program::PROGRAM_MANAGER;
use crate::platform::{ActivePlatform, CpuPlatform};
use kernel_types::benchmark::{
    BenchMetricDirection, BenchMetricUnit, BenchRunHandle, BenchSuiteDescriptor, BenchSuiteStatus,
};
use kernel_types::device::ModuleHandle;
use serde_json::{Value, json};
use spin::{Mutex, Once};
#[cfg(feature = "kernel-pgo")]
use minicov::coverage_enabled;
#[cfg(any(feature = "kernel-bench", not(feature = "kernel-correctness")))]
use super::boot_state::host_file;
#[cfg(feature = "kernel-bench")]
use alloc::collections::btree_set::BTreeSet;
#[cfg(feature = "kernel-bench")]
use crate::file_system::file::File;
#[cfg(feature = "kernel-bench")]
use crate::platform::TimerPlatform;
#[cfg(feature = "kernel-bench")]
use kernel_types::fs::Path;
use user_types::fs::OpenFlags;
#[cfg(feature = "kernel-bench")]
use serde_json::to_vec;
#[cfg(feature = "kernel-bench")]
use super::boot_state::{host_benchpack, host_repetition, host_suites, persist_next_repetition};
#[cfg(feature = "kernel-bench")]
use super::capture;
#[cfg(feature = "kernel-bench")]
#[cfg(feature = "kernel-pgo")]
use core::mem::transmute;
#[cfg(feature = "kernel-bench")]
#[cfg(feature = "kernel-pgo")]
use minicov::capture_coverage;
#[cfg(feature = "kernel-correctness")]
use alloc::vec;
#[cfg(feature = "kernel-correctness")]
use super::correctness::executor_suite;
#[cfg(not(feature = "kernel-correctness"))]
use core::str;
#[cfg(not(feature = "kernel-correctness"))]
use super::suites;
#[cfg(not(feature = "kernel-correctness"))]
use super::boot_state::current_repetition;

const PROTOCOL_VERSION: u32 = 1;

#[derive(Default)]
struct RunState {
    suite: String,
    case: Option<Arc<str>>,
    failed: bool,
    case_failed: bool,
    sample_index: BTreeMap<(Arc<str>, String), u64>,
    #[cfg(feature = "kernel-bench")]
    region: u64,
    #[cfg(feature = "kernel-bench")]
    changing_region: bool,
    #[cfg(feature = "kernel-bench")]
    has_regions: bool,
    #[cfg(feature = "kernel-bench")]
    trace_error: Option<&'static str>,
}

struct RegisteredSuite {
    descriptor: BenchSuiteDescriptor,
    _modules: Vec<ModuleHandle>,
}

static SUITES: Once<Mutex<BTreeMap<String, RegisteredSuite>>> = Once::new();
static RUNS: Once<Mutex<BTreeMap<u32, RunState>>> = Once::new();
static NEXT_RUN: AtomicU32 = AtomicU32::new(1);
static RUNNING: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "kernel-bench")]
static TRACE_HANDLE: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "kernel-bench")]
static OUTPUT_EVENTS: Mutex<Option<Vec<Value>>> = Mutex::new(None);

fn suites() -> &'static Mutex<BTreeMap<String, RegisteredSuite>> {
    SUITES.call_once(|| Mutex::new(BTreeMap::new()))
}

fn runs() -> &'static Mutex<BTreeMap<u32, RunState>> {
    RUNS.call_once(|| Mutex::new(BTreeMap::new()))
}

struct RunnerGuard {
    close_registry: bool,
}

impl Drop for RunnerGuard {
    fn drop(&mut self) {
        runs().lock().clear();
        #[cfg(feature = "kernel-bench")]
        {
            let id = TRACE_HANDLE.swap(0, Ordering::AcqRel);
            if id != 0 {
                capture::abort_trace(BenchRunHandle(id));
            }
            let _ = OUTPUT_EVENTS.lock().take();
        }
        if self.close_registry {
            suites().lock().clear();
        }
        RUNNING.store(false, Ordering::Release);
    }
}

#[cfg(feature = "kernel-bench")]
#[must_use]
pub struct BenchRegion {
    handle: BenchRunHandle,
    token: u64,
}

#[cfg(feature = "kernel-bench")]
impl Drop for BenchRegion {
    fn drop(&mut self) {
        if self.token != 0 {
            bench_region_end(self.handle, self.token);
        }
    }
}

#[cfg(feature = "kernel-bench")]
#[inline]
pub fn capture_enabled(handle: BenchRunHandle) -> bool {
    handle.0 != 0 && TRACE_HANDLE.load(Ordering::Acquire) == handle.0
}

#[cfg(feature = "kernel-bench")]
#[inline]
pub fn bench_region(handle: BenchRunHandle, label: &'static str, trial: usize) -> BenchRegion {
    BenchRegion {
        handle,
        token: bench_region_begin(handle, label, trial),
    }
}

#[cfg(feature = "kernel-bench")]
#[inline]
pub fn bench_region_begin(handle: BenchRunHandle, label: &'static str, trial: usize) -> u64 {
    if !capture_enabled(handle) {
        return 0;
    }
    let case = {
        let mut active = runs().lock();
        let Some(run) = active.get_mut(&handle.0) else {
            return 0;
        };
        if run.trace_error.is_some() {
            return 0;
        }
        let Some(case) = run.case.as_ref() else {
            run.trace_error = Some("Capture region requires an active case");
            return 0;
        };
        if run.changing_region || run.region != 0 || !valid_identifier(label) {
            run.trace_error = Some("Nested region or invalid capture label");
            return 0;
        }
        run.changing_region = true;
        Arc::clone(case)
    };
    let token = capture::begin_region(handle, &case, label, trial);
    let mut active = runs().lock();
    let Some(run) = active.get_mut(&handle.0) else {
        return 0;
    };
    if !run.changing_region {
        return 0;
    }
    run.changing_region = false;
    if token == 0 {
        run.trace_error.get_or_insert("Cannot open capture region");
    }
    run.region = token;
    token
}

#[cfg(feature = "kernel-bench")]
pub fn bench_region_end(handle: BenchRunHandle, token: u64) -> bool {
    if !capture_enabled(handle) {
        return false;
    }
    {
        let mut active = runs().lock();
        let Some(run) = active.get_mut(&handle.0) else {
            return false;
        };
        if token == 0 || token != run.region || run.case.is_none() || run.changing_region {
            run.trace_error.get_or_insert("Invalid or stale capture token");
            return false;
        }
        run.changing_region = true;
    }
    let closed = capture::end_region(handle, token);
    let mut active = runs().lock();
    let Some(run) = active.get_mut(&handle.0) else {
        return false;
    };
    run.changing_region = false;
    run.region = 0;
    if closed {
        run.has_regions = true;
    } else {
        run.trace_error.get_or_insert("Cannot close capture region");
    }
    closed
}

fn emit(kind: &str, payload: Value) {
    #[cfg(feature = "kernel-bench")]
    if let Some(events) = OUTPUT_EVENTS.lock().as_mut() {
        events.push(json!({ "kind": kind, "payload": &payload }));
        if !matches!(kind, "run_start" | "suite_start" | "suite_end" | "case_failure" | "selection_error" | "pgo_error" | "trace_error") {
            return;
        }
    }
    let prefix = if cfg!(feature = "kernel-correctness") {
        "LEEWARD_CORRECTNESS"
    } else {
        "LEEWARD_BENCH"
    };
    let record = format!("{}\t{}\t{}\t{}\n", prefix, PROTOCOL_VERSION, kind, payload);
    _print_atomic(&record);
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/'))
}

pub fn register_suite(descriptor: BenchSuiteDescriptor) -> bool {
    if !valid_identifier(&descriptor.name)
        || descriptor.tags.iter().any(|tag| !valid_identifier(tag))
    {
        return false;
    }

    let Some(program) = PROGRAM_MANAGER.get(0) else {
        return false;
    };
    let Ok(modules) = program.read().retain_code(&[descriptor.callback as usize]) else {
        return false;
    };
    let mut registry = suites().lock();
    if RUNNING.load(Ordering::Acquire) || registry.contains_key(&descriptor.name) {
        return false;
    }
    registry.insert(descriptor.name.clone(), RegisteredSuite { descriptor, _modules: modules });
    true
}

pub fn register_builtin_suites() {
    #[cfg(feature = "kernel-correctness")]
    let descriptors = vec![BenchSuiteDescriptor::new(
        "executor.runtime",
        "Executor checksum correctness",
        vec!["ci".to_string(), "executor".to_string()],
        executor_suite,
    )];
    #[cfg(not(feature = "kernel-correctness"))]
    let descriptors = suites::descriptors();
    for descriptor in descriptors {
        assert!(
            register_suite(descriptor),
            "duplicate or invalid built-in benchmark suite"
        );
    }
}

pub fn bench_case_start(handle: BenchRunHandle, case: String) -> bool {
    if !valid_identifier(&case) {
        return false;
    }
    let suite = {
        let mut active = runs().lock();
        let Some(run) = active.get_mut(&handle.0) else {
            return false;
        };
        if run.case.is_some() {
            #[cfg(feature = "kernel-bench")]
            if run.region != 0 || run.changing_region {
                run.trace_error.get_or_insert("Cannot change the case with an open region");
            }
            return false;
        }
        run.case = Some(Arc::from(case.as_str()));
        run.case_failed = false;
        run.suite.clone()
    };
    emit("case_start", json!({ "suite": suite, "case": case }));
    true
}

pub fn bench_case_fail(handle: BenchRunHandle, reason: String) -> bool {
    let (suite, case) = {
        let mut active = runs().lock();
        let Some(run) = active.get_mut(&handle.0) else {
            return false;
        };
        run.failed = true;
        run.case_failed = true;
        (run.suite.clone(), run.case.clone().unwrap_or_default())
    };
    emit(
        "case_failure",
        json!({ "suite": suite, "case": case.as_ref(), "reason": reason }),
    );
    true
}

pub fn bench_measure(
    handle: BenchRunHandle,
    metric: String,
    value: f64,
    unit: BenchMetricUnit,
    direction: BenchMetricDirection,
) -> bool {
    bench_measure_with_tolerance(handle, metric, value, unit, direction, None)
}

pub fn bench_measure_with_tolerance(
    handle: BenchRunHandle,
    metric: String,
    value: f64,
    unit: BenchMetricUnit,
    direction: BenchMetricDirection,
    tolerance_percent: Option<f64>,
) -> bool {
    if !valid_identifier(&metric)
        || !value.is_finite()
        || tolerance_percent.is_some_and(|tolerance| !tolerance.is_finite() || tolerance < 0.0)
    {
        return false;
    }

    let (suite, case, sample) = {
        let mut active = runs().lock();
        let Some(run) = active.get_mut(&handle.0) else {
            return false;
        };
        let Some(case) = run.case.clone() else {
            return false;
        };
        let sample = run
            .sample_index
            .entry((Arc::clone(&case), metric.clone()))
            .or_insert(0);
        let current = *sample;
        *sample = sample.saturating_add(1);
        (run.suite.clone(), case, current)
    };

    emit(
        "measurement",
        json!({
            "suite": suite,
            "case": case.as_ref(),
            "metric": metric,
            "sample": sample,
            "value": value,
            "unit": unit as u32,
            "direction": direction as u32,
            "tolerance_percent": tolerance_percent,
        }),
    );
    true
}

pub fn bench_case_end(handle: BenchRunHandle) -> bool {
    #[cfg(feature = "kernel-bench")]
    let mut abort = false;
    let finished = {
        let mut active = runs().lock();
        active.get_mut(&handle.0).and_then(|run| {
            #[cfg(feature = "kernel-bench")]
            if run.region != 0 || run.changing_region {
                run.trace_error.get_or_insert("Case ended with an open region");
                run.region = 0;
                run.changing_region = false;
                run.case_failed = true;
                run.failed = true;
                abort = true;
            }
            run.case
                .take()
                .map(|case| (run.suite.clone(), case, run.case_failed))
        })
    };
    #[cfg(feature = "kernel-bench")]
    if abort && TRACE_HANDLE.compare_exchange(handle.0, 0, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        capture::abort_trace(handle);
    }
    if let Some((suite, case, failed)) = finished {
        emit(
            "case_end",
            json!({ "suite": suite, "case": case.as_ref(), "status": if failed { "failed" } else { "passed" } }),
        );
        true
    } else {
        false
    }
}

fn matches_selection(descriptor: &BenchSuiteDescriptor, names: &[String], tags: &[String]) -> bool {
    (names.is_empty() && tags.is_empty())
        || names.iter().any(|name| name == &descriptor.name)
        || tags
            .iter()
            .any(|tag| descriptor.tags.iter().any(|candidate| candidate == tag))
}

#[cfg(feature = "kernel-bench")]
pub(super) async fn write_output_file(directory: &str, name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = Path::from_string(&format!("{directory}\\{name}"))
        .map_err(|error| format!("file path: {error:?}"))?;
    let file = File::open(&path, &[OpenFlags::CreateNew, OpenFlags::ReadWrite]).await
        .map_err(|error| format!("Cannot create {name}: {error:?}"))?;
    let written: Result<(), String> = async {
        let mut offset = 0;
        while offset < bytes.len() {
            let end = bytes.len().min(offset + 1024 * 1024);
            let count = file.write_at(offset as u64, &bytes[offset..end]).await
                .map_err(|error| format!("Cannot write {name}: {error:?}"))?;
            if count == 0 || count > end - offset {
                return Err(format!("Incomplete write to {name}"));
            }
            offset += count;
        }
        file.flush().await.map_err(|error| format!("Cannot flush {name}: {error:?}"))
    }.await;
    let closed = file.close().await;
    written?;
    closed.map_err(|error| format!("Cannot close {name}: {error:?}"))
}

#[cfg(feature = "kernel-bench")]
async fn persist_output(output_id: &str, profiles: Vec<(String, Vec<u8>)>, passed: bool) -> bool {

    let directory = format!("C:\\bench\\{output_id}");
    let result: Result<(), String> = async {
        File::make_dir(&Path::from_string(&directory).map_err(|error| format!("directory path: {error:?}"))?).await
            .map_err(|error| format!("Cannot create {directory}: {error:?}"))?;
        let mut files = Vec::new();
        let mut components = BTreeSet::new();
        for (component, bytes) in profiles {
            let component = component.trim_end_matches(".dll");
            if component.is_empty() || component.len() > 128
                || !component.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                || !components.insert(component.to_string())
                || bytes.is_empty() || bytes.len() > 128 * 1024 * 1024
            {
                return Err(format!("Invalid profile for {component}"));
            }
            let name = format!("{component}.profraw");
            emit("pgo_file", json!({ "component": component, "bytes": bytes.len(), "file": &name }));
            files.push((name, bytes));
        }
        emit("run_end", json!({ "status": if passed { "passed" } else { "failed" } }));
        let events = OUTPUT_EVENTS.lock().take().unwrap_or_default();
        let report = {
            let mut report = json!({
                "schema": "leeward.bench-disk.v1",
                "output_id": output_id,
            });
            report["events"] = Value::Array(events);
            to_vec(&report)
                .map_err(|error| format!("Cannot encode benchmark results: {error}"))?
        };
        files.push((String::from("results.json"), report));

        for (name, bytes) in files {
            write_output_file(&directory, &name, &bytes).await?;
        }
        Ok(())
    }.await;
    let _ = OUTPUT_EVENTS.lock().take();
    if let Err(error) = result {
        emit("output_error", json!({ "output_id": output_id, "reason": error }));
        emit("run_end", json!({ "status": "failed" }));
        return false;
    }
    emit("output_ready", json!({ "output_id": output_id, "directory": directory }));
    emit("run_end", json!({ "status": if passed { "passed" } else { "failed" } }));
    passed
}

async fn run_selected_suites_for_repetition(
    names: &[String],
    tags: &[String],
    repetition: usize,
    persist_repetition: bool,
    capture_profiles: bool,
    benchpack: bool,
) -> bool {
    if RUNNING.swap(true, Ordering::AcqRel) {
        return false;
    }
    let _guard = RunnerGuard { close_registry: persist_repetition };
    #[cfg(feature = "kernel-bench")]
    let output_id = {
        let id = match host_file(b"opt/leeward/bench-output", 129) {
            Some(bytes) => String::from_utf8(bytes).unwrap_or_default().trim_end_matches('\0').to_string(),
            None if benchpack => {
                emit("trace_error", json!({ "reason": "Capture requires a host output ID" }));
                emit("run_end", json!({ "status": "failed" }));
                return false;
            }
            None => format!("run-{:x}", ActivePlatform::ordered_cycle_counter()),
        };
        if id.is_empty() || id.len() > 128
            || !id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            emit("run_end", json!({ "status": "failed" }));
            return false;
        }
        let mut output = OUTPUT_EVENTS.lock();
        if output.is_some() {
            return false;
        }
        *output = Some(Vec::new());
        id
    };
    let selected: Vec<BenchSuiteDescriptor> = suites()
        .lock()
        .values()
        .map(|entry| &entry.descriptor)
        .filter(|suite| matches_selection(suite, names, tags))
        .filter(|suite| capture_profiles || usize::from(suite.independent_boots) >= repetition)
        .cloned()
        .collect();

    #[cfg(feature = "kernel-pgo")]
    let pgo_available = coverage_enabled();
    #[cfg(not(feature = "kernel-pgo"))]
    let pgo_available = false;

    #[cfg(feature = "kernel-bench")]
    let trace_selected = benchpack && persist_repetition && !capture_profiles
        && !cfg!(feature = "kernel-pgo") && tags.is_empty() && names.len() == 1
        && selected.len() == 1 && selected[0].name == names[0];
    let metadata = json!({
        "suite_count": selected.len(),
        "requested_suites": names,
        "requested_tags": tags,
        "pgo": capture_profiles && pgo_available,
        "cpu_count": ActivePlatform::processor_count(),
        "repetition": repetition,
        "suites": selected.iter().map(|suite| {
            if cfg!(feature = "kernel-correctness") {
                json!({ "name": suite.name })
            } else {
                json!({ "name": suite.name, "independent_boots": suite.independent_boots })
            }
        }).collect::<Vec<_>>(),
    });
    #[cfg(feature = "kernel-bench")]
    let metadata = {
        let mut metadata = metadata;
        metadata["output_transport"] = json!("disk");
        metadata["output_id"] = json!(&output_id);
        if trace_selected {
            metadata["benchpack_version"] = json!(1);
            metadata["benchpack_suite"] = json!(&names[0]);
            metadata["instrumented"] = json!(true);
            metadata["capture_status"] = json!("armed");
        }
        metadata
    };
    emit("run_start", metadata);

    if capture_profiles && !pgo_available {
        emit("pgo_error", json!({ "component": "kernel", "reason": "image is not instrumented" }));
        #[cfg(feature = "kernel-bench")]
        return persist_output(&output_id, Vec::new(), false).await;
        #[cfg(not(feature = "kernel-bench"))]
        {
            emit("run_end", json!({ "status": "failed" }));
            return false;
        }
    }

    let unknown: Vec<_> = {
        let registry = suites().lock();
        names.iter().filter(|name| !registry.contains_key(name.as_str())).collect()
    };
    let unknown_tags: Vec<_> = {
        let registry = suites().lock();
        tags.iter().filter(|tag| !registry.values().any(|entry| entry.descriptor.tags.contains(tag))).collect()
    };
    if !unknown.is_empty() || !unknown_tags.is_empty() {
        emit("selection_error", json!({ "unknown_suites": unknown, "unknown_tags": unknown_tags }));
        #[cfg(feature = "kernel-bench")]
        return persist_output(&output_id, Vec::new(), false).await;
        #[cfg(not(feature = "kernel-bench"))]
        {
            emit("run_end", json!({ "status": "failed" }));
            return false;
        }
    }

    #[cfg(feature = "kernel-bench")]
    if benchpack && !trace_selected {
        emit("trace_error", json!({ "reason": "Capture requires one explicit active suite without PGO or tags" }));
        return persist_output(&output_id, Vec::new(), false).await;
    }

    let mut passed = !selected.is_empty();
    for suite in selected {
        let Ok(id) = NEXT_RUN.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1)) else {
            emit("selection_error", json!({ "reason": "Suite handle space exhausted" }));
            passed = false;
            break;
        };
        let handle = BenchRunHandle(id);
        #[cfg(feature = "kernel-bench")]
        let has_regions = if trace_selected {
            match capture::prepare_trace(handle, &suite.name) {
                Ok(recorded) => {
                    TRACE_HANDLE.store(handle.0, Ordering::Release);
                    recorded
                }
                Err(reason) => {
                    capture::abort_trace(handle);
                    emit("trace_error", json!({ "reason": reason }));
                    passed = false;
                    break;
                }
            }
        } else {
            false
        };
        runs().lock().insert(
            handle.0,
            RunState {
                suite: suite.name.clone(),
                #[cfg(feature = "kernel-bench")]
                has_regions,
                ..RunState::default()
            },
        );
        emit(
            "suite_start",
            json!({ "suite": suite.name, "tags": suite.tags }),
        );

        let future = (suite.callback)(handle);
        let modules = PROGRAM_MANAGER.get(0)
            .and_then(|program| program.read().retain_code(&future.code_addresses()).ok());
        let status = if modules.is_some() {
            future.await
        } else {
            drop(future);
            bench_case_fail(handle, "Cannot retain suite future".into());
            BenchSuiteStatus::Failed
        };
        bench_case_end(handle);
        let run = runs().lock().remove(&handle.0).unwrap_or_default();
        #[cfg(feature = "kernel-bench")]
        let trace_error = run.trace_error.or_else(|| {
            (trace_selected && !run.has_regions).then_some("Suite provided no completed capture regions")
        });
        #[cfg(not(feature = "kernel-bench"))]
        let trace_error: Option<&str> = None;
        let suite_passed = status == BenchSuiteStatus::Passed && !run.failed && trace_error.is_none();
        passed &= suite_passed;
        emit(
            "suite_end",
            json!({
                "suite": run.suite,
                "status": if suite_passed { "passed" } else if status == BenchSuiteStatus::Skipped { "skipped" } else { "failed" },
            }),
        );
        #[cfg(feature = "kernel-bench")]
        if trace_selected {
            if let Some(reason) = trace_error {
                if TRACE_HANDLE.swap(0, Ordering::AcqRel) != 0 {
                    capture::abort_trace(handle);
                }
                emit("trace_error", json!({ "reason": reason }));
            } else {
                let result = capture::stage_trace(handle, &output_id, &suite.name, repetition).await;
                TRACE_HANDLE.store(0, Ordering::Release);
                match result {
                    Ok(payload) => emit("trace_ready", payload),
                    Err(reason) => {
                        emit("trace_error", json!({ "reason": reason }));
                        passed = false;
                    }
                }
            }
        }
        drop(modules);
    }

    #[cfg(feature = "kernel-bench")]
    if persist_repetition {
        passed &= persist_next_repetition(repetition).await;
    }
    #[cfg(not(feature = "kernel-bench"))]
    let _ = benchpack;

    #[cfg(feature = "kernel-bench")]
    let profiles = {
        #[cfg(feature = "kernel-pgo")]
        let mut profiles = Vec::new();
        #[cfg(not(feature = "kernel-pgo"))]
        let profiles = Vec::new();
        #[cfg(feature = "kernel-pgo")]
        if capture_profiles {
            if coverage_enabled() {
                let mut profile = Vec::new();
                unsafe { capture_coverage(&mut profile).unwrap() };
                profiles.push((String::from("kernel"), profile));
            }
            let program = PROGRAM_MANAGER.get(0).unwrap();
            let modules = program.read().modules.read().clone();
            for module in modules {
                let (component, capture) = {
                    let module = module.read();
                    let Some(vaddr) = module.exports.iter()
                        .find(|e| e.name == "LeewardPgoCapture")
                        .map(|e| e.vaddr)
                    else {
                        continue;
                    };
                    
                    let capture: unsafe extern "C" fn(&mut Vec<u8>) -> bool =
                        unsafe { transmute(vaddr as *const ()) };
                    (module.title.to_ascii_lowercase(), capture)
                };
                let mut profile = Vec::new();
                if unsafe { capture(&mut profile) } {
                    profiles.push((component, profile));
                }
            }
        }
        profiles
    };

    #[cfg(feature = "kernel-bench")]
    return persist_output(&output_id, profiles, passed).await;
    #[cfg(not(feature = "kernel-bench"))]
    {
        emit("run_end", json!({ "status": if passed { "passed" } else { "failed" } }));
        passed
    }
}

pub async fn run_configured_suites() -> bool {
    let mut names = if cfg!(feature = "kernel-correctness") {
        option_env!("LEEWARD_CORRECTNESS_SUITES")
    } else {
        option_env!("LEEWARD_BENCH_SUITES")
    }
    .unwrap_or("")
    .split(',')
    .filter(|value| !value.is_empty())
    .map(ToString::to_string)
    .collect::<Vec<_>>();
    let mut tags = if cfg!(feature = "kernel-correctness") {
        option_env!("LEEWARD_CORRECTNESS_TAGS")
    } else {
        option_env!("LEEWARD_BENCH_TAGS")
    }
    .unwrap_or("")
    .split(',')
    .filter(|value| !value.is_empty())
    .map(ToString::to_string)
    .collect::<Vec<_>>();
    #[cfg(feature = "kernel-correctness")]
    {
        run_selected_suites_for_repetition(&names, &tags, 1, false, false, false).await
    }
    #[cfg(not(feature = "kernel-correctness"))]
    {
        let benchpack = host_benchpack();
        if let Some(bytes) = host_suites() {
            let Ok(selection) = str::from_utf8(bytes) else {
                emit("run_end", json!({ "status": "failed" }));
                return false;
            };
            names = selection.trim_end_matches('\0').split(';')
                .filter(|name| !name.is_empty()).map(ToString::to_string).collect();
            tags.clear();
            if let Some(bytes) = host_file(b"opt/leeward/bench-tags", 4096) {
                let Ok(selection) = str::from_utf8(&bytes) else {
                    emit("run_end", json!({ "status": "failed" }));
                    return false;
                };
                tags = selection.trim_end_matches('\0').split(';')
                    .filter(|tag| !tag.is_empty()).map(ToString::to_string).collect();
            }
        } else if benchpack {
            emit("trace_error", json!({ "reason": "Missing host suite selection" }));
            emit("run_end", json!({ "status": "failed" }));
            return false;
        }
        let repetition = if benchpack {
            let Some(value) = host_repetition() else {
                emit("trace_error", json!({ "reason": "Missing or invalid host repetition" }));
                emit("run_end", json!({ "status": "failed" }));
                return false;
            };
            value
        } else {
            current_repetition().await
        };
        let capture_profiles = host_file(b"opt/leeward/bench-pgo", 2)
            .is_some_and(|value| value == b"1\0" || value == b"1");
        run_selected_suites_for_repetition(&names, &tags, repetition, true, capture_profiles, benchpack).await
    }
}
