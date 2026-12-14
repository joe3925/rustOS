use alloc::format;
use alloc::collections::btree_map::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use crate::console::_print_atomic;
use crate::platform::{ActivePlatform, CpuPlatform};
use kernel_types::benchmark::{
    BenchMetricDirection, BenchMetricUnit, BenchRunHandle, BenchSuiteDescriptor, BenchSuiteStatus,
};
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
use kernel_types::fs::{OpenFlags, Path};
#[cfg(feature = "kernel-bench")]
use serde_json::to_vec;
#[cfg(feature = "kernel-bench")]
use super::boot_state::persist_next_repetition;
#[cfg(feature = "kernel-bench")]
#[cfg(feature = "kernel-pgo")]
use core::mem::transmute;
#[cfg(feature = "kernel-bench")]
#[cfg(feature = "kernel-pgo")]
use crate::executable::program::PROGRAM_MANAGER;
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
    case: Option<String>,
    failed: bool,
    case_failed: bool,
    sample_index: BTreeMap<(String, String), u64>,
}

static SUITES: Once<Mutex<BTreeMap<String, BenchSuiteDescriptor>>> = Once::new();
static RUNS: Once<Mutex<BTreeMap<u32, RunState>>> = Once::new();
static NEXT_RUN: AtomicU32 = AtomicU32::new(1);
#[cfg(feature = "kernel-bench")]
static OUTPUT_EVENTS: Mutex<Option<Vec<Value>>> = Mutex::new(None);

fn suites() -> &'static Mutex<BTreeMap<String, BenchSuiteDescriptor>> {
    SUITES.call_once(|| Mutex::new(BTreeMap::new()))
}

fn runs() -> &'static Mutex<BTreeMap<u32, RunState>> {
    RUNS.call_once(|| Mutex::new(BTreeMap::new()))
}

fn emit(kind: &str, payload: Value) {
    #[cfg(feature = "kernel-bench")]
    if let Some(events) = OUTPUT_EVENTS.lock().as_mut() {
        events.push(json!({ "kind": kind, "payload": &payload }));
        if !matches!(kind, "run_start" | "suite_start" | "suite_end" | "case_failure" | "selection_error" | "pgo_error") {
            return;
        }
    }
    let prefix = if cfg!(feature = "kernel-correctness") {
        "RUSTOS_CORRECTNESS"
    } else {
        "RUSTOS_BENCH"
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

    let mut registry = suites().lock();
    if registry.contains_key(&descriptor.name) {
        return false;
    }
    registry.insert(descriptor.name.clone(), descriptor);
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
            return false;
        }
        run.case = Some(case.clone());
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
        json!({ "suite": suite, "case": case, "reason": reason }),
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
            .entry((case.clone(), metric.clone()))
            .or_insert(0);
        let current = *sample;
        *sample = sample.saturating_add(1);
        (run.suite.clone(), case, current)
    };

    emit(
        "measurement",
        json!({
            "suite": suite,
            "case": case,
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
    let finished = {
        let mut active = runs().lock();
        active.get_mut(&handle.0).and_then(|run| {
            run.case
                .take()
                .map(|case| (run.suite.clone(), case, run.case_failed))
        })
    };
    if let Some((suite, case, failed)) = finished {
        emit(
            "case_end",
            json!({ "suite": suite, "case": case, "status": if failed { "failed" } else { "passed" } }),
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
                "schema": "rustos.bench-disk.v1",
                "output_id": output_id,
            });
            report["events"] = Value::Array(events);
            to_vec(&report)
                .map_err(|error| format!("Cannot encode benchmark results: {error}"))?
        };
        files.push((String::from("results.json"), report));

        for (name, bytes) in files {
            let path = Path::from_string(&format!("{directory}\\{name}")).map_err(|error| format!("file path: {error:?}"))?;
            let mut file = File::open(&path, &[OpenFlags::CreateNew, OpenFlags::ReadWrite]).await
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
                Ok(())
            }.await;
            let closed = file.close().await;
            written?;
            closed.map_err(|error| format!("Cannot close {name}: {error:?}"))?;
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
) -> bool {
    #[cfg(feature = "kernel-bench")]
    let output_id = {
        let id = match host_file(b"opt/rustos/bench-output", 128) {
            Some(bytes) => String::from_utf8(bytes).unwrap_or_default().trim_end_matches('\0').to_string(),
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
        .filter(|suite| matches_selection(suite, names, tags))
        .filter(|suite| capture_profiles || usize::from(suite.independent_boots) >= repetition)
        .cloned()
        .collect();

    #[cfg(feature = "kernel-pgo")]
    let pgo_available = coverage_enabled();
    #[cfg(not(feature = "kernel-pgo"))]
    let pgo_available = false;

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
        tags.iter().filter(|tag| !registry.values().any(|suite| suite.tags.contains(tag))).collect()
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

    let mut passed = !selected.is_empty();
    for suite in selected {
        let handle = BenchRunHandle(NEXT_RUN.fetch_add(1, Ordering::Relaxed));
        runs().lock().insert(
            handle.0,
            RunState {
                suite: suite.name.clone(),
                ..RunState::default()
            },
        );
        emit(
            "suite_start",
            json!({ "suite": suite.name, "tags": suite.tags }),
        );

        let status = (suite.callback)(handle).await;
        bench_case_end(handle);
        let run = runs().lock().remove(&handle.0).unwrap_or_default();
        let suite_passed = status == BenchSuiteStatus::Passed && !run.failed;
        passed &= suite_passed;
        emit(
            "suite_end",
            json!({
                "suite": run.suite,
                "status": if suite_passed { "passed" } else if status == BenchSuiteStatus::Skipped { "skipped" } else { "failed" },
            }),
        );
    }

    #[cfg(feature = "kernel-bench")]
    if persist_repetition {
        passed &= persist_next_repetition(repetition).await;
    }
    #[cfg(not(feature = "kernel-bench"))]
    let _ = persist_repetition;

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
                        .find(|e| e.name == "RustosPgoCapture")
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

pub async fn run_selected_suites(names: &[String], tags: &[String]) -> bool {
    run_selected_suites_for_repetition(names, tags, 1, false, false).await
}

pub async fn run_configured_suites() -> bool {
    let mut names = if cfg!(feature = "kernel-correctness") {
        option_env!("RUSTOS_CORRECTNESS_SUITES")
    } else {
        option_env!("RUSTOS_BENCH_SUITES")
    }
    .unwrap_or("")
    .split(',')
    .filter(|value| !value.is_empty())
    .map(ToString::to_string)
    .collect::<Vec<_>>();
    let mut tags = if cfg!(feature = "kernel-correctness") {
        option_env!("RUSTOS_CORRECTNESS_TAGS")
    } else {
        option_env!("RUSTOS_BENCH_TAGS")
    }
    .unwrap_or("")
    .split(',')
    .filter(|value| !value.is_empty())
    .map(ToString::to_string)
    .collect::<Vec<_>>();
    #[cfg(feature = "kernel-correctness")]
    {
        run_selected_suites_for_repetition(&names, &tags, 1, false, false).await
    }
    #[cfg(not(feature = "kernel-correctness"))]
    {
        if let Some(bytes) = host_file(b"opt/rustos/bench-suites", 4096) {
            let Ok(selection) = str::from_utf8(&bytes) else {
                emit("run_end", json!({ "status": "failed" }));
                return false;
            };
            names = selection.trim_end_matches('\0').split(';')
                .filter(|name| !name.is_empty()).map(ToString::to_string).collect();
            tags.clear();
            if let Some(bytes) = host_file(b"opt/rustos/bench-tags", 4096) {
                let Ok(selection) = str::from_utf8(&bytes) else {
                    emit("run_end", json!({ "status": "failed" }));
                    return false;
                };
                tags = selection.trim_end_matches('\0').split(';')
                    .filter(|tag| !tag.is_empty()).map(ToString::to_string).collect();
            }
        }
        let repetition = current_repetition().await;
        let capture_profiles = host_file(b"opt/rustos/bench-pgo", 2)
            .is_some_and(|value| value == b"1\0" || value == b"1");
        run_selected_suites_for_repetition(&names, &tags, repetition, true, capture_profiles).await
    }
}
