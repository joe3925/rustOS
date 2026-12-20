use super::boot_state::{host_benchpack, host_suites};
use super::{bench_case_end, bench_case_fail, bench_case_start, bench_measure, capture};
use crate::platform::{ActivePlatform, TimerPlatform};
use crate::println;
use crate::structs::stopwatch::Stopwatch;
use alloc::format;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_types::async_ffi::{AbiFuture, FutureExt};
use kernel_types::benchmark::{BenchMetricDirection, BenchMetricUnit, BenchRunHandle, BenchSuiteStatus};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Entry,
    Framebuffer,
    BootProcessor,
    Dma,
    Calibration,
    Stopwatch,
    SecondaryCpus,
    WaitForCpus,
    PeriodicTimer,
    FirstTask,
    Runtime,
    CaptureSetup,
    Drivers,
    MapDrivers,
    PatchImports,
    PublishDrivers,
    DriverEntry,
    Root,
    Pci,
    PciDone,
    Virtio,
    VirtioStarted,
    Volume,
    VolumeDone,
    Registry,
    Mounted,
}

const COUNT: usize = Phase::Mounted as usize + 1;
const CASE: &str = "system-volume";
const PENDING: BenchRunHandle = BenchRunHandle(0);
static TICKS: [AtomicU64; COUNT] = [const { AtomicU64::new(0) }; COUNT];
static TOKEN: AtomicU64 = AtomicU64::new(0);

impl Phase {
    pub(crate) fn mark(self) {
        let now = ActivePlatform::ordered_cycle_counter();
        if TICKS[self as usize].compare_exchange(0, now, Ordering::Release, Ordering::Relaxed).is_err() {
            return;
        }
        if self == Self::CaptureSetup && host_benchpack()
            && matches!(host_suites(), Some(b"boot" | b"boot\0"))
        {
            if let Err(error) = capture::allocate_trace(PENDING, "boot") {
                println!("Cannot allocate boot trace: {error}");
                return;
            }
            let token = capture::begin_region(PENDING, CASE, "drivers-to-mount", 0);
            TOKEN.store(token, Ordering::Release);
        } else if self == Self::Mounted {
            let token = TOKEN.swap(0, Ordering::AcqRel);
            if token != 0 {
                capture::end_region(PENDING, token);
            }
        }
    }
}

pub(super) extern "C" fn suite(handle: BenchRunHandle) -> AbiFuture<'static, BenchSuiteStatus> {
    async move {
        if !bench_case_start(handle, CASE.into()) {
            return BenchSuiteStatus::Failed;
        }
        let ticks = TICKS.each_ref().map(|tick| tick.load(Ordering::Acquire));
        let required = [
            ("kernel", Phase::Entry, Phase::Mounted),
            ("pre-stopwatch", Phase::Entry, Phase::Stopwatch),
            ("stopwatch", Phase::Stopwatch, Phase::Mounted),
            ("early-init", Phase::Entry, Phase::Framebuffer),
            ("framebuffer", Phase::Framebuffer, Phase::BootProcessor),
            ("boot-processor", Phase::BootProcessor, Phase::Dma),
            ("dma", Phase::Dma, Phase::Calibration),
            ("calibration", Phase::Calibration, Phase::Stopwatch),
            ("scheduler", Phase::Stopwatch, Phase::SecondaryCpus),
            ("secondary-cpus", Phase::SecondaryCpus, Phase::WaitForCpus),
            ("cpu-wait", Phase::WaitForCpus, Phase::PeriodicTimer),
            ("periodic-timer", Phase::PeriodicTimer, Phase::FirstTask),
            ("first-task", Phase::FirstTask, Phase::Runtime),
            ("runtime", Phase::Runtime, Phase::CaptureSetup),
            ("capture-setup", Phase::CaptureSetup, Phase::Drivers),
            ("boot-drivers", Phase::Drivers, Phase::Root),
            ("driver-parse", Phase::Drivers, Phase::MapDrivers),
            ("driver-map", Phase::MapDrivers, Phase::PatchImports),
            ("driver-imports", Phase::PatchImports, Phase::PublishDrivers),
            ("driver-publish", Phase::PublishDrivers, Phase::DriverEntry),
            ("driver-entry", Phase::DriverEntry, Phase::Root),
            ("device-discovery", Phase::Root, Phase::Registry),
            ("registry", Phase::Registry, Phase::Mounted),
        ];
        let devices = [
            ("root-to-pci", Phase::Root, Phase::Pci),
            ("pci-enumeration", Phase::Pci, Phase::PciDone),
            ("pci-to-volume", Phase::PciDone, Phase::Volume),
            ("virtio-start", Phase::Virtio, Phase::VirtioStarted),
            ("volume-enumeration", Phase::Volume, Phase::VolumeDone),
            ("filesystem", Phase::VolumeDone, Phase::Registry),
        ];
        let observed = devices.into_iter().filter(|&(_, start, end)| {
            let from = ticks[start as usize];
            from != 0 && ticks[end as usize] >= from
        });
        for (name, start, end) in required.into_iter().chain(observed) {
            let from = ticks[start as usize];
            let to = ticks[end as usize];
            if from == 0 || to < from || !bench_measure(
                handle,
                name.into(),
                Stopwatch::from_cycles(to - from).as_nanos() as f64,
                BenchMetricUnit::Nanoseconds,
                BenchMetricDirection::LowerIsBetter,
            ) {
                bench_case_fail(handle, format!("Invalid boot interval {name}: {from}..{to}"));
                return BenchSuiteStatus::Failed;
            }
        }
        bench_case_end(handle);
        BenchSuiteStatus::Passed
    }
    .into_abi()
}
