//! Criterion measurement in CPU cycles (user and kernel) of the bench thread.
//! Linux reads a `perf_event_open` counter on the PMU of the thread's core;
//! other targets fall back to nanoseconds.

use criterion::Throughput;
use criterion::measurement::{Measurement, ValueFormatter};

/// The measurement every bench target runs under: see the module docs.
pub struct Cycles;

impl Measurement for Cycles {
    type Intermediate = u64;
    type Value = u64;

    fn start(&self) -> u64 {
        now()
    }

    fn end(&self, start: u64) -> u64 {
        now() - start
    }

    fn add(&self, v1: &u64, v2: &u64) -> u64 {
        v1 + v2
    }

    fn zero(&self) -> u64 {
        0
    }

    #[allow(clippy::cast_precision_loss)]
    fn to_f64(&self, value: &u64) -> f64 {
        *value as f64
    }

    fn formatter(&self) -> &dyn ValueFormatter {
        &CountFormatter
    }
}

/// Current reading of the calling thread's counter. Only differences between
/// two readings on one thread mean anything.
pub fn now() -> u64 {
    counter::read()
}

struct CountFormatter;

impl ValueFormatter for CountFormatter {
    fn scale_values(&self, typical_value: f64, values: &mut [f64]) -> &'static str {
        let [unit, kilo, mega, giga] = counter::UNITS;
        let (factor, unit) = if typical_value < 1e3 {
            (1.0, unit)
        } else if typical_value < 1e6 {
            (1e-3, kilo)
        } else if typical_value < 1e9 {
            (1e-6, mega)
        } else {
            (1e-9, giga)
        };
        for value in values {
            *value *= factor;
        }
        unit
    }

    #[allow(clippy::cast_precision_loss)]
    fn scale_throughputs(
        &self,
        _typical_value: f64,
        throughput: &Throughput,
        values: &mut [f64],
    ) -> &'static str {
        let (count, unit) = match *throughput {
            Throughput::Elements(n) => (n, counter::PER_ELEMENT),
            Throughput::Bytes(n) | Throughput::BytesDecimal(n) => (n, counter::PER_BYTE),
        };
        for value in values {
            *value /= count as f64;
        }
        unit
    }

    fn scale_for_machines(&self, _values: &mut [f64]) -> &'static str {
        counter::UNITS[0]
    }
}

#[cfg(target_os = "linux")]
mod counter {
    use std::fs;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    pub const UNITS: [&str; 4] = ["cycles", "Kcycles", "Mcycles", "Gcycles"];
    pub const PER_ELEMENT: &str = "cycles/elem";
    pub const PER_BYTE: &str = "cycles/B";

    const PERF_TYPE_HARDWARE: u32 = 0;
    const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;
    /// `PERF_ATTR_SIZE_VER0`: the kernel zero-extends every later field.
    const ATTR_SIZE_VER0: u32 = 64;
    const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 1 << 3;
    const PERF_FORMAT_TOTAL_TIME_ENABLED: u64 = 1 << 0;
    const PERF_FORMAT_TOTAL_TIME_RUNNING: u64 = 1 << 1;
    const FLAG_PINNED: u64 = 1 << 2;
    const FLAG_EXCLUDE_HV: u64 = 1 << 6;
    const EVENT_SOURCES: &str = "/sys/bus/event_source/devices";

    /// The `PERF_ATTR_SIZE_VER0` prefix of `struct perf_event_attr`.
    #[repr(C)]
    struct PerfEventAttr {
        kind: u32,
        size: u32,
        config: u64,
        sample_period: u64,
        sample_type: u64,
        read_format: u64,
        flags: u64,
        wakeup_events: u32,
        bp_type: u32,
        config1: u64,
    }

    thread_local! {
        static COUNTER: OwnedFd = open();
    }

    pub fn read() -> u64 {
        COUNTER.with(|fd| {
            // `[value, time_enabled, time_running]` for the read format below.
            let mut buf = [0u64; 3];
            // SAFETY: `buf` is a writable 24-byte buffer, the exact size of
            // one read under `PERF_FORMAT_TOTAL_TIME_{ENABLED,RUNNING}`.
            let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), 24) };
            assert_eq!(n, 24, "cycle counter read failed");
            let [count, enabled, running] = buf;
            // The event stops counting, without erroring, whenever the thread
            // runs on a CPU its PMU does not cover.
            assert_eq!(
                enabled, running,
                "cycle counter missed time: the thread ran on a CPU its PMU does \
                 not count; pin it to one core, as scripts/bench.sh does"
            );
            count
        })
    }

    /// Opens a cycle counter for the calling thread on the PMU of the CPU it
    /// runs on, counting user and kernel mode so page faults and allocator
    /// syscalls stay in the measurement.
    fn open() -> OwnedFd {
        // SAFETY: `sched_getcpu` has no preconditions.
        let cpu = unsafe { libc::sched_getcpu() };
        let cpu = usize::try_from(cpu).expect("sched_getcpu failed");
        let pmus = core_pmus();
        // Only a machine with several core PMUs needs the extended hardware
        // type, which older kernels reject; one PMU takes the generic event.
        let config = match pmus.iter().find(|pmu| pmu.cpus.contains(&cpu)) {
            Some(pmu) if pmus.len() > 1 => u64::from(pmu.kind) << 32 | PERF_COUNT_HW_CPU_CYCLES,
            _ => PERF_COUNT_HW_CPU_CYCLES,
        };
        let attr = PerfEventAttr {
            kind: PERF_TYPE_HARDWARE,
            size: ATTR_SIZE_VER0,
            config,
            sample_period: 0,
            sample_type: 0,
            read_format: PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
            flags: FLAG_PINNED | FLAG_EXCLUDE_HV,
            wakeup_events: 0,
            bp_type: 0,
            config1: 0,
        };
        // SAFETY: `attr` is a valid VER0 attribute that outlives the call;
        // pid 0 and cpu -1 count the calling thread on any CPU.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &raw const attr,
                0,
                -1,
                -1,
                PERF_FLAG_FD_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            panic!(
                "perf_event_open(cycles, config {config:#x}) on CPU {cpu} failed: {err}; \
                 counting kernel cycles needs /proc/sys/kernel/perf_event_paranoid <= 1"
            );
        }
        let fd = i32::try_from(fd).expect("perf_event_open returned an fd past i32");
        // SAFETY: the syscall returned a new fd that nothing else owns.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    struct CorePmu {
        kind: u32,
        cpus: Vec<usize>,
    }

    /// PMUs that publish a `cpus` list. The kernel ABI gives that file to
    /// core PMUs only; uncore PMUs publish `cpumask` instead.
    fn core_pmus() -> Vec<CorePmu> {
        let Ok(entries) = fs::read_dir(EVENT_SOURCES) else {
            return Vec::new();
        };
        entries
            .filter_map(|entry| {
                let dir = entry.ok()?.path();
                let cpus = parse_cpu_list(&fs::read_to_string(dir.join("cpus")).ok()?)?;
                let kind = fs::read_to_string(dir.join("type"))
                    .ok()?
                    .trim()
                    .parse()
                    .ok()?;
                Some(CorePmu { kind, cpus })
            })
            .collect()
    }

    /// Parses a kernel CPU list such as `0-4,10-14`.
    fn parse_cpu_list(list: &str) -> Option<Vec<usize>> {
        let mut cpus = Vec::new();
        for range in list.trim().split(',').filter(|r| !r.is_empty()) {
            let (lo, hi) = range.split_once('-').unwrap_or((range, range));
            cpus.extend(lo.parse::<usize>().ok()?..=hi.parse().ok()?);
        }
        Some(cpus)
    }
}

#[cfg(not(target_os = "linux"))]
mod counter {
    use std::sync::OnceLock;
    use std::time::Instant;

    pub const UNITS: [&str; 4] = ["ns", "µs", "ms", "s"];
    pub const PER_ELEMENT: &str = "ns/elem";
    pub const PER_BYTE: &str = "ns/B";

    pub fn read() -> u64 {
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        let nanos = EPOCH.get_or_init(Instant::now).elapsed().as_nanos();
        u64::try_from(nanos).expect("bench ran for more than 584 years")
    }
}
