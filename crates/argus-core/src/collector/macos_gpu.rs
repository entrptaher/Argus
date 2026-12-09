//! Per-process GPU time on macOS from `IOAccelerator` user clients.
//!
//! Each user client child of an `IOAccelerator` service carries
//! `IOUserClientCreator` ("pid N, name") and `AppUsage`, an array of
//! dictionaries with cumulative `accumulatedGPUTime` in nanoseconds.
//! `MacGpuSource` deltas that counter between samples and reports the
//! gain as a percentage of the interval, mirroring the Windows source
//! in `gpu_process.rs`: one process's share of one engine's running
//! time, capped at 100, with a zero reading omitted rather than
//! reported. The enumeration follows the live-verified walk in
//! `examples/macos_gpu_probe.rs`.
//!
//! No per-client memory reading is used: an exhaustive live
//! enumeration (`examples/macos_gpuprocess_probe.rs`, every property
//! of the service and of every descendant via
//! `IORegistryEntryCreateCFProperties`) found exactly four client
//! keys — `AppUsage`, `CommandQueueCount`, `CommandQueueCountMax`,
//! `IOUserClientCreator` — and `AppUsage` dictionaries carrying only
//! `API`, `accumulatedGPUTime`, and `lastSubmittedTime`; the
//! `PerformanceStatistics` memory keys (`Alloc system memory`,
//! `In use system memory`, ...) are device-wide, so
//! `memory_available` stays `[false, false]` and `ProcessGpu` memory
//! fields stay `None`.
//! There are no adapter LUIDs or per-engine names in this source
//! either, so `unknown_adapters` is always empty and the engine
//! fields of `ProcessGpu` stay empty; only `util` is filled.
//! ponytail: summed `AppUsage` entries per client and summed client
//! deltas per pid (the existing probe's reading); a pid driving
//! several clients in parallel can sum past one engine's wall time
//! and is then capped at 100 by `utilization`. Ceiling: a per-engine
//! breakdown, if a future macOS source publishes one.

use std::collections::{HashMap, HashSet};
use std::ffi::{CString, CStr, c_char, c_void};
use std::time::Instant;

use crate::gpu_process::{GpuAdapters, ProcessGpu, utilization};

use super::GpuSource;

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOServiceMatching(name: *const c_char) -> *const c_void;
    fn IOServiceGetMatchingServices(
        master_port: u32,
        matching: *const c_void,
        iterator: *mut u32,
    ) -> i32;
    fn IOIteratorNext(iterator: u32) -> u32;
    fn IOObjectRelease(object: u32) -> i32;
    fn IORegistryEntryCreateCFProperty(
        entry: u32,
        key: *const c_void,
        allocator: *const c_void,
        options: u32,
    ) -> *const c_void;
    fn IORegistryEntryGetChildIterator(
        entry: u32,
        plane: *const c_char,
        iterator: *mut u32,
    ) -> i32;
    fn IORegistryEntryGetRegistryEntryID(entry: u32, id: *mut u64) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(
        allocator: *const c_void,
        c_string: *const c_char,
        encoding: u32,
    ) -> *const c_void;
    fn CFStringGetCStringPtr(string: *const c_void, encoding: u32) -> *const c_char;
    fn CFStringGetLength(string: *const c_void) -> isize;
    fn CFStringGetCString(
        string: *const c_void,
        buffer: *mut c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    fn CFDictionaryGetValue(dict: *const c_void, key: *const c_void) -> *const c_void;
    fn CFArrayGetCount(array: *const c_void) -> isize;
    fn CFArrayGetValueAtIndex(array: *const c_void, index: isize) -> *const c_void;
    fn CFNumberGetValue(number: *const c_void, kind: i32, value: *mut c_void) -> u8;
    fn CFGetTypeID(value: *const c_void) -> usize;
    fn CFArrayGetTypeID() -> usize;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFRelease(value: *const c_void);
}

const UTF8: u32 = 0x0800_0100;
const NUMBER_FLOAT64: i32 = 6;
const NUMBER_SINT64: i32 = 4;

/// One `IOAccelerator` user client: registry entry, owning pid, and
/// the client's summed `accumulatedGPUTime` in nanoseconds.
struct ClientReading {
    entry_id: u64,
    pid: u32,
    gpu_ns: u64,
}

/// The previous sample's reading for one client entry.
#[derive(Clone, Copy)]
struct PreviousClient {
    pid: u32,
    gpu_ns: u64,
}

/// Per-process GPU source over the IOAccelerator user clients.
///
/// State is keyed by registry entry ID (the client object), not by
/// pid alone, so a client that exits stops contributing and a reused
/// pid starts as a new client under a new entry ID:
///
/// ```text
/// previous sample: entry ID -> (pid, accumulated ns)
/// current walk:    entry ID -> (pid, accumulated ns)
/// util(pid) = utilization(sum of entry deltas for pid / interval)
/// ```
///
/// A client seen for the first time only sets its baseline, as with
/// the first PDH collection on Windows. `new` takes that baseline
/// reading, so the first `sample` already covers the interval since
/// construction. An entry whose accumulated time decreased (a reset
/// counter) contributes nothing this round and rebaselines.
/// ponytail: the map holds only entries from the last walk, so dead
/// clients are pruned every sample; no pid->process-instance check
/// beyond entry identity and the reset rule above. Ceiling: a
/// birth-time check if entry IDs ever recycle within one interval.
pub struct MacGpuSource {
    unknown: HashSet<u64>,
    previous: HashMap<u64, PreviousClient>,
    previous_at: Option<Instant>,
}

impl MacGpuSource {
    pub fn new() -> Self {
        let at = Instant::now();
        let previous = gpu_clients()
            .into_iter()
            .map(|c| {
                (
                    c.entry_id,
                    PreviousClient {
                        pid: c.pid,
                        gpu_ns: c.gpu_ns,
                    },
                )
            })
            .collect();
        Self {
            unknown: HashSet::new(),
            previous,
            previous_at: Some(at),
        }
    }
}

impl Default for MacGpuSource {
    fn default() -> Self {
        Self::new()
    }
}

impl GpuSource for MacGpuSource {
    fn sample(&mut self) -> HashMap<u32, ProcessGpu> {
        let now = Instant::now();
        let clients = gpu_clients();
        let elapsed_ns = self
            .previous_at
            .map(|at| now.duration_since(at).as_nanos())
            .unwrap_or(0);
        let out = utils_from(&self.previous, &clients, elapsed_ns);
        self.previous = clients
            .into_iter()
            .map(|c| {
                (
                    c.entry_id,
                    PreviousClient {
                        pid: c.pid,
                        gpu_ns: c.gpu_ns,
                    },
                )
            })
            .collect();
        self.previous_at = Some(now);
        out
    }

    fn memory_available(&self) -> [bool; 2] {
        [false, false]
    }

    fn unknown_adapters(&self) -> &HashSet<u64> {
        &self.unknown
    }

    fn set_adapters(&mut self, _adapters: GpuAdapters) {
        // No adapter LUIDs on macOS: every IOAccelerator service's
        // clients count, and there is no listed/ignored split to
        // follow. The baseline stays, as on Windows.
    }
}

/// Utilizations for one sample from the previous and current client
/// readings. Entries new since the previous walk, entries whose
/// counter went backwards, and pids with no gain contribute nothing.
fn utils_from(
    previous: &HashMap<u64, PreviousClient>,
    current: &[ClientReading],
    elapsed_ns: u128,
) -> HashMap<u32, ProcessGpu> {
    let mut out = HashMap::new();
    if elapsed_ns == 0 {
        return out;
    }
    let mut delta_by_pid: HashMap<u32, u64> = HashMap::new();
    for client in current {
        let Some(prev) = previous.get(&client.entry_id) else {
            continue;
        };
        if prev.pid != client.pid {
            continue;
        }
        let gained = client.gpu_ns.saturating_sub(prev.gpu_ns);
        if gained > 0 {
            *delta_by_pid.entry(client.pid).or_default() += gained;
        }
    }
    for (pid, delta_ns) in delta_by_pid {
        let percent = delta_ns as f64 / elapsed_ns as f64 * 100.0;
        if let Some(util) = utilization(percent) {
            out.insert(
                pid,
                ProcessGpu {
                    util,
                    ..Default::default()
                },
            );
        }
    }
    out
}

/// Every user client of every `IOAccelerator` service, in iterator
/// order. A walk interrupted mid-flight yields fewer entries for
/// that sample instead of failing it.
fn gpu_clients() -> Vec<ClientReading> {
    let mut out = Vec::new();
    for service in matching_services() {
        let mut iterator = 0u32;
        let rc = unsafe {
            IORegistryEntryGetChildIterator(service, c"IOService".as_ptr(), &mut iterator)
        };
        if rc != 0 {
            unsafe { IOObjectRelease(service) };
            continue;
        }
        loop {
            let child = unsafe { IOIteratorNext(iterator) };
            if child == 0 {
                break;
            }
            if let Some(client) = client_of(child) {
                out.push(client);
            }
            unsafe { IOObjectRelease(child) };
        }
        unsafe { IOObjectRelease(iterator) };
        unsafe { IOObjectRelease(service) };
    }
    out
}

fn client_of(child: u32) -> Option<ClientReading> {
    let creator_prop = property(child, "IOUserClientCreator")?;
    let creator = cf_string(creator_prop);
    unsafe { CFRelease(creator_prop) };
    let pid = u32::try_from(creator.as_deref().and_then(parse_creator)?).ok()?;
    let mut id = 0u64;
    if unsafe { IORegistryEntryGetRegistryEntryID(child, &mut id) } != 0 {
        return None;
    }
    let mut gpu_ns = 0u64;
    if let Some(usage) = property(child, "AppUsage") {
        if is_type(usage, unsafe { CFArrayGetTypeID() }) {
            let count = unsafe { CFArrayGetCount(usage) };
            for index in 0..count.max(0) {
                let item = unsafe { CFArrayGetValueAtIndex(usage, index) };
                if item.is_null() || !is_type(item, unsafe { CFDictionaryGetTypeID() }) {
                    continue;
                }
                if let Some(ns) = dict_f64(item, "accumulatedGPUTime")
                    && ns.is_finite()
                    && ns >= 0.0
                {
                    gpu_ns = gpu_ns.saturating_add(ns as u64);
                }
            }
        }
        unsafe { CFRelease(usage) };
    }
    Some(ClientReading {
        entry_id: id,
        pid,
        gpu_ns,
    })
}

fn matching_services() -> Vec<u32> {
    let matching = unsafe { IOServiceMatching(c"IOAccelerator".as_ptr()) };
    if matching.is_null() {
        return Vec::new();
    }
    let mut iterator = 0u32;
    // Takes ownership of the matching dictionary either way.
    if unsafe { IOServiceGetMatchingServices(0, matching, &mut iterator) } != 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    loop {
        let entry = unsafe { IOIteratorNext(iterator) };
        if entry == 0 {
            break;
        }
        out.push(entry);
    }
    unsafe { IOObjectRelease(iterator) };
    // Callers release each entry.
    out
}

fn property(entry: u32, key: &str) -> Option<*const c_void> {
    let key = cf_create_string(key)?;
    let value = unsafe { IORegistryEntryCreateCFProperty(entry, key, std::ptr::null(), 0) };
    unsafe { CFRelease(key) };
    (!value.is_null()).then_some(value)
}

fn dict_f64(dict: *const c_void, key: &str) -> Option<f64> {
    let key = cf_create_string(key)?;
    let value = unsafe { CFDictionaryGetValue(dict, key) };
    unsafe { CFRelease(key) };
    (!value.is_null()).then(|| number_f64(value)).flatten()
}

fn number_f64(value: *const c_void) -> Option<f64> {
    if value.is_null() || !is_type(value, unsafe { CFNumberGetTypeID() }) {
        return None;
    }
    let mut as_float = 0.0f64;
    if unsafe {
        CFNumberGetValue(
            value,
            NUMBER_FLOAT64,
            std::ptr::addr_of_mut!(as_float).cast(),
        )
    } != 0
    {
        return Some(as_float);
    }
    let mut as_int = 0i64;
    (unsafe { CFNumberGetValue(value, NUMBER_SINT64, std::ptr::addr_of_mut!(as_int).cast()) } != 0)
        .then_some(as_int as f64)
}

fn is_type(value: *const c_void, type_id: usize) -> bool {
    !value.is_null() && unsafe { CFGetTypeID(value) } == type_id
}

fn cf_string(value: *const c_void) -> Option<String> {
    if value.is_null() || !is_type(value, unsafe { CFStringGetTypeID() }) {
        return None;
    }
    let fast = unsafe { CFStringGetCStringPtr(value, UTF8) };
    if !fast.is_null() {
        return Some(unsafe { CStr::from_ptr(fast) }.to_string_lossy().into_owned());
    }
    let len = unsafe { CFStringGetLength(value) };
    if len < 0 {
        return None;
    }
    let mut buf = vec![0u8; len as usize + 1];
    let ok = unsafe {
        CFStringGetCString(value, buf.as_mut_ptr().cast(), buf.len() as isize, UTF8)
    };
    (ok != 0).then(|| {
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    })
}

fn cf_create_string(text: &str) -> Option<*const c_void> {
    let c_text = CString::new(text).ok()?;
    let created =
        unsafe { CFStringCreateWithCString(std::ptr::null(), c_text.as_ptr(), UTF8) };
    (!created.is_null()).then_some(created)
}

/// `IOUserClientCreator` reads `pid 1234, procname` (the name may be
/// absent or carry commas of its own; only the pid is read).
fn parse_creator(text: &str) -> Option<i32> {
    let rest = text.strip_prefix("pid ")?;
    let pid = rest.split_once(',').map_or(rest, |(pid, _)| pid);
    pid.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(entry_id: u64, pid: u32, gpu_ns: u64) -> ClientReading {
        ClientReading {
            entry_id,
            pid,
            gpu_ns,
        }
    }

    #[test]
    fn deltas_sum_per_pid_skip_new_and_reset_and_cap_at_100() {
        let previous: HashMap<u64, PreviousClient> = HashMap::from([
            (1, PreviousClient { pid: 7, gpu_ns: 1_000_000_000 }),
            (2, PreviousClient { pid: 7, gpu_ns: 500_000_000 }),
            (3, PreviousClient { pid: 8, gpu_ns: 2_000_000_000 }),
        ]);
        let one_second_ns = 1_000_000_000u128;
        let current = [
            // Entries 1+2 of pid 7 gain 0.5 s of GPU time in 1 s: 50%.
            reading(1, 7, 1_250_000_000),
            reading(2, 7, 750_000_000),
            // Entry 3 went backwards (reset): no reading this round.
            reading(3, 8, 10),
            // Entry 4 is new since the baseline: no reading yet.
            reading(4, 9, 900_000_000),
        ];
        let utils = utils_from(&previous, &current, one_second_ns);
        assert_eq!(utils.len(), 1);
        assert_eq!(utils[&7].util, 50.0);
        assert!(utils[&7].dedicated.is_none() && utils[&7].shared.is_none());

        // A counter that gained more than the whole interval caps at 100,
        // the Windows `utilization` bound for one engine.
        let current = [reading(1, 7, 9_000_000_000)];
        let utils = utils_from(&previous, &current, one_second_ns);
        assert_eq!(utils[&7].util, 100.0);

        // Entry ID reused by another pid never credits the old pid.
        let current = [reading(1, 42, 9_000_000_000)];
        assert!(utils_from(&previous, &current, one_second_ns).is_empty());

        // No elapsed interval, no reading.
        assert!(utils_from(&previous, &current, 0).is_empty());
    }

    #[test]
    fn creator_pid_parses_with_and_without_name() {
        assert_eq!(parse_creator("pid 1234, WindowServer"), Some(1234));
        assert_eq!(parse_creator("pid 42"), Some(42));
        assert_eq!(parse_creator("pid 7, name, with, commas"), Some(7));
        assert_eq!(parse_creator("something else"), None);
    }
}
