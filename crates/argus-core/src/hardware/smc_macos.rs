//! macOS sensor reads behind the shared `Hardware` model, hand-written FFI
//! with no new dependency.
//!
//! Research notes (2026-12, this machine: Apple M4, macOS 27.2.1):
//! - The `apple-smc` crate does not exist on crates.io. `smc-lib` 0.1.2
//!   exists (2026-02) but pulls `objc2-io-kit`; the read-only subset needed
//!   here is small, so the IOKit SMC protocol is mirrored directly,
//!   following the approach of macmon (github.com/vladkens/macmon), which
//!   reads SMC float keys and IOReport energy counters unprivileged.
//! - SMC: `IOServiceMatching("AppleSMC")` yields an `AppleSMCKeysEndpoint`
//!   service on Apple Silicon; opening it and speaking selector 2 with the
//!   classic 80-byte `SMCKeyData` works as a standard user. This M4 exposes
//!   1369 keys: float temperature keys (`Tp*`, `Te*`, `Ts*` for CPU, `Tg*`
//!   for GPU), one fan (`FNum` = 1, `F0Ac`/`F0Mx` as `flt `), SMC power keys
//!   (`PSTR` system total, `PZD1` DRAM). The Intel-era keys (`TC0H` etc.)
//!   are absent (result 132).
//! - Power: IOReport `Energy Model` counters. On macOS 27 the `mJ`
//!   counters (`CPU Energy`, `DRAM`, ...) stay frozen at a zero delta while
//!   the `nJ` `GPU Energy` counter advances; macmon documents the same
//!   freeze. CPU power therefore falls back to the PMP `Energy` occupancy
//!   histograms (`EACC0`/`PACC0`, weighted bin average). A zero delta over
//!   a real interval is reported as no reading, never as 0 W, and catch-up
//!   spikes are dropped against the SMC system total.
//!   ponytail: CLPC counters would avoid the histogram fallback, but their
//!   IDs are per-chip and macmon discovers them by parsing kernel tables;
//!   not attempted here. Ceiling: add CLPC synthesis if a stable ID source
//!   appears.
//! - Nothing here writes to SMC keys; only read commands are sent.

use std::collections::HashMap;
use std::ffi::CString;
use std::os::raw::{c_char, c_void};
use std::ptr::{null, null_mut};
use std::time::Instant;

type CFTypeRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFMutableDictionaryRef = *mut c_void;
type CFArrayRef = *const c_void;
type CFStringRef = *const c_void;
type CFAllocatorRef = *const c_void;

const UTF8: u32 = 0x0800_0100; // kCFStringEncodingUTF8

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithBytesNoCopy(
        alloc: CFAllocatorRef,
        bytes: *const u8,
        len: isize,
        encoding: u32,
        is_external: u8,
        allocator: CFAllocatorRef,
    ) -> CFStringRef;
    fn CFStringGetCString(s: CFStringRef, buf: *mut c_char, size: isize, encoding: u32) -> u8;
    fn CFDictionaryGetCount(d: CFDictionaryRef) -> isize;
    fn CFDictionaryGetValue(d: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
    fn CFDictionaryCreateMutableCopy(
        alloc: CFAllocatorRef,
        cap: isize,
        d: CFDictionaryRef,
    ) -> CFMutableDictionaryRef;
    fn CFDictionarySetValue(d: CFMutableDictionaryRef, key: CFTypeRef, value: CFTypeRef);
    fn CFArrayGetCount(a: CFArrayRef) -> isize;
    fn CFArrayGetValueAtIndex(a: CFArrayRef, i: isize) -> CFTypeRef;
    fn CFArrayCreateMutable(
        alloc: CFAllocatorRef,
        cap: isize,
        callbacks: *const c_void,
    ) -> *mut c_void;
    fn CFArrayAppendValue(a: *mut c_void, value: CFTypeRef);
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOServiceMatching(name: *const c_char) -> *const c_void;
    fn mach_task_self() -> u32;
    fn IOServiceGetMatchingServices(
        main_port: u32,
        matching: CFDictionaryRef,
        existing: *mut u32,
    ) -> i32;
    fn IOIteratorNext(it: u32) -> u32;
    fn IORegistryEntryGetName(entry: u32, name: *mut c_char) -> i32;
    fn IOServiceOpen(device: u32, task: u32, ty: u32, conn: *mut u32) -> i32;
    fn IOServiceClose(conn: u32) -> i32;
    fn IOObjectRelease(obj: u32) -> i32;
    fn IOConnectCallStructMethod(
        conn: u32,
        selector: u32,
        input: *const c_void,
        input_size: usize,
        output: *mut c_void,
        output_size: *mut usize,
    ) -> i32;
}

#[link(name = "IOReport", kind = "dylib")]
unsafe extern "C" {
    fn IOReportCopyAllChannels(a: u64, b: u64) -> CFDictionaryRef;
    fn IOReportCreateSubscription(
        a: CFTypeRef,
        b: CFMutableDictionaryRef,
        c: *mut CFMutableDictionaryRef,
        d: u64,
        e: CFTypeRef,
    ) -> CFTypeRef;
    fn IOReportCreateSamples(
        sub: CFTypeRef,
        chan: CFMutableDictionaryRef,
        e: CFTypeRef,
    ) -> CFDictionaryRef;
    fn IOReportCreateSamplesDelta(
        a: CFDictionaryRef,
        b: CFDictionaryRef,
        e: CFTypeRef,
    ) -> CFDictionaryRef;
    fn IOReportChannelGetGroup(item: CFDictionaryRef) -> CFStringRef;
    fn IOReportChannelGetSubGroup(item: CFDictionaryRef) -> CFStringRef;
    fn IOReportChannelGetChannelName(item: CFDictionaryRef) -> CFStringRef;
    fn IOReportChannelGetUnitLabel(item: CFDictionaryRef) -> CFStringRef;
    fn IOReportSimpleGetIntegerValue(item: CFDictionaryRef, idx: i32) -> i64;
    fn IOReportStateGetCount(item: CFDictionaryRef) -> i32;
    fn IOReportStateGetNameForIndex(item: CFDictionaryRef, idx: i32) -> CFStringRef;
    fn IOReportStateGetResidency(item: CFDictionaryRef, idx: i32) -> i64;
}

unsafe extern "C" {
    static kCFAllocatorDefault: CFAllocatorRef;
    static kCFAllocatorNull: CFAllocatorRef;
    static kCFTypeArrayCallBacks: c_void;
}

fn cfstr(s: &str) -> CFStringRef {
    // NoCopy with the null allocator: the bytes are not owned or freed, and
    // callers release the string object right after use.
    unsafe {
        CFStringCreateWithBytesNoCopy(
            kCFAllocatorDefault,
            s.as_ptr(),
            s.len() as isize,
            UTF8,
            0,
            kCFAllocatorNull,
        )
    }
}

fn from_cfstr(s: CFStringRef) -> String {
    if s.is_null() {
        return String::new();
    }
    let mut buf = vec![0u8; 256];
    let ok = unsafe {
        CFStringGetCString(s, buf.as_mut_ptr().cast(), buf.len() as isize, UTF8)
    };
    if ok == 0 {
        return String::new();
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn dict_get(dict: CFDictionaryRef, key: &str) -> CFTypeRef {
    let k = cfstr(key);
    let v = unsafe { CFDictionaryGetValue(dict, k) };
    unsafe { CFRelease(k) };
    v
}

// ---- SMC ----

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct KeyDataVer {
    major: u8,
    minor: u8,
    build: u8,
    reserved: u8,
    release: u16,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct PLimitData {
    version: u16,
    length: u16,
    cpu: u32,
    gpu: u32,
    mem: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct KeyInfo {
    data_size: u32,
    data_type: u32,
    attributes: u8,
}

/// The 80-byte SMCKeyData payload of the AppleSMC user client (selector 2).
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct KeyData {
    key: u32,
    vers: KeyDataVer,
    p_limit: PLimitData,
    key_info: KeyInfo,
    result: u8,
    status: u8,
    data8: u8,
    data32: u32,
    bytes: [u8; 32],
}

const SMC_CMD_READ_BYTES: u8 = 5;
const SMC_CMD_READ_INDEX: u8 = 8;
const SMC_CMD_READ_KEYINFO: u8 = 9;
const SMC_SELECTOR: u32 = 2;

fn fourcc(s: &str) -> u32 {
    s.bytes().fold(0u32, |a, b| (a << 8) + b as u32)
}

fn fourcc_str(v: u32) -> String {
    String::from_utf8_lossy(&v.to_be_bytes()).into_owned()
}

/// A live, read-only SMC connection with the sensor keys classified once at
/// open. Temperature keys follow macmon's classification: `Tp*`/`Te*` and
/// `Ts*` not ending in `P` are CPU die sensors, `Tg*` are GPU die sensors;
/// `Ts*P` keys do not follow CPU load and are left out.
pub(crate) struct Smc {
    conn: u32,
    key_info: HashMap<u32, KeyInfo>,
    cpu_temp_keys: Vec<String>,
    gpu_temp_keys: Vec<String>,
    fan_keys: Vec<String>,
    ram_power_keys: Vec<String>,
    key_count: u32,
}

impl Smc {
    pub(crate) fn open() -> Option<Self> {
        let conn = open_smc_connection()?;
        let mut smc = Self {
            conn,
            key_info: HashMap::new(),
            cpu_temp_keys: Vec::new(),
            gpu_temp_keys: Vec::new(),
            fan_keys: Vec::new(),
            ram_power_keys: Vec::new(),
            key_count: 0,
        };
        smc.key_count = smc.read_key_count().unwrap_or(0);
        // A bogus #KEY count must not turn into a huge enumeration loop:
        // treat the SMC as unavailable (dropping `smc` closes it).
        if smc.key_count > 100_000 {
            return None;
        }
        let names = smc.all_key_names();
        for name in names {
            if name.len() == 4 && name.starts_with('F') && name.ends_with("Ac") {
                if smc.read_numeric(&name).is_some() {
                    smc.fan_keys.push(name);
                }
                continue;
            }
            if is_ram_power_key(&name) {
                if smc.read_float(&name).is_some() {
                    smc.ram_power_keys.push(name);
                }
                continue;
            }
            let is_ts = name.starts_with("Ts") && !name.ends_with('P');
            let is_cpu = name.starts_with("Tp") || name.starts_with("Te") || is_ts;
            let is_gpu = name.starts_with("Tg");
            if !is_cpu && !is_gpu {
                continue;
            }
            if smc.read_temp(&name).is_none() {
                continue;
            }
            if is_cpu {
                smc.cpu_temp_keys.push(name);
            } else {
                smc.gpu_temp_keys.push(name);
            }
        }
        smc.fan_keys.sort();
        smc.fan_keys.dedup();
        Some(smc)
    }

    fn call(&self, input: &KeyData) -> Option<KeyData> {
        let mut out = KeyData::default();
        let mut olen = std::mem::size_of::<KeyData>();
        let rc = unsafe {
            IOConnectCallStructMethod(
                self.conn,
                SMC_SELECTOR,
                input as *const KeyData as *const c_void,
                std::mem::size_of::<KeyData>(),
                &mut out as *mut KeyData as *mut c_void,
                &mut olen,
            )
        };
        (rc == 0 && out.result == 0).then_some(out)
    }

    fn info(&mut self, key: u32) -> Option<KeyInfo> {
        if let Some(info) = self.key_info.get(&key) {
            return Some(*info);
        }
        let input = KeyData {
            data8: SMC_CMD_READ_KEYINFO,
            key,
            ..Default::default()
        };
        let info = self.call(&input)?.key_info;
        self.key_info.insert(key, info);
        Some(info)
    }

    fn read_raw(&mut self, key: &str) -> Option<(String, Vec<u8>)> {
        let id = fourcc(key);
        let info = self.info(id)?;
        let input = KeyData {
            data8: SMC_CMD_READ_BYTES,
            key: id,
            key_info: info,
            ..Default::default()
        };
        let out = self.call(&input)?;
        let n = (info.data_size as usize).min(out.bytes.len());
        Some((fourcc_str(info.data_type), out.bytes[..n].to_vec()))
    }

    fn read_float(&mut self, key: &str) -> Option<f32> {
        let (unit, data) = self.read_raw(key)?;
        if unit != "flt " || data.len() != 4 {
            return None;
        }
        let bytes: [u8; 4] = data[..4].try_into().ok()?;
        let value = f32::from_le_bytes(bytes);
        value.is_finite().then_some(value)
    }

    fn read_numeric(&mut self, key: &str) -> Option<f32> {
        let (unit, data) = self.read_raw(key)?;
        smc_numeric_value(&data, &unit).filter(|v| v.is_finite() && (0.0..=100_000.0).contains(v))
    }

    /// Temperature reading in any of the units SMC temperature keys use:
    /// `flt ` float, `sp78` signed fixed point, `fpe2` unsigned fixed
    /// point. Range validation is the caller's (`valid_temp`).
    fn read_temp(&mut self, key: &str) -> Option<f32> {
        let (unit, data) = self.read_raw(key)?;
        smc_temp_value(&data, &unit).filter(|v| v.is_finite())
    }

    fn read_key_count(&mut self) -> Option<u32> {
        let id = fourcc("#KEY");
        let info = self.info(id)?;
        let input = KeyData {
            data8: SMC_CMD_READ_BYTES,
            key: id,
            key_info: info,
            ..Default::default()
        };
        let out = self.call(&input)?;
        let bytes: [u8; 4] = out.bytes[0..4].try_into().ok()?;
        Some(u32::from_be_bytes(bytes))
    }

    fn all_key_names(&self) -> Vec<String> {
        let mut names = Vec::with_capacity(self.key_count as usize);
        for i in 0..self.key_count {
            let input = KeyData {
                data8: SMC_CMD_READ_INDEX,
                data32: i,
                ..Default::default()
            };
            if let Some(out) = self.call(&input) {
                names.push(fourcc_str(out.key));
            }
        }
        names
    }

    pub(crate) fn key_count(&self) -> u32 {
        self.key_count
    }

    /// Valid CPU die temperature readings as `(key, celsius)`.
    pub(crate) fn cpu_temperatures(&mut self) -> Vec<(String, f32)> {
        let keys = self.cpu_temp_keys.clone();
        keys.into_iter()
            .filter_map(|k| self.read_temp(&k).and_then(|v| valid_temp(v).map(|_| (k, v))))
            .collect()
    }

    /// Valid GPU die temperature readings as `(key, celsius)`.
    pub(crate) fn gpu_temperatures(&mut self) -> Vec<(String, f32)> {
        let keys = self.gpu_temp_keys.clone();
        keys.into_iter()
            .filter_map(|k| self.read_temp(&k).and_then(|v| valid_temp(v).map(|_| (k, v))))
            .collect()
    }

    /// Fan speeds as `(key, rpm)`, in sorted key order.
    pub(crate) fn fans(&mut self) -> Vec<(String, f32)> {
        let keys = self.fan_keys.clone();
        keys.into_iter()
            .filter_map(|k| self.read_numeric(&k).map(|v| (k, v)))
            .collect()
    }

    /// System total power in watts (`PSTR`, then `PDTR`/`PD0R`): the first
    /// reading above zero, else the first finite one. Used only to reject
    /// catch-up spikes from frozen IOReport counters.
    pub(crate) fn sys_power_w(&mut self) -> Option<f32> {
        let mut first = None;
        for key in ["PSTR", "PDTR", "PD0R"] {
            let Some(w) = self.read_float(key) else { continue };
            first = first.or(Some(w));
            if w > 0.0 {
                return Some(w);
            }
        }
        first
    }

    /// DRAM power in watts: the sum of the per-die `PZD*` SMC keys. Needs
    /// every classified key to read; part of a total is no total.
    pub(crate) fn ram_power_w(&mut self) -> Option<f32> {
        if self.ram_power_keys.is_empty() {
            return None;
        }
        let keys = self.ram_power_keys.clone();
        let mut total = 0.0f32;
        for k in &keys {
            let w = self.read_float(k).filter(|v| *v >= 0.0)?;
            total += w;
        }
        total.is_finite().then_some(total)
    }
}

impl Drop for Smc {
    fn drop(&mut self) {
        if self.conn != 0 {
            unsafe { IOServiceClose(self.conn) };
        }
    }
}

fn open_smc_connection() -> Option<u32> {
    let cname = CString::new("AppleSMC").ok()?;
    let mut iterator: u32 = 0;
    let rc = unsafe {
        IOServiceGetMatchingServices(
            0,
            IOServiceMatching(cname.as_ptr()) as CFMutableDictionaryRef,
            &mut iterator,
        )
    };
    if rc != 0 || iterator == 0 {
        return None;
    }
    let mut conn = 0u32;
    loop {
        let entry = unsafe { IOIteratorNext(iterator) };
        if entry == 0 {
            break;
        }
        let mut name = [0u8; 128];
        let nrc = unsafe { IORegistryEntryGetName(entry, name.as_mut_ptr().cast()) };
        let is_endpoint = nrc == 0
            && std::ffi::CStr::from_bytes_until_nul(&name)
                .map(|c| c.to_bytes() == b"AppleSMCKeysEndpoint")
                .unwrap_or(false);
        if is_endpoint && conn == 0 {
            let orc = unsafe { IOServiceOpen(entry, mach_task_self(), 0, &mut conn) };
            if orc != 0 {
                conn = 0;
            }
        }
        unsafe { IOObjectRelease(entry) };
    }
    unsafe { IOObjectRelease(iterator) };
    (conn != 0).then_some(conn)
}

fn is_ram_power_key(name: &str) -> bool {
    name.len() == 4
        && name.starts_with("PZD")
        && matches!(name.as_bytes()[3], b'1'..=b'9')
}

/// A die reading: sensors read a few degrees right after boot or when unused.
fn valid_temp(v: f32) -> Option<f32> {
    (v.is_finite() && v > 10.0 && v <= 150.0).then_some(v)
}

/// Average of the valid readings, or None when there are none.
pub(crate) fn temperature_average(values: &[f32]) -> Option<f32> {
    let valid: Vec<f32> = values.iter().filter_map(|&v| valid_temp(v)).collect();
    (!valid.is_empty()).then(|| valid.iter().sum::<f32>() / valid.len() as f32)
}

/// Temperature units: `flt ` (little-endian float), `sp78` (signed
/// 8.8 fixed point, big-endian), `fpe2` (unsigned 8.8 fixed point,
/// big-endian). The fan path keeps its own `fpe2` reading in
/// `smc_numeric_value`; this decoder is only for temperatures, where
/// the callers guard the result with `valid_temp`.
fn smc_temp_value(data: &[u8], unit: &str) -> Option<f32> {
    match unit {
        "flt " if data.len() == 4 => {
            let value = f32::from_le_bytes(data.try_into().ok()?);
            value.is_finite().then_some(value)
        }
        "sp78" if data.len() >= 2 => {
            Some(i16::from_be_bytes(data[0..2].try_into().ok()?) as f32 / 256.0)
        }
        "fpe2" if data.len() >= 2 => {
            Some(u16::from_be_bytes(data[0..2].try_into().ok()?) as f32 / 256.0)
        }
        _ => None,
    }
}

fn smc_numeric_value(data: &[u8], unit: &str) -> Option<f32> {
    match unit {
        "flt " if data.len() == 4 => Some(f32::from_le_bytes(data.try_into().ok()?)),
        "fpe2" if data.len() >= 2 => {
            Some(((data[0] as u16) << 6 | ((data[1] as u16) >> 2)) as f32)
        }
        "ui8 " if !data.is_empty() => Some(data[0] as f32),
        "ui16" if data.len() >= 2 => {
            Some(u16::from_be_bytes(data[0..2].try_into().ok()?) as f32)
        }
        "ui32" if data.len() >= 4 => {
            Some(u32::from_be_bytes(data[0..4].try_into().ok()?) as f32)
        }
        _ => None,
    }
}

// ---- IOReport power ----

/// One IOReport delta expressed in the model's power domains, in watts.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PowerReading {
    pub package: Option<f32>,
    pub cores: Option<f32>,
    pub graphics: Option<f32>,
    pub memory: Option<f32>,
}

/// Energy counter delta converted to watts. A zero delta over a real
/// interval is no reading (frozen counter), not a measured 0 W.
fn energy_watts(raw: i64, unit: &str, elapsed_secs: f64) -> Option<f32> {
    if raw <= 0 || !(elapsed_secs > 0.0) {
        return None;
    }
    let divisor = match unit {
        "mJ" => 1e3,
        "uJ" => 1e6,
        "nJ" => 1e9,
        _ => return None,
    };
    let watts = raw as f64 / elapsed_secs / divisor;
    (watts.is_finite() && watts >= 0.0).then_some(watts as f32)
}

/// Whether `watts` is a catch-up spike of a frozen counter: far above the
/// SMC system total. The margin is wide because the total lags a load step.
fn spike_filtered(watts: Option<f32>, sys_w: Option<f32>) -> Option<f32> {
    watts.filter(|w| {
        !(sys_w.is_some_and(|s| s > 0.0) && *w > 10.0 * sys_w.unwrap() + 100.0)
    })
}

/// Watts of a PMP power histogram: the residency-weighted average of its
/// bins ("0.250W", "1W", ...), the lowest bin counted as 0 (an idle cluster
/// sits there). None when the states are not parseable bins.
fn histogram_watts(residencies: &[(String, i64)]) -> Option<f32> {
    if residencies.len() < 2 {
        return None;
    }
    let mut total = 0.0f64;
    let mut watts = 0.0f64;
    for (i, (name, residency)) in residencies.iter().enumerate() {
        let bin: f64 = name.trim().strip_suffix('W')?.parse().ok()?;
        if !bin.is_finite() || bin < 0.0 || *residency < 0 {
            return None;
        }
        total += *residency as f64;
        if i > 0 {
            watts += bin * *residency as f64;
        }
    }
    (total > 0.0).then(|| (watts / total) as f32)
}

/// Whether a channel is a PMP CPU-cluster power histogram:
/// group `PMP` or `PMP<n>`, subgroup `Energy`, channel `EACC0`, `PACC0`,
/// `MACC1`, optionally with a ` SRAM` suffix.
fn is_pmp_cpu_channel(group: &str, subgroup: &str, channel: &str) -> bool {
    let rest = group.strip_prefix("PMP");
    let die = rest.is_some_and(|x| x.bytes().all(|b| b.is_ascii_digit()));
    let name = channel.strip_suffix(" SRAM").unwrap_or(channel).as_bytes();
    let cluster = name.len() >= 4
        && name[0].is_ascii_uppercase()
        && &name[1..4] == b"ACC"
        && name[4..].iter().all(u8::is_ascii_digit);
    die && subgroup == "Energy" && cluster
}

/// Channels worth subscribing to: the `Energy Model` aggregate counters the
/// model maps, the same names under `CLPC` on systems that expose them, and
/// the PMP CPU-cluster histograms used as the CPU fallback.
fn is_power_channel(group: &str, subgroup: &str, channel: &str, unit: &str) -> bool {
    if group == "Energy Model" {
        return channel == "GPU Energy"
            || channel == "Package Energy"
            || channel.ends_with("CPU Energy")
            || channel.starts_with("DRAM");
    }
    if group == "CLPC" && subgroup == "Energy Counters" {
        return matches!(
            channel,
            "CPU Energy" | "GPU Energy" | "DRAM" | "Package Energy"
        ) && matches!(unit, "nJ" | "mJ");
    }
    is_pmp_cpu_channel(group, subgroup, channel)
}

/// IOReport subscription with a kept baseline sample: each `sample_power`
/// returns the delta since the previous call. The first call only primes
/// the baseline and reports no power.
pub(crate) struct IoReportPower {
    sub: CFTypeRef,
    chan: CFMutableDictionaryRef,
    prev: Option<(CFDictionaryRef, Instant)>,
}

impl IoReportPower {
    pub(crate) fn new() -> Option<Self> {
        unsafe {
            let all = IOReportCopyAllChannels(0, 0);
            if all.is_null() {
                return None;
            }
            let array = dict_get(all, "IOReportChannels") as CFArrayRef;
            if array.is_null() {
                CFRelease(all);
                return None;
            }
            let count = CFArrayGetCount(array);
            let chan = CFDictionaryCreateMutableCopy(
                kCFAllocatorDefault,
                CFDictionaryGetCount(all),
                all,
            );
            if chan.is_null() {
                CFRelease(all);
                return None;
            }
            let selected = CFArrayCreateMutable(kCFAllocatorDefault, 0, &kCFTypeArrayCallBacks);
            if selected.is_null() {
                CFRelease(chan);
                CFRelease(all);
                return None;
            }
            for i in 0..count {
                let item = CFArrayGetValueAtIndex(array, i) as CFDictionaryRef;
                if item.is_null() {
                    continue;
                }
                let group = from_cfstr(IOReportChannelGetGroup(item));
                let subgroup = from_cfstr(IOReportChannelGetSubGroup(item));
                let channel = from_cfstr(IOReportChannelGetChannelName(item));
                let unit = from_cfstr(IOReportChannelGetUnitLabel(item));
                if is_power_channel(&group, &subgroup, &channel, unit.trim()) {
                    CFArrayAppendValue(selected, item);
                }
            }
            let kept = CFArrayGetCount(selected);
            let key = cfstr("IOReportChannels");
            CFDictionarySetValue(chan, key, selected);
            CFRelease(key);
            CFRelease(selected);
            CFRelease(all);
            if kept == 0 {
                CFRelease(chan);
                return None;
            }
            let mut subscribed: CFMutableDictionaryRef = null_mut();
            let sub = IOReportCreateSubscription(null(), chan, &mut subscribed, 0, null());
            if sub.is_null() {
                CFRelease(chan);
                return None;
            }
            // The subscription's own channel dictionary replaces ours.
            let chan = if subscribed.is_null() {
                chan
            } else {
                CFRelease(chan);
                subscribed
            };
            let mut power = Self { sub, chan, prev: None };
            power.prime();
            Some(power)
        }
    }

    fn prime(&mut self) {
        let at = Instant::now();
        let sample = unsafe { IOReportCreateSamples(self.sub, self.chan, null()) };
        if !sample.is_null() {
            self.prev = Some((sample, at));
        }
    }

    pub(crate) fn sample_power(&mut self, sys_w: Option<f32>) -> PowerReading {
        let at = Instant::now();
        let cur = unsafe { IOReportCreateSamples(self.sub, self.chan, null()) };
        if cur.is_null() {
            return PowerReading::default();
        }
        let Some((prev, prev_at)) = self.prev.replace((cur, at)) else {
            return PowerReading::default();
        };
        let elapsed = at.duration_since(prev_at).as_secs_f64();
        let delta = unsafe { IOReportCreateSamplesDelta(prev, cur, null()) };
        unsafe { CFRelease(prev) };
        if delta.is_null() || !(elapsed > 0.0) {
            return PowerReading::default();
        }
        let reading = unsafe { delta_reading(delta, elapsed, sys_w) };
        unsafe { CFRelease(delta) };
        reading
    }
}

impl Drop for IoReportPower {
    fn drop(&mut self) {
        if let Some((prev, _)) = self.prev.take() {
            unsafe { CFRelease(prev) };
        }
        unsafe {
            CFRelease(self.chan);
            CFRelease(self.sub);
        }
    }
}

/// # Safety: `delta` is a live IOReport sample dictionary owned by the caller.
#[allow(unsafe_op_in_unsafe_fn)]
unsafe fn delta_reading(delta: CFDictionaryRef, elapsed: f64, sys_w: Option<f32>) -> PowerReading {
    let mut energy = PowerReading::default();
    let mut pmp: Vec<(bool, Option<f32>)> = Vec::new();
    let array = dict_get(delta, "IOReportChannels") as CFArrayRef;
    if !array.is_null() {
        for i in 0..CFArrayGetCount(array) {
            let item = CFArrayGetValueAtIndex(array, i) as CFDictionaryRef;
            if item.is_null() {
                continue;
            }
            let group = from_cfstr(IOReportChannelGetGroup(item));
            let subgroup = from_cfstr(IOReportChannelGetSubGroup(item));
            let channel = from_cfstr(IOReportChannelGetChannelName(item));
            if is_pmp_cpu_channel(&group, &subgroup, &channel) {
                let scount = IOReportStateGetCount(item);
                let mut states = Vec::with_capacity(scount.max(0) as usize);
                for si in 0..scount {
                    states.push((
                        from_cfstr(IOReportStateGetNameForIndex(item, si)),
                        IOReportStateGetResidency(item, si),
                    ));
                }
                pmp.push((group == "PMP", histogram_watts(&states)));
                continue;
            }
            if group != "Energy Model" && group != "CLPC" {
                continue;
            }
            let unit = from_cfstr(IOReportChannelGetUnitLabel(item));
            let watts = spike_filtered(
                energy_watts(IOReportSimpleGetIntegerValue(item, 0), unit.trim(), elapsed),
                sys_w,
            );
            let slot = if channel.ends_with("CPU Energy") {
                &mut energy.cores
            } else if channel == "GPU Energy" {
                &mut energy.graphics
            } else if channel == "Package Energy" {
                &mut energy.package
            } else if channel.starts_with("DRAM") {
                &mut energy.memory
            } else {
                continue;
            };
            *slot = watts;
        }
    }
    // No aggregate CPU counter reading: sum the PMP cluster histograms.
    // Every channel of the chosen grouping must read, or there is no total.
    if energy.cores.is_none() && !pmp.is_empty() {
        let bare = pmp.iter().any(|&(in_pmp, _)| in_pmp);
        let mut total = 0.0f32;
        let mut complete = false;
        for &(in_pmp, watts) in &pmp {
            if in_pmp != bare {
                continue;
            }
            match watts.filter(|w| w.is_finite() && *w >= 0.0) {
                Some(w) => {
                    total += w;
                    complete = true;
                }
                None => {
                    complete = false;
                    break;
                }
            }
        }
        if complete {
            energy.cores = Some(total);
        }
    }
    energy
}

// ---- Probe report (used by the example program) ----

/// What one probe pass found. Temperatures keep their SMC key names so the
/// probe output shows exactly which keys answered; powers are in watts.
#[derive(Debug, Default)]
pub struct MacosSensorReport {
    pub smc_opened: bool,
    pub smc_key_count: u32,
    pub cpu_temperatures: Vec<(String, f32)>,
    pub gpu_temperatures: Vec<(String, f32)>,
    pub fans: Vec<(String, f32)>,
    pub cpu_power_w: Option<f32>,
    pub gpu_power_w: Option<f32>,
    pub memory_power_w: Option<f32>,
    pub package_power_w: Option<f32>,
    pub sys_power_w: Option<f32>,
}

/// Opens SMC, reads every classified temperature and fan key once, and takes
/// one IOReport delta over a short wait (600 ms). Intended for the probe
/// example; the tracker path keeps its own baseline across samples.
pub fn probe_macos_sensors() -> MacosSensorReport {
    let mut report = MacosSensorReport::default();
    let mut smc = Smc::open();
    if let Some(smc) = smc.as_mut() {
        report.smc_opened = true;
        report.smc_key_count = smc.key_count();
        report.cpu_temperatures = smc.cpu_temperatures();
        report.gpu_temperatures = smc.gpu_temperatures();
        report.fans = smc.fans();
        report.sys_power_w = smc.sys_power_w();
    }
    if let Some(mut ior) = IoReportPower::new() {
        std::thread::sleep(std::time::Duration::from_millis(600));
        let reading = ior.sample_power(report.sys_power_w);
        report.package_power_w = reading.package;
        report.cpu_power_w = reading.cores;
        report.gpu_power_w = reading.graphics;
        report.memory_power_w = reading.memory;
    }
    if report.memory_power_w.is_none()
        && let Some(smc) = smc.as_mut()
    {
        report.memory_power_w = smc.ram_power_w();
    }
    report
}

/// Average of the CPU die temperatures in a report, for the probe example
/// and the tracker's package temperature.
pub fn cpu_temperature_average(values: &[(String, f32)]) -> Option<f32> {
    temperature_average(&values.iter().map(|(_, v)| *v).collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_temperatures_are_bounded() {
        assert_eq!(valid_temp(50.0), Some(50.0));
        assert_eq!(valid_temp(10.0), None);
        assert_eq!(valid_temp(11.0), Some(11.0));
        assert_eq!(valid_temp(150.0), Some(150.0));
        assert_eq!(valid_temp(150.1), None);
        assert_eq!(valid_temp(0.0), None);
        assert_eq!(valid_temp(f32::NAN), None);
        assert_eq!(temperature_average(&[40.0, 60.0, 0.0, f32::NAN]), Some(50.0));
        assert_eq!(temperature_average(&[]), None);
        assert_eq!(temperature_average(&[0.0, 200.0]), None);
    }

    #[test]
    fn temp_values_decode_flt_sp78_and_fpe2() {
        assert_eq!(smc_temp_value(&50.0f32.to_le_bytes(), "flt "), Some(50.0));
        // sp78: 50.5 C as signed 8.8 big-endian.
        assert_eq!(smc_temp_value(&12928u16.to_be_bytes(), "sp78"), Some(50.5));
        assert_eq!(smc_temp_value(&(-1280i16).to_be_bytes(), "sp78"), Some(-5.0));
        // fpe2 temperature: 50.5 C as unsigned 8.8 big-endian.
        assert_eq!(smc_temp_value(&12928u16.to_be_bytes(), "fpe2"), Some(50.5));
        assert_eq!(smc_temp_value(&[0xff], "sp78"), None);
        assert_eq!(smc_temp_value(&12928u16.to_be_bytes(), "ui16"), None);
    }

    #[test]
    fn energy_watts_converts_units_and_rejects_zero_delta() {
        assert_eq!(energy_watts(2_000_000, "mJ", 1.0), Some(2000.0));
        assert_eq!(energy_watts(2_000_000_000, "nJ", 2.0), Some(1.0));
        assert_eq!(energy_watts(0, "mJ", 1.0), None);
        assert_eq!(energy_watts(-5, "mJ", 1.0), None);
        assert_eq!(energy_watts(100, "events", 1.0), None);
        assert_eq!(energy_watts(100, "mJ", 0.0), None);
    }

    #[test]
    fn spike_filter_drops_catch_up_readings_only() {
        assert_eq!(spike_filtered(Some(5.0), Some(16.0)), Some(5.0));
        assert_eq!(spike_filtered(Some(300.0), Some(16.0)), None);
        assert_eq!(spike_filtered(Some(300.0), None), Some(300.0));
        assert_eq!(spike_filtered(Some(300.0), Some(0.0)), Some(300.0));
        assert_eq!(spike_filtered(None, Some(16.0)), None);
    }

    #[test]
    fn histogram_watts_weights_bins_with_lowest_at_zero() {
        let bins: Vec<(String, i64)> = [("0.250W", 10), ("1W", 30), ("2W", 10)]
            .iter()
            .map(|(n, r)| (n.to_string(), *r))
            .collect();
        // (0*10 + 1*30 + 2*10) / 50 = 1.0
        assert_eq!(histogram_watts(&bins), Some(1.0));
        assert_eq!(histogram_watts(&bins[..1]), None);
        let mut bad = bins.clone();
        bad[1].0 = "IDLE".into();
        assert_eq!(histogram_watts(&bad), None);
        let mut neg = bins.clone();
        neg[2].1 = -1;
        assert_eq!(histogram_watts(&neg), None);
    }

    #[test]
    fn pmp_cpu_channels_match_cluster_histograms() {
        for channel in ["EACC0", "PACC0", "MACC1", "PACC", "PACC0 SRAM", "EACC0 SRAM"] {
            assert!(is_pmp_cpu_channel("PMP", "Energy", channel), "{channel}");
            assert!(is_pmp_cpu_channel("PMP1", "Energy", channel), "{channel}");
        }
        for channel in ["AGX", "AGX SRAM", "pACC0", "PACC0 DTL", "PACC0X", "ACC"] {
            assert!(!is_pmp_cpu_channel("PMP", "Energy", channel), "{channel}");
        }
        assert!(!is_pmp_cpu_channel("PMPX", "Energy", "PACC0"));
        assert!(!is_pmp_cpu_channel("PMP", "Energy Counters", "PACC0"));
    }

    #[test]
    fn ram_power_keys_are_per_die() {
        assert!(is_ram_power_key("PZD1") && is_ram_power_key("PZD9"));
        for key in ["PZD0", "PZDT", "PZD", "PZC1"] {
            assert!(!is_ram_power_key(key), "{key}");
        }
    }

    #[test]
    fn power_channel_filter_keeps_only_mapped_channels() {
        assert!(is_power_channel("Energy Model", "", "CPU Energy", "mJ"));
        assert!(is_power_channel("Energy Model", "", "GPU Energy", "nJ"));
        assert!(is_power_channel("Energy Model", "", "DRAM", "mJ"));
        assert!(!is_power_channel("Energy Model", "", "ECPU0", "mJ"));
        assert!(is_power_channel("CLPC", "Energy Counters", "CPU Energy", "nJ"));
        assert!(!is_power_channel("CLPC", "Energy Counters", "CPU Energy", "events"));
        assert!(is_power_channel("PMP", "Energy", "PACC0", "events"));
        assert!(!is_power_channel("PMP", "Energy", "AGX", "events"));
    }
}
