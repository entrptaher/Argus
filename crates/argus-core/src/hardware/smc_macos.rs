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
//!   freeze. Package power therefore comes from the hidden AppleCLPC
//!   aggregate reports macmon synthesizes (its `src/sources.rs`
//!   `clpc_energy_channel`, lines 1195-1223, appended by
//!   `cfio_add_clpc_channels`, lines 1225-1243; IDs generated from the
//!   27.2 firmware tables in its `src/clpc.rs`). The driver bundle and
//!   registry entry ID are read live from IORegistry, so no chip name is
//!   assumed. macmon defines `chip_power` (its `src/metrics.rs` lines
//!   303-316) as the CLPC package counter, floored at the sum of its
//!   parts; here package is the CLPC `Package Energy` counter alone,
//!   never that sum. CPU power falls back to the PMP `Energy` occupancy
//!   histograms (`EACC0`/`PACC0`, weighted bin average) when no CLPC or
//!   Energy Model CPU counter reads. A zero delta over a real interval
//!   is reported as no reading, never as 0 W, and catch-up spikes are
//!   dropped against the SMC system total.
//! - Frequency: `CPU Stats` / `CPU Core Performance States` residency
//!   channels (`ECPU*`/`PCPU*`) weighted by the pmgr DVFS tables
//!   (`voltage-states1-sram` for the efficiency tier,
//!   `voltage-states5-sram` for the performance tier), as in macmon
//!   (`src/metrics.rs` lines 396-426 and `src/sources.rs` lines 751-823,
//!   1107-1131). The cpuN-to-cluster order comes from the live
//!   `cluster-type` IORegistry properties (macmon lines 1053-1073).
//! - Per-core temperatures: none are claimed. macmon states for the SMC
//!   keys that it is "not known which keys are responsible for what"
//!   (its `src/metrics.rs` lines 601-607) and averages every CPU die
//!   key; its HID path (lines 747-764) reads cluster sensors
//!   (`pACC`/`eACC MTR Temp Sensor`), not per-core ones. This machine
//!   exposes 84 CPU-classified SMC keys for 10 cores with no documented
//!   key-to-core mapping, so only the average is reported.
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
    fn CFArrayCreate(
        alloc: CFAllocatorRef,
        values: *const CFTypeRef,
        count: isize,
        callbacks: *const c_void,
    ) -> CFArrayRef;
    fn CFNumberCreate(alloc: CFAllocatorRef, ty: i64, value: *const c_void) -> CFTypeRef;
    fn CFDictionaryCreateMutable(
        alloc: CFAllocatorRef,
        capacity: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFMutableDictionaryRef;
    fn CFDataGetLength(data: CFTypeRef) -> isize;
    fn CFDataGetBytes(data: CFTypeRef, range: CFRange, buf: *mut u8);
    fn CFRelease(cf: CFTypeRef);
}

#[repr(C)]
struct CFRange {
    location: isize,
    length: isize,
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
    fn IORegistryEntryGetRegistryEntryID(entry: u32, id: *mut u64) -> i32;
    fn IORegistryEntryCreateCFProperty(
        entry: u32,
        key: CFStringRef,
        alloc: CFAllocatorRef,
        options: u32,
    ) -> CFTypeRef;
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
    fn IOReportChannelGetChannelID(item: CFDictionaryRef) -> u64;
    fn IOReportChannelGetDriverID(item: CFDictionaryRef) -> u64;
    fn IOReportSimpleGetIntegerValue(item: CFDictionaryRef, idx: i32) -> i64;
    fn IOReportStateGetCount(item: CFDictionaryRef) -> i32;
    fn IOReportStateGetNameForIndex(item: CFDictionaryRef, idx: i32) -> CFStringRef;
    fn IOReportStateGetResidency(item: CFDictionaryRef, idx: i32) -> i64;
}

unsafe extern "C" {
    static kCFAllocatorDefault: CFAllocatorRef;
    static kCFAllocatorNull: CFAllocatorRef;
    static kCFTypeArrayCallBacks: c_void;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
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

// ---- CLPC aggregate energy counters (macOS 27) ----
//
// AppleCLPC reports have opaque IDs; the full IOReport ID is
// `(table_index << 32) | low_identifier`. The indices and low IDs below
// are macmon's `src/clpc.rs` constants, generated from the macOS 27.2
// firmware tables by its `scripts/clpc.py` (see macmon
// `docs/clpc-discovery.md`); macmon verifies them in its unit tests
// against the 27.0.1 static catalog. At runtime the bundle string and
// registry entry ID come from the live AppleCLPC service, so the table
// is keyed by bundle, never by an assumed chip name.

#[derive(Clone, Copy)]
#[allow(dead_code)] // ane/dcs kept: the full macmon table row, verified as a unit
struct ClpcKeys {
    bundle: &'static str,
    cpu: u32,
    gpu: u32,
    ane: u32,
    ram: u32,
    dcs: u32,
    chip: u32,
}

/// Table indices on macOS 27 (macmon `INDICES_27`).
const CLPC_INDICES: (u32, u32, u32, u32, u32, u32) = (16, 25, 24, 26, 27, 9);

const CLPC_KEYS: &[ClpcKeys] = &[
    ClpcKeys { bundle: "com.apple.driver.AppleT6000CLPCv3", cpu: 0x4747_9059, gpu: 0x4519_bf1e, ane: 0x9aaa_17f8, ram: 0xd6ca_0cfb, dcs: 0x05ca_c729, chip: 0x3c7a_f4b5 },
    ClpcKeys { bundle: "com.apple.driver.AppleT6002CLPC", cpu: 0xb501_816b, gpu: 0x9e2c_3e8b, ane: 0x14d5_a574, ram: 0x7670_4b08, dcs: 0x2d7b_7fb2, chip: 0xe16c_1380 },
    ClpcKeys { bundle: "com.apple.driver.AppleT6020CLPC", cpu: 0xe301_cd75, gpu: 0x8f34_cc7a, ane: 0x7415_fb0f, ram: 0x2624_4bb6, dcs: 0x5f31_a20f, chip: 0x9877_104c },
    ClpcKeys { bundle: "com.apple.driver.AppleT6022CLPC", cpu: 0x76f5_fd21, gpu: 0x9062_4499, ane: 0x3c09_7307, ram: 0xe8f2_ddf9, dcs: 0xfa86_5a91, chip: 0xef56_ddf3 },
    ClpcKeys { bundle: "com.apple.driver.AppleT6030CLPC", cpu: 0xbe03_a01a, gpu: 0x472d_6c9c, ane: 0xb899_0c38, ram: 0x2380_9c0f, dcs: 0xb594_4c6a, chip: 0xd9ac_8450 },
    ClpcKeys { bundle: "com.apple.driver.AppleT6031CLPC", cpu: 0xd81e_0084, gpu: 0x1085_f98b, ane: 0x313a_3be1, ram: 0x65ff_699d, dcs: 0x10cb_1f6a, chip: 0xfc3f_ce99 },
    ClpcKeys { bundle: "com.apple.driver.AppleT6032CLPC", cpu: 0xf4a2_1308, gpu: 0x85e8_0513, ane: 0x63dc_8e25, ram: 0x63dc_aae5, dcs: 0x8cc1_3c13, chip: 0xfaa8_ecc3 },
    ClpcKeys { bundle: "com.apple.driver.AppleT6041CLPC", cpu: 0x263c_f1f0, gpu: 0x22e4_cf59, ane: 0x7849_fb5c, ram: 0xfe93_2624, dcs: 0x8fc8_575c, chip: 0xf708_48a3 },
    ClpcKeys { bundle: "com.apple.driver.AppleT6050CLPC", cpu: 0xd3ab_60bb, gpu: 0x27cd_4ce5, ane: 0x8c0f_1c59, ram: 0xf3c8_1737, dcs: 0x3d89_affa, chip: 0x958c_fda5 },
    ClpcKeys { bundle: "com.apple.driver.AppleT6050dCLPC", cpu: 0x18b3_010e, gpu: 0xedec_a11a, ane: 0x188b_d883, ram: 0xa331_96f9, dcs: 0x0b3c_717e, chip: 0x9ee7_9a95 },
    ClpcKeys { bundle: "com.apple.driver.AppleT8103CLPCv3", cpu: 0x2cdd_31f2, gpu: 0x21be_cf42, ane: 0x0667_fb81, ram: 0xc0c2_0839, dcs: 0x31d3_e1e7, chip: 0xd685_8d06 },
    ClpcKeys { bundle: "com.apple.driver.AppleT8112CLPC", cpu: 0xb543_5137, gpu: 0x638d_9d52, ane: 0xea08_9c36, ram: 0x8b6e_0faa, dcs: 0x9a6e_145a, chip: 0x824b_cad4 },
    ClpcKeys { bundle: "com.apple.driver.AppleT8122CLPC", cpu: 0x54b5_1c99, gpu: 0xce2d_d9dc, ane: 0x960a_fe2f, ram: 0x0b96_41d3, dcs: 0x0d80_2b66, chip: 0x9709_cb31 },
    ClpcKeys { bundle: "com.apple.driver.AppleT8132CLPC", cpu: 0x4a85_4d94, gpu: 0x3b3e_3b79, ane: 0x1ff4_a9ec, ram: 0x9a44_d225, dcs: 0xe340_48d2, chip: 0x6ab9_90d0 },
    ClpcKeys { bundle: "com.apple.driver.AppleT8140CLPC", cpu: 0x9bf5_4436, gpu: 0xef70_589c, ane: 0x569d_941b, ram: 0x035f_5005, dcs: 0x5344_2391, chip: 0x7f14_616c },
    ClpcKeys { bundle: "com.apple.driver.AppleT8142CLPC", cpu: 0x4370_8744, gpu: 0x6a01_0933, ane: 0xbc5e_fdf0, ram: 0xe136_33aa, dcs: 0x2b8d_7fec, chip: 0xa65a_b9a8 },
    ClpcKeys { bundle: "com.apple.driver.AppleT8152CLPC", cpu: 0x485d_4bfc, gpu: 0x1178_4654, ane: 0x9380_c6bb, ram: 0xe17c_13bf, dcs: 0x4e80_dc41, chip: 0xf6ed_063b },
];

const fn clpc_report_id(index: u32, key: u32) -> u64 {
    ((index as u64) << 32) | key as u64
}

/// macmon `energy_channels` restricted to the domains this model maps;
/// `None` outside macOS 27 or for an unknown driver bundle, exactly as
/// macmon's version returns `None` (`src/clpc.rs` lines 194-214).
fn clpc_energy_channels(bundle: &str, os_version: &str) -> Option<Vec<(u64, &'static str, &'static str)>> {
    if os_version.split('.').next() != Some("27") {
        return None;
    }
    let keys = CLPC_KEYS.iter().find(|k| k.bundle == bundle)?;
    let (cpu_i, gpu_i, _ane_i, ram_i, _dcs_i, chip_i) = CLPC_INDICES;
    Some(vec![
        (clpc_report_id(cpu_i, keys.cpu), "CPU Energy", "nJ"),
        (clpc_report_id(gpu_i, keys.gpu), "GPU Energy", "nJ"),
        (clpc_report_id(ram_i, keys.ram), "DRAM", "nJ"),
        (clpc_report_id(chip_i, keys.chip), "Package Energy", "nJ"),
    ])
}

fn cf_number_i64(value: i64) -> CFTypeRef {
    // kCFNumberSInt64Type = 4.
    unsafe { CFNumberCreate(kCFAllocatorDefault, 4, (&value as *const i64).cast()) }
}

fn cf_mutable_dict(capacity: isize) -> CFMutableDictionaryRef {
    unsafe {
        CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            capacity,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        )
    }
}

fn dict_set(dict: CFMutableDictionaryRef, key: &str, value: CFTypeRef) {
    let k = cfstr(key);
    unsafe {
        CFDictionarySetValue(dict, k, value);
        CFRelease(k);
    }
}

/// One synthesized CLPC energy channel dictionary, mirroring macmon
/// `clpc_energy_channel` (`src/sources.rs` lines 1195-1223): simple
/// integer type (1), power category (2 << 16), one element (1 << 32);
/// unit word (3 << 56) | (energy-unit code << 32), 118 for nJ, 124 for
/// mJ. The returned dictionary is +1; the caller appends it to the
/// selected array (which retains it) and releases its own reference.
fn clpc_energy_channel(driver: u64, id: u64, name: &str, unit: &str) -> Option<CFMutableDictionaryRef> {
    let channel_type: i64 = 1 | (2 << 16) | (1 << 32);
    let unit_value: i64 = (3 << 56) | ((if unit == "mJ" { 124 } else { 118 }) << 32);
    let legend_values: [CFTypeRef; 3] = [
        cf_number_i64(id as i64),
        cf_number_i64(channel_type),
        cfstr(name),
    ];
    if legend_values.iter().any(|v| v.is_null()) {
        legend_values.iter().for_each(|&v| {
            if !v.is_null() { unsafe { CFRelease(v) } }
        });
        return None;
    }
    let legend = unsafe {
        CFArrayCreate(kCFAllocatorDefault, legend_values.as_ptr(), 3, &kCFTypeArrayCallBacks)
    };
    let info = cf_mutable_dict(1);
    let unit_num = cf_number_i64(unit_value);
    if !legend.is_null() && !info.is_null() && !unit_num.is_null() {
        dict_set(info, "IOReportChannelUnit", unit_num);
    }
    if !unit_num.is_null() {
        unsafe { CFRelease(unit_num) };
    }
    // Each created value is released once after `dict_set` retains it, so
    // the channel dictionary owns the remaining reference. Releasing
    // `legend`/`info` again afterwards would free them under the dict.
    let channel = if legend.is_null() || info.is_null() {
        if !legend.is_null() {
            unsafe { CFRelease(legend as CFTypeRef) };
        }
        if !info.is_null() {
            unsafe { CFRelease(info) };
        }
        null_mut()
    } else {
        let dict = cf_mutable_dict(6);
        if dict.is_null() {
            unsafe {
                CFRelease(legend as CFTypeRef);
                CFRelease(info);
            }
        } else {
            for (key, value) in [
                ("DriverID", cf_number_i64(driver as i64)),
                ("DriverName", cfstr("AppleCLPC")),
                ("IOReportGroupName", cfstr("CLPC")),
                ("IOReportSubGroupName", cfstr("Energy Counters")),
                ("IOReportChannelInfo", info),
                ("LegendChannel", legend),
            ] {
                if !value.is_null() {
                    dict_set(dict, key, value);
                    unsafe { CFRelease(value) };
                }
            }
        }
        dict
    };
    for &v in &legend_values { unsafe { CFRelease(v) } }
    (!channel.is_null()).then_some(channel)
}

/// Appends synthesized CLPC channels for every live AppleCLPC service
/// to `selected`, skipping any whose (driver, low ID) is already there
/// (macmon `cfio_append_clpc_channels`, lines 1245-1269). Returns a
/// description per appended channel for the probe.
fn add_clpc_channels(selected: *mut c_void) -> Vec<String> {
    let mut descriptions = Vec::new();
    let Some(os_version) = super::macos::sysctl_string("kern.osproductversion") else {
        return descriptions;
    };
    let cname = CString::new("AppleCLPC").ok().unwrap_or_default();
    let mut iterator: u32 = 0;
    let rc = unsafe {
        IOServiceGetMatchingServices(
            0,
            IOServiceMatching(cname.as_ptr()) as CFMutableDictionaryRef,
            &mut iterator,
        )
    };
    if rc != 0 || iterator == 0 {
        return descriptions;
    }
    loop {
        let entry = unsafe { IOIteratorNext(iterator) };
        if entry == 0 {
            break;
        }
        let mut driver = 0u64;
        let bundle = if unsafe { IORegistryEntryGetRegistryEntryID(entry, &mut driver) } == 0 {
            let key = cfstr("CFBundleIdentifier");
            let value = unsafe {
                IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0)
            };
            unsafe { CFRelease(key) };
            let text = if value.is_null() {
                None
            } else {
                let text = from_cfstr(value);
                unsafe { CFRelease(value) };
                Some(text)
            };
            text
        } else {
            None
        };
        unsafe { IOObjectRelease(entry) };
        let channels = bundle
            .as_deref()
            .and_then(|b| clpc_energy_channels(b, &os_version));
        let (Some(bundle), Some(channels)) = (bundle, channels) else {
            continue;
        };
        for (id, name, unit) in channels {
            if !is_power_channel("CLPC", "Energy Counters", name, unit) {
                continue;
            }
            let exists = {
                let count = unsafe { CFArrayGetCount(selected) };
                (0..count).any(|i| {
                    let item = unsafe { CFArrayGetValueAtIndex(selected, i) } as CFDictionaryRef;
                    !item.is_null()
                        && unsafe { IOReportChannelGetDriverID(item) } == driver
                        && unsafe { IOReportChannelGetChannelID(item) } as u32 == id as u32
                })
            };
            if exists {
                continue;
            }
            if let Some(channel) = clpc_energy_channel(driver, id, name, unit) {
                unsafe {
                    CFArrayAppendValue(selected, channel as CFTypeRef);
                    CFRelease(channel as CFTypeRef);
                }
                descriptions.push(format!("CLPC/{name} id=0x{id:016x} unit={unit} bundle={bundle}"));
            }
        }
    }
    unsafe { IOObjectRelease(iterator) };
    descriptions
}

/// Reads one IORegistry property of a service entry as a string list of
/// data bytes: the DVFS tables and `cluster-type` are CFData.
fn registry_data(entry: u32, key: &str) -> Option<Vec<u8>> {
    let k = cfstr(key);
    let value = unsafe { IORegistryEntryCreateCFProperty(entry, k, kCFAllocatorDefault, 0) };
    unsafe { CFRelease(k) };
    if value.is_null() {
        return None;
    }
    let len = unsafe { CFDataGetLength(value) };
    let mut data = if len > 0 { vec![0u8; len as usize] } else { Vec::new() };
    if !data.is_empty() {
        unsafe {
            CFDataGetBytes(
                value,
                CFRange { location: 0, length: len },
                data.as_mut_ptr(),
            )
        };
    }
    unsafe { CFRelease(value) };
    Some(data)
}

/// Iterates services named `service`, calling `visit(entry, name)` while
/// the visit owns releases of the entry afterwards.
fn visit_services(service: &str, mut visit: impl FnMut(u32, &str)) {
    let Ok(cname) = CString::new(service) else { return };
    let mut iterator: u32 = 0;
    let rc = unsafe {
        IOServiceGetMatchingServices(
            0,
            IOServiceMatching(cname.as_ptr()) as CFMutableDictionaryRef,
            &mut iterator,
        )
    };
    if rc != 0 || iterator == 0 {
        return;
    }
    loop {
        let entry = unsafe { IOIteratorNext(iterator) };
        if entry == 0 {
            break;
        }
        let mut name_buf = [0u8; 128];
        let name = if unsafe { IORegistryEntryGetName(entry, name_buf.as_mut_ptr().cast()) } == 0 {
            std::ffi::CStr::from_bytes_until_nul(&name_buf)
                .map(|c| c.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            String::new()
        };
        visit(entry, &name);
        unsafe { IOObjectRelease(entry) };
    }
    unsafe { IOObjectRelease(iterator) };
}

/// `cluster-type` (`E`/`P`/…) of every `cpuN` device, in cpuN numeric
/// order (macmon `cpu_cluster_types`, `src/sources.rs` lines 1053-1073).
fn cpu_cluster_types() -> Vec<String> {
    let mut by_index: Vec<(u32, String)> = Vec::new();
    visit_services("IOPlatformDevice", |entry, name| {
        let Some(id) = name.strip_prefix("cpu") else { return };
        let Ok(index) = id.parse::<u32>() else { return };
        let kind = registry_data(entry, "cluster-type")
            .map(|d| String::from_utf8_lossy(&d).trim_end_matches('\0').trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "-".to_owned());
        by_index.push((index, kind));
    });
    by_index.sort_by_key(|(i, _)| *i);
    by_index.into_iter().map(|(_, k)| k).collect()
}

/// DVFS table decode (macmon `get_dvfs_mhz`, lines 752-769): 8-byte
/// little-endian (frequency, voltage) pairs; the storage unit is Hz on
/// M1-M3/A-series and kHz from M4 (macmon `cpu_freq_scale`, lines
/// 805-812), keyed by the live brand string.
fn dvfs_frequencies(data: &[u8], chip_name: &str) -> Option<Vec<u32>> {
    if data.is_empty() || data.len() % 8 != 0 {
        return None;
    }
    let hz = chip_name.contains("M1")
        || chip_name.contains("M2")
        || chip_name.contains("M3")
        || chip_name.contains("A1");
    let scale = if hz { 1_000_000 } else { 1_000 };
    let mut freqs = Vec::with_capacity(data.len() / 8);
    for pair in data.chunks_exact(8) {
        let raw = u32::from_le_bytes(pair[0..4].try_into().ok()?);
        let mhz = raw / scale;
        if !(100..=12_000).contains(&mhz) {
            return None;
        }
        freqs.push(mhz);
    }
    (!freqs.is_empty()).then_some(freqs)
}

/// Efficiency- and performance-tier frequency tables from the `pmgr`
/// node: `voltage-states1-sram`, then `voltage-states5-sram`, first
/// node with a table wins (macmon lines 1114-1134).
fn cpu_frequency_tables() -> (Vec<u32>, Vec<u32>) {
    let chip_name = super::macos::sysctl_string("machdep.cpu.brand_string").unwrap_or_default();
    let (mut ecpu, mut pcpu) = (Vec::new(), Vec::new());
    visit_services("AppleARMIODevice", |entry, name| {
        if name != "pmgr" && name != "pmgr-child" {
            return;
        }
        if ecpu.is_empty()
            && let Some(f) = registry_data(entry, "voltage-states1-sram")
                .and_then(|d| dvfs_frequencies(&d, &chip_name))
        {
            ecpu = f;
        }
        if pcpu.is_empty()
            && let Some(f) = registry_data(entry, "voltage-states5-sram")
                .and_then(|d| dvfs_frequencies(&d, &chip_name))
        {
            pcpu = f;
        }
    });
    (ecpu, pcpu)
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

/// One IOReport delta expressed in the model's power domains, in watts,
/// plus the per-core average frequencies from the same delta's
/// `CPU Stats` residencies (macmon `calc_freq_from_residencies`).
#[derive(Debug, Clone, Default)]
pub(crate) struct PowerReading {
    pub package: Option<f32>,
    pub cores: Option<f32>,
    pub graphics: Option<f32>,
    pub memory: Option<f32>,
    pub core_freqs: Vec<CoreFreqReading>,
    /// State names of the first CPU Stats channel in this delta (probe evidence).
    pub freq_state_names: Vec<String>,
}

/// Average frequency of one `ECPU*`/`PCPU*` channel over one delta.
/// `processor` is the cpuN index from the live cluster order, `None`
/// when the channel could not be placed there.
#[derive(Debug, Clone, Default)]
pub struct CoreFreqReading {
    pub channel: String,
    pub processor: Option<u32>,
    pub efficient: bool,
    pub mhz: Option<u32>,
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

/// Whether a channel is a per-core frequency residency channel:
/// group `CPU Stats`, subgroup `CPU Core Performance States`, channel
/// `ECPU<n>` or `PCPU<n>` (macmon `src/shared.rs` lines 59-61 and
/// `parse_cpu_core_channel`, `src/metrics.rs` lines 464-478; Ultra
/// `*_CPU` names are left out, as their IDs encode cluster and core).
fn parse_cpu_core_channel(channel: &str) -> Option<(bool, u32)> {
    if channel.contains("_CPU") {
        return None;
    }
    let (efficient, prefix) = if channel.contains("ECPU") {
        (true, "ECPU")
    } else if channel.contains("PCPU") {
        (false, "PCPU")
    } else {
        return None;
    };
    let start = channel.find(prefix)? + prefix.len();
    let digits: String = channel[start..].chars().take_while(|c| c.is_ascii_digit()).collect();
    (!digits.is_empty()).then(|| digits.parse().ok()).flatten().map(|id| (efficient, id))
}

/// cpuN index of the `core_id`-th core of `letter` in the live cluster
/// order (this machine: cpu0-5 are `E`, cpu6-9 are `P`).
fn core_processor(cluster_types: &[String], efficient: bool, core_id: u32) -> Option<u32> {
    let letter = if efficient { "E" } else { "P" };
    let mut rank = 0u32;
    for (index, kind) in cluster_types.iter().enumerate() {
        if kind == letter {
            if rank == core_id {
                return Some(index as u32);
            }
            rank += 1;
        }
    }
    None
}

/// Residency-weighted average frequency of one core channel, mirroring
/// macmon `calc_freq_from_residencies` (`src/metrics.rs` lines
/// 396-422): states after the leading `IDLE`/`DOWN`/`OFF` pair with the
/// tier's DVFS table in order. An idle core (no active residency) has
/// no average and reads `None`, never a fabricated clock.
fn calc_freq_mhz(residencies: &[(String, i64)], freqs: &[u32]) -> Option<u32> {
    if freqs.is_empty() || residencies.len() <= freqs.len() {
        return None;
    }
    let offset = residencies
        .iter()
        .position(|(name, _)| !matches!(name.as_str(), "IDLE" | "DOWN" | "OFF"))?;
    if residencies.len() - offset < freqs.len() {
        return None;
    }
    let mut usage = 0i64;
    let mut weighted = 0f64;
    for (i, freq) in freqs.iter().enumerate() {
        let residency = residencies[offset + i].1;
        if residency < 0 {
            return None;
        }
        usage += residency;
        weighted += f64::from(*freq) * residency as f64;
    }
    if usage <= 0 {
        return None;
    }
    let avg = (weighted / usage as f64).round();
    (avg.is_finite() && (100.0..=12_000.0).contains(&avg)).then_some(avg as u32)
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
    if group == "CPU Stats" && subgroup == "CPU Core Performance States" {
        return parse_cpu_core_channel(channel).is_some();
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
    /// Synthesized CLPC channels appended at open, for the probe.
    pub clpc_descriptions: Vec<String>,
    /// Live DVFS tables `(efficiency tier, performance tier)`.
    pub freq_tables: (Vec<u32>, Vec<u32>),
    /// Live cpuN cluster order (`E`/`P` per index).
    pub cluster_types: Vec<String>,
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
            let clpc_descriptions = add_clpc_channels(selected);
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
            let mut power = Self {
                sub,
                chan,
                prev: None,
                clpc_descriptions,
                freq_tables: cpu_frequency_tables(),
                cluster_types: cpu_cluster_types(),
            };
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
        let reading =
            unsafe { delta_reading(delta, elapsed, sys_w, &self.freq_tables, &self.cluster_types) };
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
unsafe fn delta_reading(
    delta: CFDictionaryRef,
    elapsed: f64,
    sys_w: Option<f32>,
    freq_tables: &(Vec<u32>, Vec<u32>),
    cluster_types: &[String],
) -> PowerReading {
    // Energy Model and CLPC counters for one domain can both appear;
    // CLPC wins per domain (macmon's source order on macOS 27), and a
    // missing reading never overwrites a present one.
    let mut energy = PowerReading::default();
    let mut clpc = PowerReading::default();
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
            if group == "CPU Stats" && subgroup == "CPU Core Performance States" {
                if let Some((efficient, core_id)) = parse_cpu_core_channel(&channel) {
                    let scount = IOReportStateGetCount(item);
                    let mut states = Vec::with_capacity(scount.max(0) as usize);
                    for si in 0..scount {
                        states.push((
                            from_cfstr(IOReportStateGetNameForIndex(item, si)),
                            IOReportStateGetResidency(item, si),
                        ));
                    }
                    if energy.freq_state_names.is_empty() {
                        energy.freq_state_names =
                            states.iter().map(|(name, _)| name.clone()).collect();
                    }
                    let table = if efficient { &freq_tables.0 } else { &freq_tables.1 };
                    energy.core_freqs.push(CoreFreqReading {
                        processor: core_processor(cluster_types, efficient, core_id),
                        efficient,
                        mhz: calc_freq_mhz(&states, table),
                        channel,
                    });
                }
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
            let target = if group == "CLPC" { &mut clpc } else { &mut energy };
            let slot = if channel.ends_with("CPU Energy") {
                &mut target.cores
            } else if channel == "GPU Energy" {
                &mut target.graphics
            } else if channel == "Package Energy" {
                &mut target.package
            } else if channel.starts_with("DRAM") {
                &mut target.memory
            } else {
                continue;
            };
            if watts.is_some() {
                *slot = watts;
            }
        }
    }
    energy.package = clpc.package.or(energy.package);
    energy.cores = clpc.cores.or(energy.cores);
    energy.graphics = clpc.graphics.or(energy.graphics);
    energy.memory = clpc.memory.or(energy.memory);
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

/// One channel of `IOReportCopyAllChannels`, with its state names.
#[derive(Debug, Clone, Default)]
pub struct IoReportChannelInfo {
    pub group: String,
    pub subgroup: String,
    pub channel: String,
    pub unit: String,
    pub states: Vec<String>,
}

/// Every channel `IOReportCopyAllChannels` reports, for the probe's
/// absence evidence (which groups exist at all on this machine).
pub fn enumerate_ioreport_channels() -> Vec<IoReportChannelInfo> {
    let mut out = Vec::new();
    unsafe {
        let all = IOReportCopyAllChannels(0, 0);
        if all.is_null() {
            return out;
        }
        let array = dict_get(all, "IOReportChannels") as CFArrayRef;
        if !array.is_null() {
            for i in 0..CFArrayGetCount(array) {
                let item = CFArrayGetValueAtIndex(array, i) as CFDictionaryRef;
                if item.is_null() {
                    continue;
                }
                let scount = IOReportStateGetCount(item);
                let mut states = Vec::with_capacity(scount.max(0) as usize);
                for si in 0..scount {
                    states.push(from_cfstr(IOReportStateGetNameForIndex(item, si)));
                }
                out.push(IoReportChannelInfo {
                    group: from_cfstr(IOReportChannelGetGroup(item)),
                    subgroup: from_cfstr(IOReportChannelGetSubGroup(item)),
                    channel: from_cfstr(IOReportChannelGetChannelName(item)),
                    unit: from_cfstr(IOReportChannelGetUnitLabel(item)).trim().to_owned(),
                    states,
                });
            }
        }
        CFRelease(all);
    }
    out
}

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
    /// Synthesized CLPC channels appended to the subscription.
    pub clpc_channels: Vec<String>,
    /// `(efficiency tier, performance tier)` DVFS tables in MHz.
    pub freq_tables: (Vec<u32>, Vec<u32>),
    /// cpuN cluster order (`E`/`P` per index) from IORegistry.
    pub cluster_types: Vec<String>,
    /// Per-core average frequencies over the probe delta.
    pub core_freqs: Vec<CoreFreqReading>,
    /// State names of the first CPU Stats channel in the probe delta.
    pub freq_state_names: Vec<String>,
    /// Every channel reported by `IOReportCopyAllChannels`.
    pub channels: Vec<IoReportChannelInfo>,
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
    report.channels = enumerate_ioreport_channels();
    if let Some(mut ior) = IoReportPower::new() {
        report.clpc_channels = ior.clpc_descriptions.clone();
        report.freq_tables = ior.freq_tables.clone();
        report.cluster_types = ior.cluster_types.clone();
        std::thread::sleep(std::time::Duration::from_millis(600));
        let reading = ior.sample_power(report.sys_power_w);
        report.package_power_w = reading.package;
        report.cpu_power_w = reading.cores;
        report.gpu_power_w = reading.graphics;
        report.memory_power_w = reading.memory;
        report.core_freqs = reading.core_freqs;
        report.freq_state_names = reading.freq_state_names;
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
    fn clpc_channels_match_macmon_ids() {
        // macmon's own test vectors (its src/clpc.rs tests).
        let channels = clpc_energy_channels("com.apple.driver.AppleT8112CLPC", "27.2.1").unwrap();
        let ids: Vec<u64> = channels.iter().map(|c| c.0).collect();
        assert_eq!(ids[..2], [0x0000_0010_b543_5137, 0x0000_0019_638d_9d52]);
        let channels = clpc_energy_channels("com.apple.driver.AppleT8132CLPC", "27.0").unwrap();
        assert_eq!(channels[0], (0x0000_0010_4a85_4d94, "CPU Energy", "nJ"));
        assert_eq!(channels[3], (0x0000_0009_6ab9_90d0, "Package Energy", "nJ"));
        assert!(clpc_energy_channels("com.apple.driver.AppleT8132CLPC", "26.6.2").is_none());
        assert!(clpc_energy_channels("com.apple.driver.AppleUnknownCLPC", "27.2").is_none());
    }

    #[test]
    fn freq_calculation_weights_active_states_and_rejects_idle() {
        let states: Vec<(String, i64)> = [("IDLE", 50), ("600", 10), ("1200", 30), ("2400", 10)]
            .iter()
            .map(|(n, r)| (n.to_string(), *r))
            .collect();
        // (600*10 + 1200*30 + 2400*10) / 50 = 1320
        assert_eq!(calc_freq_mhz(&states, &[600, 1200, 2400]), Some(1320));
        let idle: Vec<(String, i64)> =
            [("IDLE", 100), ("600", 0), ("1200", 0)].iter().map(|(n, r)| (n.to_string(), *r)).collect();
        assert_eq!(calc_freq_mhz(&idle, &[600, 1200]), None);
        assert_eq!(calc_freq_mhz(&states[..2], &[600, 1200, 2400]), None);
        assert_eq!(calc_freq_mhz(&states, &[]), None);
        // A leading DOWN is skipped like IDLE (macmon layout).
        let down: Vec<(String, i64)> =
            [("DOWN", 5), ("IDLE", 5), ("600", 10)].iter().map(|(n, r)| (n.to_string(), *r)).collect();
        assert_eq!(calc_freq_mhz(&down, &[600]), Some(600));
    }

    #[test]
    fn core_channels_parse_and_place_by_cluster_order() {
        assert_eq!(parse_cpu_core_channel("ECPU0"), Some((true, 0)));
        assert_eq!(parse_cpu_core_channel("PCPU3"), Some((false, 3)));
        assert_eq!(parse_cpu_core_channel("DIE_0_ECPU1_CPU0"), None);
        assert_eq!(parse_cpu_core_channel("MCPU0"), None);
        // This machine live: cpu0-5 are E, cpu6-9 are P.
        let clusters: Vec<String> = ["E", "E", "E", "E", "E", "E", "P", "P", "P", "P"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(core_processor(&clusters, true, 5), Some(5));
        assert_eq!(core_processor(&clusters, false, 0), Some(6));
        assert_eq!(core_processor(&clusters, false, 3), Some(9));
        assert_eq!(core_processor(&clusters, false, 4), None);
        assert_eq!(core_processor(&[], true, 0), None);
    }

    #[test]
    fn dvfs_tables_decode_pairs_in_khz_for_m4() {
        let mut data = Vec::new();
        for raw in [600_000u32, 1_200_000, 4_500_000] {
            data.extend_from_slice(&raw.to_le_bytes());
            data.extend_from_slice(&800u32.to_le_bytes());
        }
        assert_eq!(dvfs_frequencies(&data, "Apple M4 Pro"), Some(vec![600, 1200, 4500]));
        // M1-M3 store Hz: 600_000 Hz is 0 MHz, out of range.
        assert_eq!(dvfs_frequencies(&data, "Apple M3"), None);
        assert_eq!(dvfs_frequencies(&[], "Apple M4"), None);
        assert_eq!(dvfs_frequencies(&[0u8; 7], "Apple M4"), None);
        let zero = 0u32.to_le_bytes().repeat(2);
        assert_eq!(dvfs_frequencies(&zero, "Apple M4"), None);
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
