//! macOS GPU probe: tracker readings (name/VRAM/utilization, sampled
//! twice 1 s apart) cross-checked against a raw dump of the
//! `IOAccelerator` services' `PerformanceStatistics` dictionaries, plus
//! a per-process GPU-time walk over the services' user clients
//! (`IOUserClientCreator` pid + `AppUsage` `accumulatedGPUTime`).
//! The raw walk duplicates the hand FFI on purpose: it verifies the
//! tracker's reading from the dictionary itself, keys included.
//! `forge run -p argus-core --example macos_gpu_probe`

#[cfg(target_os = "macos")]
fn main() {
    use argus_core::HardwareSource;
    use argus_core::hardware::HardwareTracker;
    use std::collections::HashMap;

    let mut failures = 0;
    let check = |label: &str, ok: bool, failures: &mut i32| {
        println!("{}: {label}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            *failures += 1;
        }
    };

    let mut tracker = HardwareTracker::new();
    let print_tracker = |label: &str, hw: &argus_core::hardware::Hardware| {
        println!("{label}:");
        for g in &hw.gpus {
            println!(
                "  adapter name={:?} dedicated_total={} util={:.1} engines={:?} engine_utils={:?}",
                g.info.name, g.info.dedicated_total, g.util, g.info.engines, g.engines
            );
        }
        if hw.gpus.is_empty() {
            println!("  (no adapters)");
        }
    };

    let hw1 = <HardwareTracker as HardwareSource>::sample(&mut tracker, &[]);
    print_tracker("tracker sample 1", &hw1);
    let raw1 = probe::performance_statistics();
    print_raw("raw sample 1", &raw1);
    let clients1 = probe::gpu_clients();
    let clients1_at = std::time::Instant::now();

    std::thread::sleep(std::time::Duration::from_secs(1));

    let hw2 = <HardwareTracker as HardwareSource>::sample(&mut tracker, &[]);
    print_tracker("tracker sample 2", &hw2);
    let raw2 = probe::performance_statistics();
    print_raw("raw sample 2", &raw2);
    let clients2 = probe::gpu_clients();
    let elapsed_ns = clients1_at.elapsed().as_nanos().max(1) as f64;

    check("at least 1 adapter", !hw2.gpus.is_empty(), &mut failures);
    let device_util = |raw: &[Vec<(String, Option<f64>)>]| {
        raw.iter().find_map(|dict| {
            dict.iter()
                .find(|(key, _)| key == "Device Utilization %")
                .and_then(|(_, value)| *value)
        })
    };
    let raw_util = device_util(&raw2);
    check(
        "\"Device Utilization %\" present in PerformanceStatistics",
        raw_util.is_some_and(|v| (0.0..=100.0).contains(&v)),
        &mut failures,
    );
    check(
        "tracker util is a 0..=100 reading",
        hw2.gpus
            .first()
            .is_some_and(|g| g.util.is_finite() && (0.0..=100.0).contains(&g.util)),
        &mut failures,
    );

    // Per-process GPU time: delta of accumulatedGPUTime per client entry,
    // summed per pid, over the interval between the two walks.
    println!(
        "per-process clients: {} entries (sample 1), {} entries (sample 2)",
        clients1.len(),
        clients2.len()
    );
    let first: HashMap<u64, i32> = clients1
        .iter()
        .map(|c| (c.entry_id, c.pid))
        .collect();
    let first_ns: HashMap<u64, u64> = clients1
        .iter()
        .map(|c| (c.entry_id, c.gpu_ns))
        .collect();
    let mut per_pid: HashMap<i32, u64> = HashMap::new();
    for c in &clients2 {
        if first.get(&c.entry_id) == Some(&c.pid) {
            let gained = c.gpu_ns.saturating_sub(first_ns[&c.entry_id]);
            *per_pid.entry(c.pid).or_default() += gained;
        }
    }
    let mut top: Vec<(i32, u64)> = per_pid.into_iter().collect();
    top.sort_by_key(|(_, ns)| std::cmp::Reverse(*ns));
    println!("per-process GPU time over {:.3} s (top 10 by delta):", elapsed_ns / 1e9);
    if top.is_empty() {
        println!("  (no client gained GPU time in the interval)");
    }
    for (pid, ns) in top.iter().take(10) {
        println!(
            "  pid {pid}: {:.2}% of interval ({:.3} ms GPU time)",
            *ns as f64 / elapsed_ns * 100.0,
            *ns as f64 / 1e6
        );
    }
    check(
        "per-process GPU clients readable unprivileged",
        !clients2.is_empty() && clients2.iter().any(|c| c.gpu_ns > 0),
        &mut failures,
    );

    if failures > 0 {
        println!("RESULT: FAIL ({failures} checks failed)");
        std::process::exit(1);
    }
    println!("RESULT: PASS");
}

#[cfg(target_os = "macos")]
fn print_raw(label: &str, raw: &[Vec<(String, Option<f64>)>]) {
    println!("{label}:");
    if raw.is_empty() {
        println!("  (no PerformanceStatistics readable)");
    }
    for (i, dict) in raw.iter().enumerate() {
        println!("  service {i}:");
        for (key, value) in dict {
            match value {
                Some(v) if v.fract() == 0.0 && v.abs() < 9.3e18 => {
                    println!("    {key} = {}", *v as i64);
                }
                Some(v) => println!("    {key} = {v}"),
                None => println!("    {key} = <non-number>"),
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
mod probe {
    use std::ffi::{c_char, c_void, CStr, CString};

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
        fn CFDictionaryGetValue(
            dict: *const c_void,
            key: *const c_void,
        ) -> *const c_void;
        fn CFDictionaryGetCount(dict: *const c_void) -> isize;
        fn CFDictionaryGetKeysAndValues(
            dict: *const c_void,
            keys: *mut *const c_void,
            values: *mut *const c_void,
        );
        fn CFArrayGetCount(array: *const c_void) -> isize;
        fn CFArrayGetValueAtIndex(array: *const c_void, index: isize) -> *const c_void;
        fn CFNumberGetValue(number: *const c_void, kind: i32, value: *mut c_void) -> u8;
        fn CFRelease(value: *const c_void);
    }

    const UTF8: u32 = 0x0800_0100;
    const NUMBER_FLOAT64: i32 = 6;
    const NUMBER_SINT64: i32 = 4;

    pub struct Client {
        pub entry_id: u64,
        pub pid: i32,
        pub gpu_ns: u64,
    }

    /// Every `PerformanceStatistics` dictionary, keys sorted. A value is
    /// `None` when it is not a CFNumber.
    pub fn performance_statistics() -> Vec<Vec<(String, Option<f64>)>> {
        matching_services(c"IOAccelerator".as_ptr())
            .into_iter()
            .filter_map(|entry| {
                let stats = property(entry, "PerformanceStatistics");
                let entries = stats.map(dict_entries);
                if let Some(stats) = stats {
                    unsafe { CFRelease(stats) };
                }
                unsafe { IOObjectRelease(entry) };
                entries
            })
            .collect()
    }

    /// `(entry ID, pid, accumulated GPU ns)` per `IOAccelerator` user
    /// client. Children come and go; a walk interrupted mid-flight just
    /// yields fewer entries for that sample.
    pub fn gpu_clients() -> Vec<Client> {
        let mut out = Vec::new();
        for service in matching_services(c"IOAccelerator".as_ptr()) {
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

    fn client_of(child: u32) -> Option<Client> {
        let creator_prop = property(child, "IOUserClientCreator")?;
        let creator = cf_string(creator_prop);
        unsafe { CFRelease(creator_prop) };
        let pid = creator.as_deref().and_then(parse_creator)?;
        let mut id = 0u64;
        if unsafe { IORegistryEntryGetRegistryEntryID(child, &mut id) } != 0 {
            return None;
        }
        let mut gpu_ns = 0u64;
        if let Some(usage) = property(child, "AppUsage") {
            let count = unsafe { CFArrayGetCount(usage) };
            for index in 0..count.max(0) {
                let item = unsafe { CFArrayGetValueAtIndex(usage, index) };
                if item.is_null() {
                    continue;
                }
                if let Some(ns) = dict_f64(item, "accumulatedGPUTime") {
                    if ns >= 0.0 {
                        gpu_ns = gpu_ns.saturating_add(ns as u64);
                    }
                }
            }
            unsafe { CFRelease(usage) };
        }
        Some(Client {
            entry_id: id,
            pid,
            gpu_ns,
        })
    }

    fn matching_services(class: *const c_char) -> Vec<u32> {
        let matching = unsafe { IOServiceMatching(class) };
        if matching.is_null() {
            return Vec::new();
        }
        let mut iterator = 0u32;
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
        // Callers release each entry. The collect-then-read split keeps
        // this probe free of iterator lifetime plumbing.
        out
    }

    fn property(entry: u32, key: &str) -> Option<*const c_void> {
        let key = cf_create_string(key)?;
        let value = unsafe { IORegistryEntryCreateCFProperty(entry, key, std::ptr::null(), 0) };
        unsafe { CFRelease(key) };
        (!value.is_null()).then_some(value)
    }

    fn dict_entries(dict: *const c_void) -> Vec<(String, Option<f64>)> {
        let count = unsafe { CFDictionaryGetCount(dict) };
        if count <= 0 {
            return Vec::new();
        }
        let mut keys = vec![std::ptr::null::<c_void>(); count as usize];
        let mut values = vec![std::ptr::null::<c_void>(); count as usize];
        unsafe {
            CFDictionaryGetKeysAndValues(dict, keys.as_mut_ptr(), values.as_mut_ptr());
        }
        let mut out: Vec<(String, Option<f64>)> = keys
            .iter()
            .zip(&values)
            .filter_map(|(key, value)| {
                cf_string(*key).map(|key| (key, number_f64(*value)))
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn dict_f64(dict: *const c_void, key: &str) -> Option<f64> {
        let key = cf_create_string(key)?;
        let value = unsafe { CFDictionaryGetValue(dict, key) };
        unsafe { CFRelease(key) };
        (!value.is_null()).then(|| number_f64(value)).flatten()
    }

    fn number_f64(value: *const c_void) -> Option<f64> {
        if value.is_null() {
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
        (unsafe {
            CFNumberGetValue(value, NUMBER_SINT64, std::ptr::addr_of_mut!(as_int).cast())
        } != 0)
            .then_some(as_int as f64)
    }

    fn cf_string(value: *const c_void) -> Option<String> {
        if value.is_null() {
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
            CFStringGetCString(
                value,
                buf.as_mut_ptr().cast(),
                buf.len() as isize,
                UTF8,
            )
        };
        (ok != 0).then(|| {
            let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
            String::from_utf8_lossy(&buf[..end]).into_owned()
        })
    }

    fn cf_create_string(text: &str) -> Option<*const c_void> {
        let c_text = CString::new(text).ok()?;
        let created = unsafe {
            CFStringCreateWithCString(std::ptr::null(), c_text.as_ptr(), UTF8)
        };
        (!created.is_null()).then_some(created)
    }

    fn parse_creator(text: &str) -> Option<i32> {
        let rest = text.strip_prefix("pid ")?;
        let pid = rest.split_once(',').map_or(rest, |(pid, _)| pid);
        pid.trim().parse().ok()
    }

}
