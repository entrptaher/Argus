//! Times the `IOBlockStorageDriver` `Total Time (Read|Write)`
//! statistics empirically: deltas over an idle interval and over an
//! interval saturated with synchronous `dd` writes (four parallel
//! writers), compared against wall time and operation counts.
//! Hypotheses printed side by side: nanoseconds (active% near or
//! below 100 under load, latency in the µs–ms range) vs microseconds
//! (1000x larger, implausible). Lifetime averages give the same
//! comparison without any load.
//! `forge run -p argus-core --example macos_disklatency_probe`

#[cfg(target_os = "macos")]
fn main() {
    use std::collections::HashMap;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let mut failures = 0;
    let check = |label: &str, ok: bool, failures: &mut i32| {
        println!("{}: {label}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            *failures += 1;
        }
    };

    // Lifetime averages first: no load needed to reject microseconds.
    let first = probe::disk_statistics();
    println!("lifetime averages (cumulative Total Time / operations):");
    for (bsd, stats) in &first {
        let get = |k: &str| stats.get(k).copied().unwrap_or(0);
        for dir in ["Read", "Write"] {
            let ops = get(&format!("Operations ({dir})"));
            let total = get(&format!("Total Time ({dir})"));
            if ops > 0 {
                println!(
                    "  {bsd} {dir}: ops={ops} total={total} -> ns: {:.3} ms/op, us: {:.1} ms/op",
                    total as f64 / ops as f64 / 1e6,
                    total as f64 / ops as f64 / 1e3,
                );
            }
        }
    }

    let report = |label: &str, before: &HashMap<String, HashMap<String, u64>>, after: &HashMap<String, HashMap<String, u64>>, wall: Duration| -> f64 {
        println!("interval {label}: wall = {:.3} s", wall.as_secs_f64());
        let wall_ns = wall.as_nanos() as f64;
        let mut best_active_ns = 0.0f64;
        for (bsd, b) in before {
            let Some(a) = after.get(bsd) else { continue };
            let d = |k: &str| a.get(k).copied().unwrap_or(0).saturating_sub(b.get(k).copied().unwrap_or(0));
            let (dtr, dtw) = (d("Total Time (Read)"), d("Total Time (Write)"));
            let ops = d("Operations (Read)") + d("Operations (Write)");
            let sum = (dtr + dtw) as f64;
            let active_ns = sum / wall_ns * 100.0;
            let latency_ns_ms = if ops > 0 { sum / ops as f64 / 1e6 } else { 0.0 };
            if ops > 0 {
                println!(
                    "  {bsd}: dOpsR={} dOpsW={} dBytesR={} dBytesW={} dTotalR={} dTotalW={} | ns-hypothesis: active={:.1}% latency={:.3} ms | us-hypothesis: active={:.0}% latency={:.0} ms",
                    d("Operations (Read)"),
                    d("Operations (Write)"),
                    d("Bytes (Read)"),
                    d("Bytes (Write)"),
                    dtr,
                    dtw,
                    active_ns,
                    latency_ns_ms,
                    active_ns * 1000.0,
                    latency_ns_ms * 1000.0,
                );
                if bsd == "disk0" {
                    best_active_ns = active_ns;
                }
            }
        }
        best_active_ns
    };

    let t0 = Instant::now();
    let s0 = probe::disk_statistics();
    std::thread::sleep(Duration::from_secs(2));
    let s1 = probe::disk_statistics();
    let idle_active = report("idle (2 s)", &s0, &s1, t0.elapsed());

    // Load: four synchronous writers looping over 32 MiB files.
    let tmp = std::env::temp_dir();
    let mut writers = Vec::new();
    let mut files = Vec::new();
    for i in 0..4 {
        let path = tmp.join(format!("argus-disklatency-probe-{i}-{}.tmp", std::process::id()));
        let script = format!(
            "while :; do dd if=/dev/zero of={} bs=1m count=32 conv=sync 2>/dev/null; done",
            path.display()
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]).stdout(Stdio::null()).stderr(Stdio::null());
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        match cmd.spawn() {
            Ok(child) => writers.push(child),
            Err(e) => println!("writer {i} spawn failed: {e}"),
        }
        files.push(path);
    }
    println!("writers spawned: {}", writers.len());

    let s2 = probe::disk_statistics();
    let t2 = Instant::now();
    std::thread::sleep(Duration::from_secs(3));
    let s3 = probe::disk_statistics();
    let load_wall = t2.elapsed();
    let load_active = report("dd sync-write load (3 s)", &s2, &s3, load_wall);

    for child in &mut writers {
        unsafe {
            libc::killpg(child.id() as i32, libc::SIGTERM);
        }
        let _ = child.wait();
    }
    for f in &files {
        let _ = std::fs::remove_file(f);
    }
    println!("writers stopped, temp files removed");

    // Load-interval operation counts on the internal disk.
    let d = |k: &str| {
        s3.get("disk0")
            .and_then(|m| m.get(k).copied())
            .unwrap_or(0)
            .saturating_sub(s2.get("disk0").and_then(|m| m.get(k).copied()).unwrap_or(0))
    };
    let load_ops = d("Operations (Read)") + d("Operations (Write)");
    let load_sum = (d("Total Time (Read)") + d("Total Time (Write)")) as f64;
    let load_latency_ms = if load_ops > 0 { load_sum / load_ops as f64 / 1e6 } else { 0.0 };

    check("load produced >1000 operations on disk0", load_ops > 1000, &mut failures);
    check(
        "ns hypothesis: load latency within 0.001..50 ms",
        (0.001..=50.0).contains(&load_latency_ms),
        &mut failures,
    );
    check(
        "ns hypothesis: load active >= 10% (saturated writers)",
        load_active >= 10.0,
        &mut failures,
    );
    check(
        "ns hypothesis: load active exceeds idle active",
        load_active > idle_active,
        &mut failures,
    );
    println!(
        "summary: idle_active_ns={idle_active:.1}% load_active_ns={load_active:.1}% load_latency_ns={load_latency_ms:.3} ms (us hypothesis would read {:.0} ms)",
        load_latency_ms * 1000.0
    );

    if failures > 0 {
        println!("RESULT: FAIL ({failures} checks failed)");
        std::process::exit(1);
    }
    println!("RESULT: PASS");
}

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
mod probe {
    use std::collections::HashMap;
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
        fn IORegistryEntryGetChildIterator(
            entry: u32,
            plane: *const c_char,
            iterator: *mut u32,
        ) -> i32;
        fn IORegistryEntryCreateCFProperty(
            entry: u32,
            key: *const c_void,
            allocator: *const c_void,
            options: u32,
        ) -> *const c_void;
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
        fn CFDictionaryGetCount(dict: *const c_void) -> isize;
        fn CFDictionaryGetKeysAndValues(
            dict: *const c_void,
            keys: *mut *const c_void,
            values: *mut *const c_void,
        );
        fn CFNumberGetValue(number: *const c_void, kind: i32, value: *mut c_void) -> u8;
        fn CFGetTypeID(value: *const c_void) -> usize;
        fn CFBooleanGetTypeID() -> usize;
        fn CFBooleanGetValue(boolean: *const c_void) -> u8;
        fn CFRelease(value: *const c_void);
    }

    const UTF8: u32 = 0x0800_0100;

    /// BSD name -> full `Statistics` dictionary (u64 values only).
    pub fn disk_statistics() -> HashMap<String, HashMap<String, u64>> {
        let mut out = HashMap::new();
        for service in matching_services(c"IOBlockStorageDriver".as_ptr()) {
            let stats = property(service, "Statistics").map(|s| {
                let entries = dict_u64_entries(s);
                unsafe { CFRelease(s) };
                entries
            });
            let name = driver_bsd_name(service);
            unsafe { IOObjectRelease(service) };
            if let (Some(stats), Some(name)) = (stats, name) {
                out.insert(name, stats);
            }
        }
        out
    }

    fn driver_bsd_name(service: u32) -> Option<String> {
        let mut iterator = 0u32;
        if unsafe {
            IORegistryEntryGetChildIterator(service, c"IOService".as_ptr(), &mut iterator)
        } != 0
        {
            return None;
        }
        let mut result = None;
        loop {
            let child = unsafe { IOIteratorNext(iterator) };
            if child == 0 {
                break;
            }
            let whole = property(child, "Whole").and_then(|v| {
                let is_bool =
                    !v.is_null() && unsafe { CFGetTypeID(v) } == unsafe { CFBooleanGetTypeID() };
                let value = is_bool.then(|| unsafe { CFBooleanGetValue(v) } != 0);
                unsafe { CFRelease(v) };
                value
            });
            let name = property(child, "BSD Name").and_then(|v| {
                let t = cf_string(v);
                unsafe { CFRelease(v) };
                t
            });
            let unit = property(child, "BSD Unit").and_then(|v| {
                let n = number_u64(v);
                unsafe { CFRelease(v) };
                n
            });
            unsafe { IOObjectRelease(child) };
            if whole == Some(true) {
                result = name.filter(|n| whole_index(n).is_some()).or_else(|| unit.map(|u| format!("disk{u}")));
                if result.is_some() {
                    break;
                }
            }
        }
        unsafe { IOObjectRelease(iterator) };
        result
    }

    fn whole_index(name: &str) -> Option<()> {
        let rest = name.strip_prefix("disk")?;
        let digits: usize = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        (digits > 0 && rest[digits..].is_empty()).then_some(())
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
        out
    }

    fn property(entry: u32, key: &str) -> Option<*const c_void> {
        let key = cf_create_string(key)?;
        let value = unsafe { IORegistryEntryCreateCFProperty(entry, key, std::ptr::null(), 0) };
        unsafe { CFRelease(key) };
        (!value.is_null()).then_some(value)
    }

    fn dict_u64_entries(dict: *const c_void) -> HashMap<String, u64> {
        let count = unsafe { CFDictionaryGetCount(dict) };
        if count <= 0 {
            return HashMap::new();
        }
        let mut keys = vec![std::ptr::null::<c_void>(); count as usize];
        let mut values = vec![std::ptr::null::<c_void>(); count as usize];
        unsafe {
            CFDictionaryGetKeysAndValues(dict, keys.as_mut_ptr(), values.as_mut_ptr());
        }
        keys.iter()
            .zip(&values)
            .filter_map(|(k, v)| cf_string(*k).and_then(|key| number_u64(*v).map(|n| (key, n))))
            .collect()
    }

    fn number_u64(value: *const c_void) -> Option<u64> {
        if value.is_null() {
            return None;
        }
        let mut as_int = 0i64;
        if unsafe { CFNumberGetValue(value, 4, std::ptr::addr_of_mut!(as_int).cast()) } != 0
            && as_int >= 0
        {
            return Some(as_int as u64);
        }
        let mut as_float = 0.0f64;
        if unsafe { CFNumberGetValue(value, 6, std::ptr::addr_of_mut!(as_float).cast()) } != 0
            && as_float.is_finite()
            && as_float >= 0.0
        {
            return Some(as_float as u64);
        }
        None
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
}
