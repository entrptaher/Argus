//! macOS per-process GPU probe: constructs `MacGpuSource` directly,
//! samples it twice 1 s apart, and prints the top pids by util%.
//! A raw walk of the same IOAccelerator clients cross-checks the
//! deltas and dumps every `AppUsage` dictionary key seen, so the
//! memory verdict (`memory_available` stays `[false, false]`) is
//! based on keys observed live, not assumed.
//! `forge run -p argus-core --example macos_gpuprocess_probe`

#[cfg(target_os = "macos")]
fn main() {
    use argus_core::GpuSource;
    use argus_core::collector::macos_gpu::MacGpuSource;
    use std::collections::{BTreeSet, HashMap};
    use std::time::Duration;

    let raw1 = probe::gpu_clients();

    let mut source = MacGpuSource::new();
    let memory_before = source.memory_available();
    let first = source.sample();
    println!(
        "MacGpuSource sample 1 (since construction): {} pid(s) with util>0, memory_available={memory_before:?}",
        first.values().filter(|g| g.util > 0.0).count()
    );

    std::thread::sleep(Duration::from_secs(1));
    let second = source.sample();

    println!("MacGpuSource sample 2, top pids by util%:");
    let mut top: Vec<(&u32, &argus_core::gpu_process::ProcessGpu)> = second.iter().collect();
    top.sort_by(|a, b| b.1.util.total_cmp(&a.1.util));
    if top.is_empty() {
        println!("  (no pid gained GPU time in the interval)");
    }
    for (pid, gpu) in top.iter().take(10) {
        println!(
            "  pid {pid}: util={:.2}% dedicated={:?} shared={:?} engines={}",
            gpu.util,
            gpu.dedicated,
            gpu.shared,
            gpu.engines.len()
        );
    }
    let util_positive = second.values().any(|g| g.util > 0.0);
    println!(
        "memory_available after sample 2: {:?}",
        source.memory_available()
    );

    let raw2 = probe::gpu_clients();
    let mut keys = BTreeSet::new();
    keys.extend(raw1.keys.iter().cloned());
    keys.extend(raw2.keys.iter().cloned());
    println!("AppUsage dictionary keys observed live: {keys:?}");
    let mem_keys: Vec<&String> = keys
        .iter()
        .filter(|k| k.to_ascii_lowercase().contains("mem"))
        .collect();
    if mem_keys.is_empty() {
        println!("per-client memory keys in AppUsage: none observed");
    } else {
        println!("per-client memory-like keys in AppUsage: {mem_keys:?}");
    }

    // Raw cross-check: same entry ID and pid, accumulated GPU time
    // gained between the two walks, summed per pid.
    let first_ns: HashMap<u64, u64> = raw1
        .clients
        .iter()
        .map(|c| (c.entry_id, c.gpu_ns))
        .collect();
    let first_pid: HashMap<u64, i32> = raw1
        .clients
        .iter()
        .map(|c| (c.entry_id, c.pid))
        .collect();
    let gained_clients = raw2
        .clients
        .iter()
        .filter(|c| {
            first_pid.get(&c.entry_id) == Some(&c.pid)
                && c.gpu_ns > first_ns.get(&c.entry_id).copied().unwrap_or(0)
        })
        .count();
    let mut per_pid: HashMap<i32, u64> = HashMap::new();
    for c in &raw2.clients {
        if first_pid.get(&c.entry_id) == Some(&c.pid) {
            let gained = c.gpu_ns.saturating_sub(first_ns[&c.entry_id]);
            if gained > 0 {
                *per_pid.entry(c.pid).or_default() += gained;
            }
        }
    }
    let mut raw_top: Vec<(i32, u64)> = per_pid.into_iter().collect();
    raw_top.sort_by_key(|(_, ns)| std::cmp::Reverse(*ns));
    println!(
        "raw walk: {} clients (walk 1), {} clients (walk 2), {gained_clients} client(s) gained GPU time",
        raw1.clients.len(),
        raw2.clients.len()
    );
    for (pid, ns) in raw_top.iter().take(10) {
        println!("  raw pid {pid}: {:.3} ms GPU time gained", *ns as f64 / 1e6);
    }

    let mut failures = 0;
    let check = |label: &str, ok: bool, failures: &mut i32| {
        println!("{}: {label}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            *failures += 1;
        }
    };
    check(
        ">=1 pid with util>0, or idle fallback >=1 client gained accumulated GPU time (raw walk)",
        util_positive || gained_clients > 0,
        &mut failures,
    );
    check(
        "IOAccelerator clients readable unprivileged",
        !raw2.clients.is_empty(),
        &mut failures,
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
    use std::collections::BTreeSet;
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
        fn CFDictionaryGetCount(dict: *const c_void) -> isize;
        fn CFDictionaryGetKeysAndValues(
            dict: *const c_void,
            keys: *mut *const c_void,
            values: *mut *const c_void,
        );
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

    pub struct Client {
        pub entry_id: u64,
        pub pid: i32,
        pub gpu_ns: u64,
    }

    pub struct Walk {
        pub clients: Vec<Client>,
        pub keys: BTreeSet<String>,
    }

    /// The same creator-gated walk as `macos_gpu_probe`, plus every
    /// `AppUsage` dictionary key. CF type IDs are checked before a
    /// value is read as a string, number, array, or dictionary, so
    /// an unexpected driver value yields `None` instead of aborting
    /// inside CoreFoundation.
    pub fn gpu_clients() -> Walk {
        let mut clients = Vec::new();
        let mut keys = BTreeSet::new();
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
                if let Some((client, client_keys)) = client_of(child) {
                    clients.push(client);
                    keys.extend(client_keys);
                }
                unsafe { IOObjectRelease(child) };
            }
            unsafe { IOObjectRelease(iterator) };
            unsafe { IOObjectRelease(service) };
        }
        Walk { clients, keys }
    }

    fn client_of(child: u32) -> Option<(Client, Vec<String>)> {
        let creator_prop = property(child, "IOUserClientCreator")?;
        let creator = cf_string(creator_prop);
        unsafe { CFRelease(creator_prop) };
        let pid = creator.as_deref().and_then(parse_creator)?;
        let mut id = 0u64;
        if unsafe { IORegistryEntryGetRegistryEntryID(child, &mut id) } != 0 {
            return None;
        }
        let mut gpu_ns = 0u64;
        let mut keys = Vec::new();
        if let Some(usage) = property(child, "AppUsage") {
            if is_type(usage, unsafe { CFArrayGetTypeID() }) {
                let count = unsafe { CFArrayGetCount(usage) };
                for index in 0..count.max(0) {
                    let item = unsafe { CFArrayGetValueAtIndex(usage, index) };
                    if item.is_null() || !is_type(item, unsafe { CFDictionaryGetTypeID() }) {
                        continue;
                    }
                    keys.extend(dict_keys(item));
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
        Some((
            Client {
                entry_id: id,
                pid,
                gpu_ns,
            },
            keys,
        ))
    }

    fn dict_keys(dict: *const c_void) -> Vec<String> {
        let count = unsafe { CFDictionaryGetCount(dict) };
        if count <= 0 {
            return Vec::new();
        }
        let mut raw_keys = vec![std::ptr::null::<c_void>(); count as usize];
        let mut values = vec![std::ptr::null::<c_void>(); count as usize];
        unsafe {
            CFDictionaryGetKeysAndValues(dict, raw_keys.as_mut_ptr(), values.as_mut_ptr());
        }
        raw_keys
            .iter()
            .filter_map(|key| cf_string(*key))
            .collect()
    }

    fn matching_services() -> Vec<u32> {
        let matching = unsafe { IOServiceMatching(c"IOAccelerator".as_ptr()) };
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
            CFNumberGetValue(value, 6, std::ptr::addr_of_mut!(as_float).cast())
        } != 0
        {
            return Some(as_float);
        }
        let mut as_int = 0i64;
        (unsafe { CFNumberGetValue(value, 4, std::ptr::addr_of_mut!(as_int).cast()) } != 0)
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

    fn parse_creator(text: &str) -> Option<i32> {
        let rest = text.strip_prefix("pid ")?;
        let pid = rest.split_once(',').map_or(rest, |(pid, _)| pid);
        pid.trim().parse().ok()
    }
}
