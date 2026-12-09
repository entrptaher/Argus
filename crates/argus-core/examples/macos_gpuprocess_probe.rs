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

    // Exhaustive enumeration: every property (via
    // `IORegistryEntryCreateCFProperties`) of every IOAccelerator
    // service and every descendant node, so a per-pid memory source
    // cannot hide behind the narrower AppUsage-only walk above.
    let ex = probe::exhaustive();
    println!("--- exhaustive IOAccelerator enumeration ---");
    println!(
        "nodes visited: {} (services: {}, clients with IOUserClientCreator: {})",
        ex.nodes, ex.services, ex.clients
    );
    for (role, keys) in &ex.keys_by_role {
        println!("  keys on {role} ({}): {keys:?}", keys.len());
    }
    println!("candidate memory keys present on clients: {:?}", ex.candidate_hits);
    if ex.mem_hits.is_empty() {
        println!("  memory-like keys on any node: none");
    } else {
        for hit in &ex.mem_hits {
            println!("  MEMLIKE {hit}");
        }
    }
    for sample in &ex.perf_samples {
        println!("  PERF {sample}");
    }
    for sample in &ex.appusage_samples {
        println!("  APPUSAGE {sample}");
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
    use std::collections::{BTreeMap, BTreeSet, HashMap};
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
        fn IORegistryEntryCreateCFProperties(
            entry: u32,
            properties: *mut *const c_void,
            allocator: *const c_void,
            options: u32,
        ) -> i32;
        fn IORegistryEntryGetName(entry: u32, name: *mut c_char) -> i32;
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
        fn CFBooleanGetTypeID() -> usize;
        fn CFBooleanGetValue(boolean: *const c_void) -> u8;
        fn CFDataGetTypeID() -> usize;
        fn CFDataGetLength(data: *const c_void) -> isize;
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

    // --- Exhaustive enumeration -------------------------------------------
    // Every property of every node under every IOAccelerator service,
    // recursively (IOService plane, depth 3). Read-only.

    pub struct Exhaustive {
        pub nodes: usize,
        pub services: usize,
        pub clients: usize,
        pub keys_by_role: BTreeMap<String, BTreeSet<String>>,
        pub mem_hits: Vec<String>,
        pub candidate_hits: Vec<String>,
        pub perf_samples: Vec<String>,
        pub appusage_samples: Vec<String>,
    }

    const CANDIDATES: [&str; 10] = [
        "memory",
        "allocatedMemory",
        "VRAM",
        "gpuMemory",
        "gpuMemoryUsed",
        "residentMemory",
        "allocatedBytes",
        "memoryUsage",
        "sharedMemory",
        "dedicatedMemory",
    ];

    struct ExState {
        nodes: usize,
        clients: usize,
        keys_by_role: BTreeMap<String, BTreeSet<String>>,
        // (role, key) -> rendered sample values, first few distinct.
        mem_samples: BTreeMap<(String, String), Vec<String>>,
        candidate_counts: HashMap<String, usize>,
        perf_samples: Vec<String>,
        appusage_samples: Vec<String>,
    }

    pub fn exhaustive() -> Exhaustive {
        let mut state = ExState {
            nodes: 0,
            clients: 0,
            keys_by_role: BTreeMap::new(),
            mem_samples: BTreeMap::new(),
            candidate_counts: HashMap::new(),
            perf_samples: Vec::new(),
            appusage_samples: Vec::new(),
        };
        let services = matching_services();
        let service_count = services.len();
        for service in services {
            walk_node(service, 0, &mut state);
            unsafe { IOObjectRelease(service) };
        }
        let mut mem_hits: Vec<String> = Vec::new();
        for ((role, key), values) in &state.mem_samples {
            mem_hits.push(format!("{role}:{key} = {}", values.join(" | ")));
        }
        mem_hits.sort();
        // Cap volume: the summary in `main` prints one line per hit.
        mem_hits.truncate(80);
        let candidate_hits: Vec<String> = CANDIDATES
            .iter()
            .filter_map(|c| {
                state
                    .candidate_counts
                    .get(*c)
                    .map(|n| format!("{c} on {n}/{} clients", state.clients))
            })
            .collect();
        Exhaustive {
            nodes: state.nodes,
            services: service_count,
            clients: state.clients,
            keys_by_role: state.keys_by_role,
            mem_hits,
            candidate_hits,
            perf_samples: state.perf_samples,
            appusage_samples: state.appusage_samples,
        }
    }

    fn walk_node(entry: u32, depth: usize, state: &mut ExState) {
        state.nodes += 1;
        let mut name_buf = [0u8; 128];
        let name = if unsafe { IORegistryEntryGetName(entry, name_buf.as_mut_ptr().cast()) } == 0 {
            let end = name_buf.iter().position(|b| *b == 0).unwrap_or(name_buf.len());
            String::from_utf8_lossy(&name_buf[..end]).into_owned()
        } else {
            String::new()
        };
        let mut props: *const c_void = std::ptr::null();
        if unsafe { IORegistryEntryCreateCFProperties(entry, &mut props, std::ptr::null(), 0) } != 0
            || props.is_null()
        {
            return;
        }
        let entries = dict_entries(props);
        let is_client = entries.iter().any(|(k, _)| k == "IOUserClientCreator");
        if is_client {
            state.clients += 1;
        }
        let role = if depth == 0 {
            "service".to_owned()
        } else if is_client {
            "client".to_owned()
        } else {
            format!("child-depth{depth}")
        };
        let mut creator = String::new();
        for (key, value) in &entries {
            state.keys_by_role.entry(role.clone()).or_default().insert(key.clone());
            if key == "IOUserClientCreator" {
                creator = describe_value(*value, 0);
            }
            if is_client && CANDIDATES.contains(&key.as_str()) {
                *state.candidate_counts.entry(key.clone()).or_default() += 1;
            }
            let lower = key.to_ascii_lowercase();
            let mem_like = lower.contains("mem")
                || lower.contains("vram")
                || lower.contains("allocat")
                || lower.contains("budget")
                || lower.contains("resident")
                || lower.contains("dedicated")
                || lower.contains("shared")
                || lower.contains("bytes");
            if mem_like {
                let rendered = describe_value(*value, 1);
                let bucket = state
                    .mem_samples
                    .entry((role.clone(), key.clone()))
                    .or_default();
                if bucket.len() < 3 && !bucket.contains(&rendered) {
                    bucket.push(rendered);
                }
            }
            if matches!(key.as_str(), "SurfaceList" | "SchedulerState" | "AGCInfo")
                && state.perf_samples.len() < 8
            {
                state
                    .perf_samples
                    .push(format!("service[{name}] {key} = {}", describe_value(*value, 2)));
            }
            if key == "PerformanceStatistics" && state.perf_samples.len() < 8 {
                state.perf_samples.push(format!(
                    "service[{name}] PerformanceStatistics = {}",
                    describe_value(*value, 2)
                ));
            }
            if key == "AppUsage" && is_client && state.appusage_samples.len() < 3 {
                state.appusage_samples.push(format!(
                    "client[{name} {creator}] AppUsage = {}",
                    describe_value(*value, 2)
                ));
            }
        }
        unsafe { CFRelease(props) };
        if depth >= 3 {
            return;
        }
        let mut iterator = 0u32;
        if unsafe { IORegistryEntryGetChildIterator(entry, c"IOService".as_ptr(), &mut iterator) }
            != 0
        {
            return;
        }
        loop {
            let child = unsafe { IOIteratorNext(iterator) };
            if child == 0 {
                break;
            }
            walk_node(child, depth + 1, state);
            unsafe { IOObjectRelease(child) };
        }
        unsafe { IOObjectRelease(iterator) };
    }

    fn dict_entries(dict: *const c_void) -> Vec<(String, *const c_void)> {
        let count = unsafe { CFDictionaryGetCount(dict) };
        if count <= 0 {
            return Vec::new();
        }
        let mut keys = vec![std::ptr::null::<c_void>(); count as usize];
        let mut values = vec![std::ptr::null::<c_void>(); count as usize];
        unsafe {
            CFDictionaryGetKeysAndValues(dict, keys.as_mut_ptr(), values.as_mut_ptr());
        }
        keys.iter()
            .zip(&values)
            .filter_map(|(k, v)| cf_string(*k).map(|key| (key, *v)))
            .collect()
    }

    fn describe_value(value: *const c_void, depth: usize) -> String {
        if value.is_null() {
            return "null".to_owned();
        }
        let tid = unsafe { CFGetTypeID(value) };
        let text = if tid == unsafe { CFStringGetTypeID() } {
            format!("{:?}", cf_string(value).unwrap_or_default())
        } else if tid == unsafe { CFNumberGetTypeID() } {
            match number_f64(value) {
                Some(f) if f == f.trunc() && f.abs() < 9.0e15 => format!("{}", f as i64),
                Some(f) => format!("{f}"),
                None => "number?".to_owned(),
            }
        } else if tid == unsafe { CFBooleanGetTypeID() } {
            format!("{}", unsafe { CFBooleanGetValue(value) } != 0)
        } else if tid == unsafe { CFDictionaryGetTypeID() } {
            let entries = dict_entries(value);
            if depth == 0 {
                format!("dict[{} keys]", entries.len())
            } else {
                let parts: Vec<String> = entries
                    .iter()
                    .take(24)
                    .map(|(k, v)| format!("{k}={}", describe_value(*v, depth - 1)))
                    .collect();
                format!("dict{{{}}}", parts.join(", "))
            }
        } else if tid == unsafe { CFArrayGetTypeID() } {
            let count = unsafe { CFArrayGetCount(value) };
            if depth == 0 {
                format!("array[{count}]")
            } else {
                let parts: Vec<String> = (0..count.min(2))
                    .map(|i| describe_value(unsafe { CFArrayGetValueAtIndex(value, i) }, depth - 1))
                    .collect();
                format!("array[{count}]{{{}}}", parts.join(", "))
            }
        } else if tid == unsafe { CFDataGetTypeID() } {
            format!("data[{} bytes]", unsafe { CFDataGetLength(value) })
        } else {
            format!("cf-type-{tid:x}")
        };
        if text.chars().count() > 700 {
            format!("{}...", text.chars().take(700).collect::<String>())
        } else {
            text
        }
    }
}
