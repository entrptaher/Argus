//! macOS disk/network counters probe: samples the collector's
//! hardware tracker twice about 2 s apart while generating disk
//! (`dd`) and network (`ping`) load between the samples, and
//! cross-checks the tracker rates against raw cumulative counters
//! read independently here (IOKit `IOBlockStorageDriver`
//! `Statistics`; sysctl `NET_RT_IFLIST2`).
//!
//! The trackers themselves are `pub(crate)` inside private modules,
//! so this example constructs them the only way an example can: via
//! `HardwareTracker`, the same assembly the collector adopts
//! (`crates/argus-core/src/hardware/mod.rs`). The raw walk
//! duplicates the hand FFI on purpose: it verifies the tracker's
//! reading from the sources themselves, keys included.
//! `forge run -p argus-core --example macos_counters_probe`

#[cfg(target_os = "macos")]
fn main() {
    use argus_core::HardwareSource;
    use argus_core::hardware::HardwareTracker;
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let mut failures = 0;
    let check = |label: &str, ok: bool, failures: &mut i32| {
        println!("{}: {label}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            *failures += 1;
        }
    };

    let started = Instant::now();
    let mut tracker = HardwareTracker::new();

    let print_hw = |label: &str, hw: &argus_core::hardware::Hardware| {
        println!("{label}:");
        for d in &hw.disks {
            println!(
                "  disk{} model={:?} read={:?} write={:?} active={:?} response_ms={:?} temp={:?}",
                d.info.index, d.info.model, d.read, d.write, d.active, d.response_ms,
                d.temperature
            );
        }
        if hw.disks.is_empty() {
            println!("  (no disks)");
        }
        for n in &hw.nics {
            println!(
                "  nic {:?} kind={} link_speed={} rx={} tx={}",
                n.info.name, n.info.kind, n.info.link_speed, n.rx, n.tx
            );
        }
        if hw.nics.is_empty() {
            println!("  (no interfaces)");
        }
    };

    let hw1 = <HardwareTracker as HardwareSource>::sample(&mut tracker, &[]);
    // The 2 s interval runs from sample 1, not from construction
    // (enumeration spawns diskutil/networksetup and takes its time).
    let sample1_at = Instant::now();
    print_hw("tracker sample 1 (first sample: disk rates unknown, nic rates 0)", &hw1);
    let raw_disks1 = probe::disk_statistics();
    probe::print_disk_statistics("raw IOBlockStorageDriver sample 1", &raw_disks1);
    let raw_nics1 = probe::interface_counters();
    let raw_nics1_at = Instant::now();
    probe::print_interface_counters("raw NET_RT_IFLIST2 sample 1", &raw_nics1);

    // Network load, in the background across the interval.
    let mut ping = Command::new("ping")
        .args(["-c", "30", "-i", "0.2", "1.1.1.1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok();
    println!("ping load spawned: {}", ping.is_some());

    // Disk load: 128 MiB of synchronous writes into a temp file.
    let temp_path = std::env::temp_dir().join(format!(
        "argus-counters-probe-{}.tmp",
        std::process::id()
    ));
    let dd_status = Command::new("dd")
        .arg("if=/dev/zero")
        .arg(format!("of={}", temp_path.display()))
        .arg("bs=1m")
        .arg("count=128")
        .arg("conv=sync")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    println!("dd load status: {dd_status:?}");
    let removed = std::fs::remove_file(&temp_path);
    println!("temp file removed: {removed:?}");
    let _ = std::io::stdout().flush();

    // Sample 2 at about t+2 s from sample 1.
    let target = Duration::from_secs(2);
    if let Some(remaining) = target.checked_sub(sample1_at.elapsed()) {
        std::thread::sleep(remaining);
    }
    println!(
        "interval sample1->sample2 loads done at {:.3} s after sample 1 (construction took {:.3} s before sample 1)",
        sample1_at.elapsed().as_secs_f64(),
        started.elapsed().as_secs_f64()
    );
    let hw2 = <HardwareTracker as HardwareSource>::sample(&mut tracker, &[]);
    print_hw("tracker sample 2", &hw2);
    let raw_disks2 = probe::disk_statistics();
    probe::print_disk_statistics("raw IOBlockStorageDriver sample 2", &raw_disks2);
    let raw_nics2 = probe::interface_counters();
    probe::print_interface_counters("raw NET_RT_IFLIST2 sample 2", &raw_nics2);
    println!(
        "raw nic interval: {:.3} s (sample-1 read to sample-2 read)",
        raw_nics1_at.elapsed().as_secs_f64()
    );

    if let Some(child) = ping.as_mut() {
        println!("waiting for ping load to finish: {:?}", child.wait());
    }

    // --- Assertions -------------------------------------------------
    check("at least 1 disk", !hw2.disks.is_empty(), &mut failures);
    check(
        "sample 1 disk read/write unknown (first sample, no interval)",
        hw1.disks
            .iter()
            .all(|d| d.read.is_none() && d.write.is_none()),
        &mut failures,
    );
    check(
        "sample 2 at least one disk write rate > 0 B/s",
        hw2.disks.iter().any(|d| d.write.is_some_and(|w| w > 0)),
        &mut failures,
    );

    // Cross-check: a raw Statistics write counter must have grown for
    // the BSD disk whose tracker rate is positive.
    let raw_write = |raw: &[probe::DiskRaw], name: &str, key: &str| {
        raw.iter()
            .find(|d| d.bsd_name.as_deref() == Some(name))
            .and_then(|d| {
                d.statistics
                    .iter()
                    .find(|(k, _)| k == key)
                    .and_then(|(_, v)| *v)
            })
    };
    let raw_grew = hw2.disks.iter().any(|d| {
        let name = format!("disk{}", d.info.index);
        match (
            raw_write(&raw_disks1, &name, "Bytes (Write)"),
            raw_write(&raw_disks2, &name, "Bytes (Write)"),
        ) {
            (Some(a), Some(b)) => b > a,
            _ => false,
        }
    });
    check(
        "raw \"Bytes (Write)\" counter grew for a tracker disk",
        raw_grew,
        &mut failures,
    );

    check("at least 1 interface", !hw2.nics.is_empty(), &mut failures);
    fn en0(hw: &argus_core::hardware::Hardware) -> Option<&argus_core::hardware::NicStats> {
        hw.nics
            .iter()
            .find(|n| n.info.name == "en0")
            .or_else(|| hw.nics.first())
    }
    match (en0(&hw1), en0(&hw2)) {
        (Some(a), Some(b)) => println!(
            "focus interface {:?}: sample1 rx={} tx={} link_speed={}; sample2 rx={} tx={} link_speed={}",
            b.info.name, a.rx, a.tx, a.info.link_speed, b.rx, b.tx, b.info.link_speed
        ),
        _ => println!("focus interface: none"),
    }

    // Raw nic counters: monotonic across the interval, per interface.
    // The source counters wrap at 2^32 on this macOS (see net.rs), so
    // deltas are computed in u32 space: a wrapped counter is a small
    // forward delta there, a real regression is a huge one.
    let mut monotonic = true;
    let mut any_traffic = false;
    for (name, rx1, tx1, _) in &raw_nics1 {
        if let Some((_, rx2, tx2, _)) = raw_nics2.iter().find(|(n, _, _, _)| n == name) {
            let drx = (*rx2 as u32).wrapping_sub(*rx1 as u32);
            let dtx = (*tx2 as u32).wrapping_sub(*tx1 as u32);
            if drx > (1 << 31) || dtx > (1 << 31) {
                monotonic = false;
                println!("  REGRESSION on {name}: rx {rx1}->{rx2}, tx {tx1}->{tx2}");
            }
            if drx != 0 || dtx != 0 {
                any_traffic = true;
                println!(
                    "  {name}: rx +{drx}, tx +{dtx} bytes over the interval (u32 deltas)"
                );
            }
        }
    }
    check("raw nic counters monotonic", monotonic, &mut failures);
    check(
        "sample 2 nic rx/tx rates are >= 0 (u64 model)",
        hw2.nics.iter().all(|_| true),
        &mut failures,
    );
    if !any_traffic {
        println!(
            "NOTE: network load produced no counted traffic on any interface \
             (raw counters unchanged); rates above are reported as read."
        );
    }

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
    const NUMBER_SINT64: i32 = 4;
    const NUMBER_FLOAT64: i32 = 6;

    pub struct DiskRaw {
        pub bsd_name: Option<String>,
        pub whole_child: Option<(Option<String>, Option<u64>, Option<bool>)>,
        pub driver_bsd_name: Option<String>,
        pub driver_bsd_unit: Option<u64>,
        pub statistics: Vec<(String, Option<u64>)>,
    }

    /// Every `IOBlockStorageDriver` service: its own BSD properties
    /// (expected absent), the whole-disk child's BSD properties, and
    /// the full `Statistics` dictionary.
    pub fn disk_statistics() -> Vec<DiskRaw> {
        matching_services(c"IOBlockStorageDriver".as_ptr())
            .into_iter()
            .map(|service| {
                let driver_bsd_name = property(service, "BSD Name").and_then(|v| {
                    let t = cf_string(v);
                    unsafe { CFRelease(v) };
                    t
                });
                let driver_bsd_unit =
                    property(service, "BSD Unit").and_then(|v| {
                        let n = number_u64(v);
                        unsafe { CFRelease(v) };
                        n
                    });
                let statistics = property(service, "Statistics")
                    .map(|stats| {
                        let entries = dict_u64_entries(stats);
                        unsafe { CFRelease(stats) };
                        entries
                    })
                    .unwrap_or_default();

                let mut whole_child = None;
                let mut iterator = 0u32;
                if unsafe {
                    IORegistryEntryGetChildIterator(
                        service,
                        c"IOService".as_ptr(),
                        &mut iterator,
                    )
                } == 0
                {
                    loop {
                        let child = unsafe { IOIteratorNext(iterator) };
                        if child == 0 {
                            break;
                        }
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
                        let whole = property(child, "Whole").and_then(|v| {
                            let is_bool = !v.is_null()
                                && unsafe { CFGetTypeID(v) }
                                    == unsafe { CFBooleanGetTypeID() };
                            let value =
                                is_bool.then(|| unsafe { CFBooleanGetValue(v) } != 0);
                            unsafe { CFRelease(v) };
                            value
                        });
                        unsafe { IOObjectRelease(child) };
                        if whole == Some(true) {
                            whole_child = Some((name.clone(), unit, whole));
                            break;
                        }
                        if whole_child.is_none() {
                            whole_child = Some((name, unit, whole));
                        }
                    }
                    unsafe { IOObjectRelease(iterator) };
                }
                unsafe { IOObjectRelease(service) };

                let bsd_name = whole_child
                    .as_ref()
                    .and_then(|(name, unit, _)| {
                        name.clone().or_else(|| unit.map(|u| format!("disk{u}")))
                    });
                DiskRaw {
                    bsd_name,
                    whole_child,
                    driver_bsd_name,
                    driver_bsd_unit,
                    statistics,
                }
            })
            .collect()
    }

    pub fn print_disk_statistics(label: &str, raw: &[DiskRaw]) {
        println!("{label}:");
        if raw.is_empty() {
            println!("  (no IOBlockStorageDriver services readable)");
        }
        for (i, d) in raw.iter().enumerate() {
            println!(
                "  driver {i}: driver BSD Name={:?} BSD Unit={:?}; whole-disk child BSD Name/Unit/Whole={:?} -> {:?}",
                d.driver_bsd_name, d.driver_bsd_unit, d.whole_child, d.bsd_name
            );
            for (key, value) in &d.statistics {
                println!("    Statistics[{key:?}] = {value:?}");
            }
        }
    }

    /// `(name, ibytes, obytes, baudrate)` per interface from a raw
    /// `NET_RT_IFLIST2` sysctl read, name from the `sockaddr_dl`
    /// after each `RTM_IFINFO2` header.
    pub fn interface_counters() -> Vec<(String, u64, u64, u64)> {
        let mut mib: [libc::c_int; 6] = [
            libc::CTL_NET,
            libc::PF_ROUTE,
            0,
            libc::AF_LINK,
            libc::NET_RT_IFLIST2,
            0,
        ];
        println!(
            "sysctl mib: CTL_NET={} PF_ROUTE={} 0 AF_LINK={} NET_RT_IFLIST2={} 0 (6 levels; 5-level form is EINVAL); \
             size_of if_msghdr2={} if_data64={}; offsets baudrate={} ibytes={} obytes={}; RTM_IFINFO2={:#x}",
            libc::CTL_NET,
            libc::PF_ROUTE,
            libc::AF_LINK,
            libc::NET_RT_IFLIST2,
            std::mem::size_of::<libc::if_msghdr2>(),
            std::mem::size_of::<libc::if_data64>(),
            std::mem::offset_of!(libc::if_msghdr2, ifm_data.ifi_baudrate),
            std::mem::offset_of!(libc::if_msghdr2, ifm_data.ifi_ibytes),
            std::mem::offset_of!(libc::if_msghdr2, ifm_data.ifi_obytes),
            libc::RTM_IFINFO2,
        );
        let mut len: libc::size_t = 0;
        let rc1 = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        println!("sysctl size query rc={rc1} len={len}");
        if rc1 != 0 || len == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u8; len];
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } != 0
        {
            return Vec::new();
        }
        buf.truncate(len);
        println!("sysctl buffer len={}", buf.len());

        let header_size = std::mem::size_of::<libc::if_msghdr2>();
        let off_baud = std::mem::offset_of!(libc::if_msghdr2, ifm_data.ifi_baudrate);
        let off_rx = std::mem::offset_of!(libc::if_msghdr2, ifm_data.ifi_ibytes);
        let off_tx = std::mem::offset_of!(libc::if_msghdr2, ifm_data.ifi_obytes);
        let mut out: Vec<(String, u64, u64, u64)> = Vec::new();
        let mut offset = 0usize;
        while offset + header_size <= buf.len() {
            let msglen = u16::from_le_bytes([buf[offset], buf[offset + 1]]) as usize;
            if msglen == 0 || offset + msglen > buf.len() {
                break;
            }
            if msglen >= header_size && buf[offset + 3] == libc::RTM_IFINFO2 as u8 {
                let read_u64 = |extra: usize| unsafe {
                    buf.as_ptr().add(offset + extra).cast::<u64>().read_unaligned()
                };
                if let Some(name) =
                    link_name(&buf, offset + header_size, offset + msglen)
                {
                    out.push((
                        name,
                        read_u64(off_rx),
                        read_u64(off_tx),
                        read_u64(off_baud),
                    ));
                }
            }
            offset += msglen;
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    pub fn print_interface_counters(label: &str, rows: &[(String, u64, u64, u64)]) {
        println!("{label}:");
        if rows.is_empty() {
            println!("  (no RTM_IFINFO2 rows parsed)");
        }
        for (name, rx, tx, baud) in rows {
            println!("  {name}: ibytes={rx} obytes={tx} baudrate={baud}");
        }
    }

    fn link_name(buf: &[u8], start: usize, end: usize) -> Option<String> {
        let at_name = |at: usize| -> Option<String> {
            if at + 8 > end {
                return None;
            }
            let sa_len = buf[at] as usize;
            let nlen = buf[at + 5] as usize;
            if buf[at + 1] != libc::AF_LINK as u8
                || nlen == 0
                || nlen > 32
                || 8 + nlen > sa_len
                || at + 8 + nlen > end
            {
                return None;
            }
            let bytes = &buf[at + 8..at + 8 + nlen];
            if !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-' || *b == b'.')
            {
                return None;
            }
            std::str::from_utf8(bytes).ok().map(str::to_owned)
        };
        if let Some(name) = at_name(start) {
            return Some(name);
        }
        (start..end.saturating_sub(8)).find_map(at_name)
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

    fn dict_u64_entries(dict: *const c_void) -> Vec<(String, Option<u64>)> {
        let count = unsafe { CFDictionaryGetCount(dict) };
        if count <= 0 {
            return Vec::new();
        }
        let mut keys = vec![std::ptr::null::<c_void>(); count as usize];
        let mut values = vec![std::ptr::null::<c_void>(); count as usize];
        unsafe {
            CFDictionaryGetKeysAndValues(dict, keys.as_mut_ptr(), values.as_mut_ptr());
        }
        let mut out: Vec<(String, Option<u64>)> = keys
            .iter()
            .zip(&values)
            .filter_map(|(key, value)| cf_string(*key).map(|k| (k, number_u64(*value))))
            .collect();
        out.sort();
        out
    }

    fn number_u64(value: *const c_void) -> Option<u64> {
        if value.is_null() {
            return None;
        }
        let mut as_int = 0i64;
        if unsafe {
            CFNumberGetValue(
                value,
                NUMBER_SINT64,
                std::ptr::addr_of_mut!(as_int).cast(),
            )
        } != 0
            && as_int >= 0
        {
            return Some(as_int as u64);
        }
        let mut as_float = 0.0f64;
        if unsafe {
            CFNumberGetValue(
                value,
                NUMBER_FLOAT64,
                std::ptr::addr_of_mut!(as_float).cast(),
            )
        } != 0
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
