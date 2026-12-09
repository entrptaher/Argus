//! Linux hardware sections over `/proc` and `/sys`: CPU identity,
//! memory size, physical disks, network adapters, GPUs, and
//! batteries. Only values these filesystems actually report are
//! filled in; every other model field keeps its unknown default,
//! mirroring the macOS sections in `disk.rs` / `net.rs` / `gpu.rs` /
//! `battery.rs` (which stay untouched — this module is their Linux
//! counterpart, composed by the `HardwareTracker` in `super`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{
    BatteryInfo, BatteryStats, CpuInfo, DiskInfo, DiskStats, GpuInfo, GpuStats, GpuUtilSource,
    Hardware, MemoryInfo, NicInfo, NicStats,
};

const DISK_RESCAN: Duration = Duration::from_secs(60);
/// `nvidia-smi` answers for the whole board and wakes the card;
/// throttle it like the Windows gate's idle reads.
const NVML_REFRESH: Duration = Duration::from_secs(5);

fn read_trimmed(path: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn read_u64(path: &str) -> Option<u64> {
    read_trimmed(path).and_then(|text| text.parse().ok())
}

fn read_i64(path: &str) -> Option<i64> {
    read_trimmed(path).and_then(|text| text.parse().ok())
}

/// Brand, vendor, socket/core/thread counts, and cache sizes. Perf
/// levels stay 0: `/sys` topology files name core types only on
/// hybrid systems with explicit `core_type` entries, which this
/// phase does not read. Per-thread rows stay empty, as on macOS.
pub(crate) fn cpu_info() -> CpuInfo {
    let text = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let (mut name, mut vendor, mut flags) = (String::new(), String::new(), String::new());
    let (mut processors_tally, mut cpu_cores, mut physical_ids, mut core_keys) =
        (0u32, 0u32, HashSet::new(), HashSet::new());
    let mut physical_id = String::new();
    // Assigned by every `core id` line before its only read (the
    // `(physical_id, core_id)` pair insert in that same arm).
    let mut core_id: String;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match key {
            "model name" if name.is_empty() => {
                name = value.split_whitespace().collect::<Vec<_>>().join(" ");
            }
            "vendor_id" if vendor.is_empty() => vendor = value.to_owned(),
            "flags" if flags.is_empty() => flags = value.to_owned(),
            "processor" => processors_tally += 1,
            "physical id" => {
                physical_ids.insert(value.to_owned());
                physical_id = value.to_owned();
            }
            // `core id` follows `physical id` within the same block,
            // so the pair is complete here (the `processor` line
            // leads the block).
            "core id" => {
                core_id = value.to_owned();
                if !physical_id.is_empty() {
                    core_keys.insert((physical_id.clone(), core_id.clone()));
                }
            }
            "cpu cores" if cpu_cores == 0 => cpu_cores = value.parse().unwrap_or(0),
            _ => {}
        }
    }
    let logical_from_stat = std::fs::read_to_string("/proc/stat")
        .map(|text| {
            text.lines()
                .filter(|line| {
                    line.starts_with("cpu")
                        && line[3..].chars().next().is_some_and(|c| c.is_ascii_digit())
                })
                .count() as u32
        })
        .unwrap_or(0);
    let logical = processors_tally.max(logical_from_stat).max(1);
    let sockets = (physical_ids.len() as u32).max(1);
    let cores = if !core_keys.is_empty() {
        core_keys.len() as u32
    } else if cpu_cores > 0 {
        cpu_cores * sockets
    } else {
        logical
    };
    let (l1, l2, l3) = cache_sizes();
    CpuInfo {
        name,
        vendor,
        sockets,
        cores,
        logical,
        l1,
        l2,
        l3,
        virtualization: flags.split_whitespace().any(|f| f == "vmx" || f == "svm"),
        ..Default::default()
    }
}

/// Cache totals at `cpu0` from `/sys/devices/system/cpu/cpu0/cache`:
/// L1 sums the data and instruction caches, L2/L3 their single level.
fn cache_sizes() -> (u64, u64, u64) {
    let (mut l1, mut l2, mut l3) = (0u64, 0u64, 0u64);
    let Ok(read) = std::fs::read_dir("/sys/devices/system/cpu/cpu0/cache") else {
        return (0, 0, 0);
    };
    for entry in read.flatten() {
        let dir = entry.path();
        let Some(level) = read_u64(&format!("{}/level", dir.display())) else {
            continue;
        };
        let Some(size_text) = read_trimmed(&format!("{}/size", dir.display())) else {
            continue;
        };
        let bytes = parse_cache_size(&size_text);
        match level {
            1 => l1 += bytes,
            2 => l2 += bytes,
            3 => l3 += bytes,
            _ => {}
        }
    }
    (l1, l2, l3)
}

fn parse_cache_size(text: &str) -> u64 {
    let (digits, mult) = if let Some(rest) = text.strip_suffix('K') {
        (rest, 1024)
    } else if let Some(rest) = text.strip_suffix('M') {
        (rest, 1024 * 1024)
    } else {
        (text, 1)
    };
    digits.trim().parse::<u64>().unwrap_or(0) * mult
}

/// Installed RAM from `MemTotal`. Slot count, speed, form factor, and
/// DRAM kind have no `/proc` source and stay unknown, as on macOS.
pub(crate) fn memory_info() -> MemoryInfo {
    let installed = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                line.strip_prefix("MemTotal:")
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|kb| kb.parse::<u64>().ok())
                    .map(|kb| kb * 1024)
            })
        })
        .unwrap_or(0);
    MemoryInfo {
        installed,
        ..Default::default()
    }
}

/// Whole-disk device pattern: `sdX`, `nvmeXnY`, `mmcblkN`, `vdX`,
/// `xvdX` (partitions carry a `pN` / trailing-digit suffix).
fn is_whole_disk(name: &str) -> bool {
    let whole = |prefix: &str| -> bool {
        name.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphabetic()))
    };
    if whole("sd") || whole("vd") || whole("xvd") {
        return true;
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        // nvmeXnY: digits, 'n', digits, and nothing else.
        let Some((_, tail)) = rest.split_once('n') else {
            return false;
        };
        let head_ok = rest
            .split('n')
            .next()
            .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_digit()));
        return head_ok && !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn whole_disk_of(partition: &str) -> Option<String> {
    // nvme0n1p2 -> nvme0n1, mmcblk0p1 -> mmcblk0.
    if let Some(pos) = partition.rfind("p")
        && partition[pos + 1..].bytes().all(|b| b.is_ascii_digit())
        && !partition[pos + 1..].is_empty()
    {
        let head = &partition[..pos];
        if is_whole_disk(head) {
            return Some(head.to_owned());
        }
    }
    // sda1 -> sda, vda2 -> vda.
    let trimmed = partition.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.len() < partition.len() && is_whole_disk(trimmed) {
        return Some(trimmed.to_owned());
    }
    None
}

/// Volumes (mount points) per whole disk, from `/proc/self/mountinfo`
/// mapped through the partition table's major:minor numbers.
fn disk_volumes() -> HashMap<String, Vec<String>> {
    let mut dev_names: HashMap<(u64, u64), String> = HashMap::new();
    if let Ok(text) = std::fs::read_to_string("/proc/partitions") {
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4
                && let (Ok(major), Ok(minor)) = (fields[0].parse::<u64>(), fields[1].parse::<u64>())
            {
                dev_names.insert((major, minor), fields[3].to_owned());
            }
        }
    }
    let mut volumes: HashMap<String, Vec<String>> = HashMap::new();
    if let Ok(text) = std::fs::read_to_string("/proc/self/mountinfo") {
        for line in text.lines() {
            // Fields: mountID parentID major:minor root mountpoint ...
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 5 {
                continue;
            }
            let Some((major, minor)) = fields[2].split_once(':') else {
                continue;
            };
            let (Ok(major), Ok(minor)) = (major.parse::<u64>(), minor.parse::<u64>()) else {
                continue;
            };
            let Some(dev) = dev_names.get(&(major, minor)) else {
                continue;
            };
            let whole = if is_whole_disk(dev) {
                dev.clone()
            } else if let Some(whole) = whole_disk_of(dev) {
                whole
            } else {
                continue;
            };
            let mountpoint = fields[4].replace("\\040", " ");
            let entry = volumes.entry(whole).or_default();
            if !entry.contains(&mountpoint) {
                entry.push(mountpoint);
            }
        }
    }
    volumes
}

fn enumerate_disks() -> Vec<Arc<DiskInfo>> {
    let volumes = disk_volumes();
    let mut sizes: Vec<(String, u64)> = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/proc/partitions") {
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 && is_whole_disk(fields[3]) {
                let blocks: u64 = fields[2].parse().unwrap_or(0);
                sizes.push((fields[3].to_owned(), blocks * 1024));
            }
        }
    }
    sizes.sort();
    sizes.dedup_by_key(|(name, _)| name.clone());
    sizes
        .into_iter()
        .enumerate()
        .map(|(index, (name, size))| {
            let base = format!("/sys/block/{name}");
            let rotational = read_u64(&format!("{base}/queue/rotational"));
            // virtio-blk reports `0x0000` as its vendor: a hex-id
            // placeholder, not a model name.
            let plausible = |text: String| {
                let hex_id = text.strip_prefix("0x").is_some_and(|digits| {
                    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit())
                });
                (!hex_id).then_some(text)
            };
            let model = read_trimmed(&format!("{base}/device/model"))
                .and_then(plausible)
                .or_else(|| read_trimmed(&format!("{base}/device/vendor")).and_then(plausible))
                .unwrap_or_default();
            let removable = read_u64(&format!("{base}/removable")).unwrap_or(0) == 1;
            Arc::new(DiskInfo {
                index: index as u32,
                history_id: name.clone(),
                model,
                size,
                bus: if name.starts_with("nvme") {
                    "nvme"
                } else if name.starts_with("mmcblk") {
                    "sd"
                } else if name.starts_with("sd") {
                    "sata"
                } else {
                    "other"
                },
                ssd: rotational.map(|r| r == 0),
                removable,
                volumes: volumes.get(&name).cloned().unwrap_or_default(),
                ..Default::default()
            })
        })
        .collect()
}

/// Cumulative (read bytes, write bytes, io-time ms) per disk name
/// from `/proc/diskstats` (sectors are 512 bytes).
fn disk_counters() -> HashMap<String, (u64, u64, u64)> {
    let mut out = HashMap::new();
    if let Ok(text) = std::fs::read_to_string("/proc/diskstats") {
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // major minor name reads reads_merged sectors_read
            // time_reading writes writes_merged sectors_written
            // time_writing ios_in_progress time_doing_io weighted
            if fields.len() < 14 {
                continue;
            }
            let parse = |i: usize| fields[i].parse::<u64>().unwrap_or(0);
            out.insert(
                fields[2].to_owned(),
                (parse(5) * 512, parse(9) * 512, parse(12)),
            );
        }
    }
    out
}

fn byte_rate(prev: u64, now: u64, secs: f64) -> Option<u64> {
    if now < prev || secs <= 0.0 {
        return None;
    }
    let value = (now - prev) as f64 / secs;
    (value.is_finite() && value >= 0.0 && value < u64::MAX as f64).then_some(value as u64)
}

fn nic_addresses() -> HashMap<String, (Vec<String>, Vec<String>)> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let mut out: HashMap<String, (Vec<String>, Vec<String>)> = HashMap::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: getifaddrs built this linked list; it stays valid
        // until freeifaddrs below, after the loop.
        let entry = unsafe { &*cur };
        cur = entry.ifa_next;
        if entry.ifa_name.is_null() || entry.ifa_addr.is_null() {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let family = unsafe { (*entry.ifa_addr).sa_family as libc::c_int };
        let slot = out.entry(name).or_default();
        if family == libc::AF_INET {
            let addr = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
            slot.0
                .push(Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()).to_string());
        } else if family == libc::AF_INET6 {
            let addr = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in6) };
            slot.1
                .push(Ipv6Addr::from(addr.sin6_addr.s6_addr).to_string());
        }
    }
    unsafe { libc::freeifaddrs(head) };
    out
}

fn enumerate_nics(
    prev: &HashMap<String, (u64, u64)>,
    secs: Option<f64>,
) -> (Vec<NicStats>, HashMap<String, (u64, u64)>) {
    let addresses = nic_addresses();
    let mut out = Vec::new();
    let mut next_prev: HashMap<String, (u64, u64)> = HashMap::new();
    let Ok(read) = std::fs::read_dir("/sys/class/net") else {
        return (out, next_prev);
    };
    let mut names: Vec<String> = read
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        // Loopback is excluded from the model, as on Windows.
        if name == "lo" {
            continue;
        }
        let base = format!("/sys/class/net/{name}");
        let Some(rx) = read_u64(&format!("{base}/statistics/rx_bytes")) else {
            continue;
        };
        let tx = read_u64(&format!("{base}/statistics/tx_bytes")).unwrap_or(0);
        let mac = read_trimmed(&format!("{base}/address"));
        let wireless = std::path::Path::new(&format!("{base}/wireless")).exists();
        let if_type = read_u64(&format!("{base}/type")).unwrap_or(1);
        let kind: &'static str = if wireless {
            "wifi"
        } else if if_type == 1 {
            "ethernet"
        } else {
            "other"
        };
        // `speed` is link speed in Mbps; -1 (unknown) parses as a
        // huge u64 through i64 first, so read it signed.
        let link_speed = read_i64(&format!("{base}/speed"))
            .filter(|mbps| *mbps > 0)
            .map_or(0, |mbps| mbps as u64 * 1_000_000);
        let description = read_trimmed(&format!("{base}/device/uevent"))
            .and_then(|text| {
                text.lines().find_map(|line| {
                    line.strip_prefix("DRIVER=")
                        .map(|driver| driver.trim().to_owned())
                        .filter(|driver| !driver.is_empty())
                })
            })
            .unwrap_or_default();
        let (ipv4, ipv6) = addresses.get(&name).cloned().unwrap_or_default();
        let info = Arc::new(NicInfo {
            id: name.clone(),
            name: name.clone(),
            description,
            kind,
            link_speed,
            mac,
            ipv4,
            ipv6,
            ..Default::default()
        });
        let (rx_rate, tx_rate) = match (prev.get(&name), secs) {
            (Some(&(prx, ptx)), Some(s)) if s > 0.0 => (
                (rx.saturating_sub(prx) as f64 / s) as u64,
                (tx.saturating_sub(ptx) as f64 / s) as u64,
            ),
            _ => (0, 0),
        };
        next_prev.insert(name.clone(), (rx, tx));
        out.push(NicStats {
            info,
            rx: rx_rate,
            tx: tx_rate,
        });
    }
    // Physical adapters first, busiest-capable first (the Windows
    // tracker's ordering).
    out.sort_by_key(|n| {
        (
            n.info.kind == "virtual",
            std::cmp::Reverse(n.info.link_speed),
        )
    });
    (out, next_prev)
}

fn any_mains_online() -> bool {
    let Ok(read) = std::fs::read_dir("/sys/class/power_supply") else {
        return false;
    };
    read.flatten().any(|entry| {
        let kind = read_trimmed(&format!("{}/type", entry.path().display()));
        kind.as_deref() == Some("Mains")
            && read_u64(&format!("{}/online", entry.path().display())) == Some(1)
    })
}

fn enumerate_batteries() -> Vec<BatteryStats> {
    let plugged_mains = any_mains_online();
    let mut out = Vec::new();
    let Ok(read) = std::fs::read_dir("/sys/class/power_supply") else {
        return out;
    };
    let mut entries: Vec<_> = read.flatten().collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("BAT") {
            continue;
        }
        let base = format!("/sys/class/power_supply/{name}");
        let percent = read_i64(&format!("{base}/capacity"))
            .map(|v| v.clamp(0, 100) as f32)
            .or_else(|| {
                let now = read_u64(&format!("{base}/energy_now"))?;
                let full = read_u64(&format!("{base}/energy_full"))?;
                (full > 0).then(|| now as f32 * 100.0 / full as f32)
            })
            .unwrap_or(0.0);
        let status = read_trimmed(&format!("{base}/status")).unwrap_or_default();
        let state: &'static str = match status.as_str() {
            "Charging" => "charging",
            "Discharging" => "discharging",
            "Full" => "full",
            _ => "idle",
        };
        let plugged_in = plugged_mains || state == "charging" || state == "full";
        let designed_capacity =
            read_u64(&format!("{base}/energy_full_design")).map(|uv| (uv / 1000) as u32);
        let full_capacity = read_u64(&format!("{base}/energy_full")).map(|uv| (uv / 1000) as u32);
        let capacity = read_u64(&format!("{base}/energy_now")).map(|uv| (uv / 1000) as u32);
        let power_now = read_u64(&format!("{base}/power_now"));
        let rate = power_now.map(|uw| {
            let mw = (uw / 1000) as i32;
            if state == "discharging" { -mw } else { mw }
        });
        let voltage = read_u64(&format!("{base}/voltage_now")).map(|uv| (uv / 1000) as u32);
        let temperature = read_i64(&format!("{base}/temp")).map(|tenths| tenths as f32 / 10.0);
        let remaining = (state == "discharging")
            .then(|| read_u64(&format!("{base}/time_to_empty_now")).map(|mins| mins as u32 * 60))
            .flatten();
        let critical = read_trimmed(&format!("{base}/capacity_level"))
            .is_some_and(|level| level.eq_ignore_ascii_case("Critical"));
        out.push(BatteryStats {
            info: Arc::new(BatteryInfo {
                id: name.clone(),
                name: read_trimmed(&format!("{base}/model_name")).unwrap_or_else(|| name.clone()),
                manufacturer: read_trimmed(&format!("{base}/manufacturer")).unwrap_or_default(),
                serial: read_trimmed(&format!("{base}/serial_number")).unwrap_or_default(),
                chemistry: read_trimmed(&format!("{base}/technology")).unwrap_or_default(),
                designed_capacity,
                full_capacity,
                cycle_count: read_u64(&format!("{base}/cycle_count")).map(|v| v as u32),
                ..Default::default()
            }),
            percent,
            capacity,
            rate,
            voltage,
            state,
            plugged_in,
            critical,
            remaining,
            temperature,
        });
    }
    out
}

#[derive(Default, Clone)]
struct NvSmiReading {
    util: Option<f32>,
    used: Option<u64>,
    total: Option<u64>,
    temperature: Option<f32>,
}

/// Reads `nvidia-smi` once for every NVIDIA card, in card order.
/// Empty when the tool is absent or refuses; the caller then keeps
/// the name-only readings.
fn nvidia_smi_readings() -> Vec<NvSmiReading> {
    let output = std::process::Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
            "--format=csv,noheader,nounits",
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output();
    let Ok(output) = output else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let parse_opt = |text: &str| text.trim().parse::<f64>().ok().filter(|v| v.is_finite());
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(',').collect();
            if fields.len() < 5 {
                return None;
            }
            Some(NvSmiReading {
                util: parse_opt(fields[1]).map(|v| v as f32),
                used: parse_opt(fields[2]).map(|v| (v * 1024.0 * 1024.0) as u64),
                total: parse_opt(fields[3]).map(|v| (v * 1024.0 * 1024.0) as u64),
                temperature: parse_opt(fields[4]).map(|v| v as f32),
            })
        })
        .collect()
}

fn gpu_vendor_name(vendor: u32, device: u32) -> String {
    match vendor {
        0x10DE => format!("NVIDIA {device:#06X}"),
        0x1002 => format!("AMD {device:#06X}"),
        0x8086 => format!("Intel {device:#06X}"),
        _ => format!("GPU {vendor:#06X}:{device:#06X}"),
    }
}

fn parse_hex(text: &str) -> Option<u32> {
    u32::from_str_radix(text.trim().trim_start_matches("0x"), 16).ok()
}

fn enumerate_gpus(smi: &[NvSmiReading]) -> Vec<GpuStats> {
    let mut out = Vec::new();
    let Ok(read) = std::fs::read_dir("/sys/class/drm") else {
        return out;
    };
    let mut cards: Vec<String> = read
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            name.starts_with("card")
                && !name.contains('-')
                && name[4..].bytes().all(|b| b.is_ascii_digit())
                && name.len() > 4
        })
        .collect();
    cards.sort();
    let mut nvidia_index = 0usize;
    for card in cards {
        let device = format!("/sys/class/drm/{card}/device");
        let Some(vendor) =
            read_trimmed(&format!("{device}/vendor")).and_then(|text| parse_hex(&text))
        else {
            continue;
        };
        let device_id = read_trimmed(&format!("{device}/device"))
            .and_then(|text| parse_hex(&text))
            .unwrap_or(0);
        let mut stats = GpuStats {
            info: Arc::new(GpuInfo {
                id: card.clone(),
                name: gpu_vendor_name(vendor, device_id),
                engines: Vec::new(),
                intel_integrated: vendor == 0x8086,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut have_util = false;
        match vendor {
            0x10DE => {
                // ponytail: `/sys` carries no NVIDIA utilization; the
                // vendor tool is the only user-space source, so it is
                // run (throttled by the tracker) and its absence
                // leaves a name-only reading.
                if let Some(reading) = smi.get(nvidia_index) {
                    stats.util = reading.util.unwrap_or(0.0);
                    stats.dedicated_used = reading.used.unwrap_or(0);
                    stats.temperature = reading.temperature;
                    if let Some(total) = reading.total {
                        if let Some(info) = Arc::get_mut(&mut stats.info) {
                            info.dedicated_total = total;
                        }
                    }
                    have_util = reading.util.is_some();
                    if have_util {
                        stats.util_source = GpuUtilSource::Nvml;
                    }
                }
                nvidia_index += 1;
            }
            0x1002 => {
                // amdgpu sysfs: busy percent and VRAM counters live on
                // the device node when the driver publishes them.
                if let Some(busy) = read_u64(&format!("{device}/gpu_busy_percent")) {
                    stats.util = busy.min(100) as f32;
                    stats.util_source = GpuUtilSource::Linux;
                    have_util = true;
                }
                stats.dedicated_used =
                    read_u64(&format!("{device}/mem_info_vram_used")).unwrap_or(0);
                if let Some(total) = read_u64(&format!("{device}/mem_info_vram_total"))
                    && let Some(info) = Arc::get_mut(&mut stats.info)
                {
                    info.dedicated_total = total;
                }
                if stats.temperature.is_none()
                    && let Ok(read) = std::fs::read_dir(format!("{device}/hwmon"))
                {
                    for sensor in read.flatten() {
                        if let Some(milli) =
                            read_i64(&format!("{}/temp1_input", sensor.path().display()))
                        {
                            stats.temperature = Some(milli as f32 / 1000.0);
                            break;
                        }
                    }
                }
            }
            _ => {
                if let Some(busy) = read_u64(&format!("{device}/gt_busy_percent")) {
                    stats.util = busy.min(100) as f32;
                    stats.util_source = GpuUtilSource::Linux;
                    have_util = true;
                }
            }
        }
        if have_util {
            if let Some(info) = Arc::get_mut(&mut stats.info) {
                info.engines = vec!["3D".to_owned()];
            }
            stats.engines = vec![stats.util];
        }
        out.push(stats);
    }
    out
}

/// The Linux hardware tracker the `hardware` module's
/// `HardwareTracker` wraps on this platform: cached CPU/memory
/// identity, disks rescanned every minute with `/proc/diskstats`
/// baselines, NIC and battery readings per sample, and GPU readings
/// throttled like the Windows gate's vendor-tool reads.
pub(crate) struct LinuxHardwareTracker {
    cpu: Arc<CpuInfo>,
    memory: Arc<MemoryInfo>,
    disks: Vec<Arc<DiskInfo>>,
    disks_at: Option<Instant>,
    disk_prev: HashMap<String, (u64, u64, u64)>,
    disk_prev_at: Option<Instant>,
    nic_prev: HashMap<String, (u64, u64)>,
    nic_prev_at: Option<Instant>,
    smi: Vec<NvSmiReading>,
    smi_at: Option<Instant>,
}

impl LinuxHardwareTracker {
    pub fn new() -> Self {
        let mut tracker = Self {
            cpu: Arc::new(cpu_info()),
            memory: Arc::new(memory_info()),
            disks: Vec::new(),
            disks_at: None,
            disk_prev: HashMap::new(),
            disk_prev_at: None,
            nic_prev: HashMap::new(),
            nic_prev_at: None,
            smi: Vec::new(),
            smi_at: None,
        };
        tracker.disks = enumerate_disks();
        tracker.disks_at = Some(Instant::now());
        tracker
    }

    pub fn sample(&mut self) -> Hardware {
        if self.disks_at.is_none_or(|at| at.elapsed() >= DISK_RESCAN) {
            self.disks = enumerate_disks();
            self.disks_at = Some(Instant::now());
        }
        let now = Instant::now();
        let counters = disk_counters();
        let disk_secs = self
            .disk_prev_at
            .map(|at| now.duration_since(at).as_secs_f64())
            .filter(|s| *s > 0.0);
        let mut next_disk_prev: HashMap<String, (u64, u64, u64)> = HashMap::new();
        let mut disks = Vec::with_capacity(self.disks.len());
        for info in &self.disks {
            let mut stats = DiskStats {
                info: info.clone(),
                ..Default::default()
            };
            if let Some(&cur) = counters.get(info.history_id.as_str()) {
                if let Some(&prev) = self.disk_prev.get(info.history_id.as_str())
                    && let Some(secs) = disk_secs
                {
                    stats.read = byte_rate(prev.0, cur.0, secs);
                    stats.write = byte_rate(prev.1, cur.1, secs);
                    // Busy fraction from the io-time delta.
                    let busy_ms = cur.2.saturating_sub(prev.2);
                    if cur.2 >= prev.2 {
                        stats.active =
                            Some(((busy_ms as f64 / (secs * 1000.0)) * 100.0).min(100.0) as f32);
                    }
                }
                next_disk_prev.insert(info.history_id.clone(), cur);
            }
            disks.push(stats);
        }
        self.disk_prev = next_disk_prev;
        self.disk_prev_at = Some(now);

        let nic_secs = self
            .nic_prev_at
            .map(|at| now.duration_since(at).as_secs_f64())
            .filter(|s| *s > 0.0);
        let (nics, next_nic_prev) = enumerate_nics(&self.nic_prev, nic_secs);
        self.nic_prev = next_nic_prev;
        self.nic_prev_at = Some(now);

        if self.smi_at.is_none_or(|at| at.elapsed() >= NVML_REFRESH) {
            self.smi = nvidia_smi_readings();
            self.smi_at = Some(now);
        }
        let gpus = enumerate_gpus(&self.smi);

        Hardware {
            cpu: self.cpu.clone(),
            memory: self.memory.clone(),
            disks,
            nics,
            gpus,
            batteries: enumerate_batteries(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{is_whole_disk, parse_cache_size, whole_disk_of};

    #[test]
    fn whole_disk_names_match_the_partition_table_convention() {
        for name in [
            "sda", "sdb", "nvme0n1", "nvme10n3", "mmcblk0", "vda", "xvdb",
        ] {
            assert!(is_whole_disk(name), "{name}");
        }
        for name in ["sda1", "nvme0n1p1", "mmcblk0p2", "loop0", "ram0"] {
            assert!(!is_whole_disk(name), "{name}");
        }
        assert_eq!(whole_disk_of("sda2").as_deref(), Some("sda"));
        assert_eq!(whole_disk_of("nvme0n1p3").as_deref(), Some("nvme0n1"));
        assert_eq!(whole_disk_of("mmcblk1p1").as_deref(), Some("mmcblk1"));
    }

    #[test]
    fn cache_sizes_parse_kernel_suffixes() {
        assert_eq!(parse_cache_size("32K"), 32 * 1024);
        assert_eq!(parse_cache_size("512K"), 512 * 1024);
        assert_eq!(parse_cache_size("8192K"), 8192 * 1024);
        assert_eq!(parse_cache_size("2M"), 2 * 1024 * 1024);
    }
}
