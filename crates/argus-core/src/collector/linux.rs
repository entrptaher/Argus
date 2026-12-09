//! Linux sampling sources over `/proc`.
//!
//! Only values `/proc` actually reports are filled in; every other model
//! field keeps its unknown default. The semantics mirror
//! `collector::macos`: cumulative counters per (pid, birth) instance,
//! CPU and I/O rates from interval deltas, `counter_pending` for rows
//! whose counters could not be read, and sessions built from the
//! roster uids in roster order (system accounts belong to session 0).
//!
//! Permission reality: `/proc/<pid>/stat` and `/proc/<pid>/status`
//! answer for every process on a default mount, while
//! `/proc/<pid>/io` and the `exe` symlink refuse other users'
//! processes. Those fields then stay unknown instead of failing the
//! row.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use crate::gpu_process::{GpuAdapters, ProcessGpu};
use crate::hardware::Hardware;
use crate::identity::ProcessBirthMs;
use crate::process::{ProcessCounters, ProcessRow};
use crate::sessions::LogonSession;
use crate::system::{CompressionStore, CycleUsage, SystemStats};

use super::{GpuSource, HardwareSource, ProcessSource, SystemSource};

/// `USER_HZ` from `sysconf(_SC_CLK_TCK)`, cached; 100 is the x86_64
/// default when the call fails.
pub(crate) fn clock_hz() -> u64 {
    use std::sync::OnceLock;
    static HZ: OnceLock<u64> = OnceLock::new();
    *HZ.get_or_init(|| {
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if hz > 0 { hz as u64 } else { 100 }
    })
}

/// Boot time (Unix seconds) from the `btime` line of `/proc/stat`.
pub(crate) fn boot_time_secs() -> u64 {
    std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                line.strip_prefix("btime ")
                    .and_then(|rest| rest.trim().parse::<u64>().ok())
            })
        })
        .unwrap_or(0)
}

/// One process's `starttime` ticks (field 22 of `/proc/<pid>/stat`).
pub(crate) fn start_ticks_of(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_stat(&text).map(|stat| stat.starttime)
}

/// Birth time (Unix ms) of the instance currently carrying `pid`:
/// `btime` plus the start ticks converted at `USER_HZ`. Shared by the
/// actions and handle-scan Linux sections.
pub(crate) fn birth_ms_of(pid: u32) -> Option<i64> {
    let starttime = start_ticks_of(pid)?;
    let btime = boot_time_secs();
    if btime == 0 {
        return None;
    }
    birth_ms(btime, starttime)
}

pub(crate) fn birth_ms(btime_secs: u64, starttime_ticks: u64) -> Option<i64> {
    let ms = (btime_secs as i128)
        .checked_mul(1000)?
        .checked_add((starttime_ticks as i128 * 1000) / clock_hz() as i128)?;
    i64::try_from(ms).ok()
}

/// The fields of `/proc/<pid>/stat` this crate reads. `comm` may hold
/// spaces and parentheses, so the fields after it are taken from the
/// last `)` onward.
pub(crate) struct Stat {
    pub comm: String,
    pub state: u8,
    pub ppid: u32,
    pub utime: u64,
    pub stime: u64,
    pub priority: i32,
    pub num_threads: u32,
    pub starttime: u64,
    pub minflt: u64,
    pub majflt: u64,
}

pub(crate) fn parse_stat(text: &str) -> Option<Stat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close < open {
        return None;
    }
    let comm = text[open + 1..close].to_owned();
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    // rest[0] is field 3 (state); field N sits at rest[N - 3].
    let num = |field: usize| rest.get(field - 3).and_then(|tok| tok.parse::<u64>().ok());
    let state = rest
        .first()
        .and_then(|tok| tok.as_bytes().first())
        .copied()?;
    Some(Stat {
        comm,
        state,
        ppid: num(4)? as u32,
        utime: num(14)?,
        stime: num(15)?,
        priority: rest.get(18 - 3).and_then(|tok| tok.parse::<i64>().ok())? as i32,
        num_threads: num(20)? as u32,
        starttime: num(22)?,
        minflt: num(10).unwrap_or(0),
        majflt: num(12).unwrap_or(0),
    })
}

fn logical_cpus() -> u32 {
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if n > 0 {
        return n as u32;
    }
    cpu_ticks().map_or(1, |ticks| (ticks.len().max(1)) as u32)
}

/// Per-CPU tick counts `[user, system, idle, nice]` from the `cpuN`
/// lines of `/proc/stat` (guest time folds into its host field,
/// iowait into idle, irq/softirq/steal into system).
fn cpu_ticks() -> Option<Vec<[u64; 4]>> {
    let text = std::fs::read_to_string("/proc/stat").ok()?;
    let mut out = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else { continue };
        if !name.starts_with("cpu") || name.len() == 3 {
            continue;
        }
        let mut ticks = [0u64; 10];
        for (i, tok) in fields.enumerate().take(10) {
            ticks[i] = tok.parse().unwrap_or(0);
        }
        out.push([
            ticks[0] + ticks[8],
            ticks[2] + ticks[5] + ticks[6] + ticks[7],
            ticks[3] + ticks[4],
            ticks[1] + ticks[9],
        ]);
    }
    (!out.is_empty()).then_some(out)
}

fn meminfo() -> HashMap<String, u64> {
    let mut out = HashMap::new();
    if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some((key, rest)) = line.split_once(':')
                && let Some(kb) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
            {
                out.insert(key.trim().to_owned(), kb * 1024);
            }
        }
    }
    out
}

fn uptime_ms() -> u64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|text| {
            text.split_whitespace()
                .next()
                .and_then(|first| first.parse::<f64>().ok())
        })
        .map_or(0, |secs| (secs * 1000.0) as u64)
}

pub struct LinuxSystemSource {
    logical: u32,
    previous: Option<Vec<[u64; 4]>>,
    precise_idle_fraction: Option<f64>,
    /// Last complete CPU totals, kept across an incomplete tick
    /// interval instead of resetting the totals to 0.
    prev_cpu: f32,
    prev_cpu_kernel: f32,
}

impl LinuxSystemSource {
    pub fn new() -> Self {
        let logical = logical_cpus();
        let previous = cpu_ticks();
        Self {
            logical,
            previous,
            precise_idle_fraction: None,
            prev_cpu: 0.,
            prev_cpu_kernel: 0.,
        }
    }
}

impl Default for LinuxSystemSource {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemSource for LinuxSystemSource {
    fn sample(&mut self) -> SystemStats {
        let mem = meminfo();
        let mem_total = mem.get("MemTotal").copied().unwrap_or(0);
        let mem_available = mem.get("MemAvailable").copied().unwrap_or(0);
        let mut stats = SystemStats {
            logical_cpus: self.logical,
            mem_total,
            mem_available: if mem_total > 0 {
                mem_available.min(mem_total)
            } else {
                mem_available
            },
            mem_used: mem_total.saturating_sub(mem_available),
            cached: mem.get("Cached").copied().unwrap_or(0)
                + mem.get("SReclaimable").copied().unwrap_or(0),
            uptime_ms: uptime_ms(),
            ..Default::default()
        };
        self.precise_idle_fraction = None;

        // CPU ticks: deltas against the previous reading give per-core
        // usage, exactly like the macOS source.
        let now = cpu_ticks();
        match (&self.previous, &now) {
            (Some(prev), Some(cur)) if prev.len() == cur.len() && !cur.is_empty() => {
                let mut idle_total = 0u64;
                let mut system_total = 0u64;
                let mut total = 0u64;
                let mut complete = true;
                for (p, c) in prev.iter().zip(cur.iter()) {
                    let delta: [u64; 4] = std::array::from_fn(|i| c[i].wrapping_sub(p[i]));
                    let t: u64 = delta.iter().sum();
                    if t == 0 {
                        complete = false;
                        stats.cores.push(None);
                        stats.core_kernel.push(None);
                        continue;
                    }
                    let usage = ((t - delta[2]) as f64 / t as f64 * 100.) as f32;
                    let kernel = ((delta[1] as f64 / t as f64 * 100.) as f32).min(usage);
                    stats.cores.push(Some(usage));
                    stats.core_kernel.push(Some(kernel));
                    idle_total += delta[2];
                    system_total += delta[1];
                    total += t;
                }
                if complete && total > 0 {
                    stats.cpu = ((total - idle_total) as f64 / total as f64 * 100.) as f32;
                    stats.cpu_kernel =
                        ((system_total as f64 / total as f64 * 100.) as f32).min(stats.cpu);
                    self.prev_cpu = stats.cpu;
                    self.prev_cpu_kernel = stats.cpu_kernel;
                    self.precise_idle_fraction =
                        Some((idle_total as f64 / total as f64).clamp(0., 1.));
                } else {
                    stats.cpu = self.prev_cpu;
                    stats.cpu_kernel = self.prev_cpu_kernel;
                }
            }
            _ => {
                stats.cpu = self.prev_cpu;
                stats.cpu_kernel = self.prev_cpu_kernel;
                let n = now.as_ref().map_or(self.logical as usize, Vec::len);
                stats.cores = vec![None; n];
                stats.core_kernel = vec![None; n];
            }
        }
        if let Some(cur) = now {
            self.logical = cur.len().max(1) as u32;
            stats.logical_cpus = self.logical;
            self.previous = Some(cur);
        }
        stats
    }

    fn logical_cpus(&self) -> u32 {
        self.logical
    }

    fn precise_idle_fraction(&self) -> Option<f64> {
        self.precise_idle_fraction
    }

    fn compression_store(&self) -> Option<CompressionStore> {
        // ponytail: Linux has no single compression-store process to
        // name (zram/swapcache are kernel-owned), so there is no pid +
        // resident + stored triple to report. None stays honest.
        None
    }

    fn sessions(&mut self) -> Vec<LogonSession> {
        // Built from the roster uids by the process sample that runs
        // just before this call (the roster publishes them); before
        // the first sample there is nobody to list.
        last_sessions()
    }
}

struct RosterEntry {
    pid: u32,
    ppid: u32,
    start_ms: i64,
    state: u8,
    comm: String,
    uid: u32,
    utime: u64,
    stime: u64,
    priority: i32,
    num_threads: u32,
    minflt: u64,
    majflt: u64,
    /// From `/proc/<pid>/status`; `None` when the file would not answer
    /// (the row is then counters-pending, as on macOS when libproc
    /// refuses).
    vm_rss: Option<u64>,
    vm_size: Option<u64>,
    threads_status: Option<u32>,
}

/// Regular accounts start at uid 1000 on Linux (`/etc/login.defs`);
/// lower uids are system accounts and belong to the system group
/// (session 0), and `nobody` (65534) is not an account either.
const FIRST_USER_UID: u32 = 1000;
const NOBODY_UID: u32 = 65534;

/// Sessions published by the latest roster read, read back by
/// `LinuxSystemSource::sessions` in the same sample. One sampler
/// thread drives both sources, so a plain mutex hand-off is enough.
static LAST_SESSIONS: std::sync::OnceLock<std::sync::Mutex<Vec<LogonSession>>> =
    std::sync::OnceLock::new();

fn last_sessions() -> Vec<LogonSession> {
    LAST_SESSIONS
        .get_or_init(|| std::sync::Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone()
}

fn publish_sessions(sessions: Vec<LogonSession>) {
    *LAST_SESSIONS
        .get_or_init(|| std::sync::Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner()) = sessions;
}

/// Account name for `uid` via `getpwuid`, cached by uid (names do not
/// change while the process runs). `None` when the account has no
/// passwd entry; the static buffer is copied before any next call.
fn user_name_for_uid(uid: u32) -> Option<Arc<str>> {
    use std::sync::Mutex;
    static NAMES: std::sync::OnceLock<Mutex<HashMap<u32, Option<Arc<str>>>>> =
        std::sync::OnceLock::new();
    let cache = NAMES.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(name) = cache
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(&uid)
    {
        return name.clone();
    }
    let name = {
        let pw = unsafe { libc::getpwuid(uid) };
        if pw.is_null() {
            None
        } else {
            let text = unsafe { std::ffi::CStr::from_ptr((*pw).pw_name) }
                .to_string_lossy()
                .into_owned();
            (!text.is_empty()).then(|| Arc::from(text.as_str()))
        }
    };
    cache
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .insert(uid, name.clone());
    name
}

/// Distinct regular-account uids in roster order. The reserved
/// `nobody` uid is not an account either.
fn user_uids(entries: &[RosterEntry]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    for entry in entries {
        if entry.uid >= FIRST_USER_UID
            && entry.uid != NOBODY_UID
            && entry.uid < u32::MAX - 1
            && !out.contains(&entry.uid)
        {
            out.push(entry.uid);
        }
    }
    out
}

/// The sessions for `entries`: one per distinct regular-account uid,
/// ids starting at 1 (0 stays the system group), in roster order.
fn build_sessions(entries: &[RosterEntry]) -> Vec<LogonSession> {
    let euid = unsafe { libc::geteuid() };
    user_uids(entries)
        .into_iter()
        .enumerate()
        .map(|(i, uid)| LogonSession {
            id: (i + 1) as u32,
            user: user_name_for_uid(uid).unwrap_or(Arc::from("")),
            domain: Arc::from(""),
            current: uid == euid,
            disconnected: false,
        })
        .collect()
}

/// uid -> session id, the same assignment `build_sessions` makes.
fn session_index_map(entries: &[RosterEntry]) -> HashMap<u32, u32> {
    user_uids(entries)
        .into_iter()
        .enumerate()
        .map(|(i, uid)| (uid, (i + 1) as u32))
        .collect()
}

fn proc_pids() -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    if let Ok(read) = std::fs::read_dir("/proc") {
        for entry in read.flatten() {
            if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() {
                out.push(pid);
            }
        }
    }
    out.sort_unstable();
    out
}

/// `/proc/<pid>/status` readings: real uid, resident and virtual
/// bytes, thread count. A key is `None` when the file would not
/// answer for this pid.
struct Status {
    uid: u32,
    vm_rss: Option<u64>,
    vm_size: Option<u64>,
    threads: Option<u32>,
}

fn read_status(pid: u32) -> Option<Status> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut status = Status {
        uid: 0,
        vm_rss: None,
        vm_size: None,
        threads: None,
    };
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("Uid:") => {
                status.uid = fields.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            }
            Some("VmRSS:") => {
                status.vm_rss = fields
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|kb| kb * 1024);
            }
            Some("VmSize:") => {
                status.vm_size = fields
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|kb| kb * 1024);
            }
            Some("Threads:") => {
                status.threads = fields.next().and_then(|v| v.parse().ok());
            }
            _ => {}
        }
    }
    Some(status)
}

/// The `/proc/<pid>/stat` + `/proc/<pid>/status` snapshot: every
/// process, including pid 1 (systemd). Pid 0 does not exist on Linux.
fn roster() -> Vec<RosterEntry> {
    let btime = boot_time_secs();
    let mut out = Vec::new();
    for pid in proc_pids() {
        let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some(stat) = parse_stat(&text) else {
            continue;
        };
        let Some(start_ms) = birth_ms(btime, stat.starttime) else {
            continue;
        };
        let status = read_status(pid);
        out.push(RosterEntry {
            pid,
            ppid: stat.ppid,
            start_ms,
            state: stat.state,
            comm: stat.comm,
            uid: status.as_ref().map_or(0, |s| s.uid),
            utime: stat.utime,
            stime: stat.stime,
            priority: stat.priority,
            num_threads: stat.num_threads,
            minflt: stat.minflt,
            majflt: stat.majflt,
            vm_rss: status.as_ref().and_then(|s| s.vm_rss),
            vm_size: status.as_ref().and_then(|s| s.vm_size),
            threads_status: status.as_ref().and_then(|s| s.threads),
        });
    }
    publish_sessions(build_sessions(&out));
    out
}

fn exe_path(pid: u32) -> Option<Arc<str>> {
    let target = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let text = target.to_string_lossy().into_owned();
    let text = text.strip_suffix(" (deleted)").map_or(text.as_str(), |t| t);
    (!text.is_empty()).then(|| Arc::from(text))
}

/// Cumulative disk bytes from `/proc/<pid>/io` (`read_bytes` /
/// `write_bytes`); (0, 0) when the file refuses (other users'
/// processes at standard rights).
fn disk_io(pid: u32) -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/io")) else {
        return (0, 0);
    };
    let (mut read, mut written) = (0u64, 0u64);
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        match (fields.next(), fields.next()) {
            (Some("read_bytes:"), Some(v)) => read = v.parse().unwrap_or(0),
            (Some("write_bytes:"), Some(v)) => written = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    (read, written)
}

/// One process's argument list from its NUL-separated
/// `/proc/<pid>/cmdline`, joined with spaces and capped like the
/// macOS `cmdline_of`.
fn cmdline_of(pid: u32) -> Option<Arc<str>> {
    const MAX_LEN: usize = 2048;
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if bytes.is_empty() || bytes.len() > 512 * 1024 {
        return None;
    }
    let mut args: Vec<String> = Vec::new();
    for part in bytes.split(|&b| b == 0) {
        if part.is_empty() {
            continue;
        }
        args.push(String::from_utf8_lossy(part).into_owned());
        if args.len() >= 256 {
            break;
        }
    }
    let joined = args.join(" ");
    if joined.is_empty() {
        return None;
    }
    let capped = if joined.len() > MAX_LEN {
        let mut end = MAX_LEN;
        while !joined.is_char_boundary(end) {
            end -= 1;
        }
        joined[..end].to_owned()
    } else {
        joined
    };
    Some(Arc::from(capped.as_str()))
}

#[derive(Clone, Copy)]
struct Previous {
    user_ns: u64,
    system_ns: u64,
    io_read: u64,
    io_write: u64,
    at: Instant,
}

pub struct LinuxProcessSource {
    previous: HashMap<(u32, i64), Previous>,
    sample_started: Option<Instant>,
    extra: crate::ExtraCounters,
    /// Command lines by (pid, birth), filled only for rows the extra
    /// counters were asked for and pruned to the live roster each
    /// sample so a long run cannot grow it without bound.
    cmdline_cache: HashMap<(u32, i64), Arc<str>>,
}

impl LinuxProcessSource {
    pub fn new() -> Self {
        Self {
            previous: HashMap::new(),
            sample_started: None,
            extra: crate::ExtraCounters::Off,
            cmdline_cache: HashMap::new(),
        }
    }

    /// Whether `pid` is among the rows the extra counters were asked
    /// for. (`ExtraCounters::covers` is Windows-gated, so the check
    /// is spelled out here, as on macOS.)
    fn extra_covers(&self, pid: u32) -> bool {
        match &self.extra {
            crate::ExtraCounters::Off => false,
            crate::ExtraCounters::All => true,
            crate::ExtraCounters::Processes(pids) => pids.contains(&pid),
        }
    }
}

impl Default for LinuxProcessSource {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessSource for LinuxProcessSource {
    fn sample_started(&self) -> Option<Instant> {
        self.sample_started
    }

    fn set_extra_counters(&mut self, rows: crate::ExtraCounters) {
        // ProcessExtra stays None on Linux for now (as on macOS);
        // the stored request gates the per-row command line below.
        self.extra = rows;
    }

    fn sample(
        &mut self,
        logical_cpus: u32,
        _precise_idle_fraction: Option<f64>,
    ) -> Vec<ProcessRow> {
        let now = Instant::now();
        self.sample_started = Some(now);
        let logical = f64::from(logical_cpus.max(1));
        let hz = clock_hz() as u128;
        let entries = roster();
        let session_ids = session_index_map(&entries);
        let mut rows = Vec::with_capacity(entries.len());
        let mut next: HashMap<(u32, i64), Previous> = HashMap::new();
        let mut live_keys: HashSet<(u32, i64)> = HashSet::new();

        for entry in &entries {
            // Identity: the birth time computed from btime + starttime
            // is the instance key for every process. Name prefers the
            // executable's file name from the `exe` symlink
            // (untruncated), then the stat comm.
            let path = exe_path(entry.pid);
            let name = {
                let from_path = path.as_ref().and_then(|p| {
                    let base = p.rsplit('/').next().unwrap_or(p).trim();
                    (!base.is_empty()).then(|| base.to_owned())
                });
                from_path.unwrap_or_else(|| entry.comm.clone())
            };
            // ponytail: the stat comm is truncated to 15 bytes by the
            // kernel (TASK_COMM_LEN). Ceiling: the exe basename above
            // already covers the common case where the symlink answers.
            let user_ns = (entry.utime as u128 * 1_000_000_000u128 / hz) as u64;
            let system_ns = (entry.stime as u128 * 1_000_000_000u128 / hz) as u64;
            let (io_read_total, io_write_total) = disk_io(entry.pid);

            let key = (entry.pid, entry.start_ms);
            live_keys.insert(key);
            let (cpu, io_read, io_write) = match self.previous.get(&key) {
                Some(prev) => {
                    let secs = now.duration_since(prev.at).as_secs_f64();
                    if secs > 0. {
                        let delta_ns = user_ns
                            .saturating_add(system_ns)
                            .saturating_sub(prev.user_ns.saturating_add(prev.system_ns));
                        let cpu = (delta_ns as f64 / (secs * 1e9 * logical) * 100.).clamp(0., 100.)
                            as f32;
                        let read =
                            (io_read_total.saturating_sub(prev.io_read) as f64 / secs) as u64;
                        let write =
                            (io_write_total.saturating_sub(prev.io_write) as f64 / secs) as u64;
                        (cpu, read, write)
                    } else {
                        (0., 0, 0)
                    }
                }
                // First sight of this instance: no interval, so no rate yet.
                None => (0., 0, 0),
            };
            next.insert(
                key,
                Previous {
                    user_ns,
                    system_ns,
                    io_read: io_read_total,
                    io_write: io_write_total,
                    at: now,
                },
            );

            // A row whose memory counters could not be read (status
            // refused) is pending: the interface shows it as missing
            // its counters, not as zero.
            let counters_pending = entry.vm_rss.is_none() && entry.vm_size.is_none();
            let readable = !counters_pending;
            let suspended = entry.state == b'T' || entry.state == b't';
            let mut row = ProcessRow {
                pid: entry.pid,
                ppid: entry.ppid,
                create_time: ProcessBirthMs(entry.start_ms),
                name: name.into(),
                path,
                cpu,
                cpu_time: user_ns.saturating_add(system_ns) / 1_000_000,
                suspended,
                counters_pending,
                session_id: session_ids.get(&entry.uid).copied().unwrap_or(0),
                base_priority: entry.priority,
                ..Default::default()
            };
            if readable {
                row.counters = ProcessCounters {
                    cpu_user_time: user_ns / 1_000_000,
                    cpu_kernel_time: system_ns / 1_000_000,
                    virtual_size: entry.vm_size.unwrap_or(0),
                    page_faults: (entry.minflt + entry.majflt) as u32,
                    io_read_total,
                    io_write_total,
                    ..Default::default()
                };
                // ponytail: VmRSS includes shared pages; true private
                // bytes need an smaps scan (Phase 2). Resident is the
                // measured value shown in both memory fields until then.
                let resident = entry.vm_rss.unwrap_or(0);
                row.private_ws = resident;
                row.working_set = resident;
                row.threads = entry.threads_status.unwrap_or(entry.num_threads);
            } else {
                row.threads = entry.num_threads;
            }
            row.io_read = io_read;
            row.io_write = io_write;
            if readable && self.extra_covers(entry.pid) {
                if !self.cmdline_cache.contains_key(&key)
                    && let Some(line) = cmdline_of(entry.pid)
                {
                    self.cmdline_cache.insert(key, line);
                }
                if let Some(line) = self.cmdline_cache.get(&key) {
                    row.facts.command_line = Some(line.clone());
                }
            }
            rows.push(row);
        }
        self.cmdline_cache.retain(|key, _| live_keys.contains(key));
        self.previous = next;
        rows
    }

    fn cycle_usage(&self) -> Option<&CycleUsage> {
        None
    }

    fn app_window_owners(&self) -> HashSet<u32> {
        // ponytail: X11/Wayland window ownership is Phase 2; no
        // process is presented as owning a window it cannot be shown
        // to own, so every row stays out of the Apps group for now.
        HashSet::new()
    }
}

/// Per-process GPU time: no Linux source in this phase (the DRM sysfs
/// readings are device-wide, in `hardware::linux`). The tracker's
/// shape matches the macOS stub: empty samples, no adapters, no
/// memory rows.
pub struct LinuxGpuSource {
    unknown: HashSet<u64>,
}

impl LinuxGpuSource {
    pub fn new() -> Self {
        Self {
            unknown: HashSet::new(),
        }
    }
}

impl Default for LinuxGpuSource {
    fn default() -> Self {
        Self::new()
    }
}

impl GpuSource for LinuxGpuSource {
    fn sample(&mut self) -> HashMap<u32, ProcessGpu> {
        HashMap::new()
    }

    fn memory_available(&self) -> [bool; 2] {
        [false, false]
    }

    fn unknown_adapters(&self) -> &HashSet<u64> {
        &self.unknown
    }

    fn set_adapters(&mut self, _adapters: GpuAdapters) {
        // No adapter LUIDs on Linux in this phase; every sample is
        // empty, so there is no listed/ignored split to follow.
    }
}

/// Hardware sampling delegates to the Linux `HardwareTracker` in
/// `hardware::linux` (through the `hardware` module's tracker type):
/// CPU identity, memory size, physical disks, NICs, GPU names, and
/// batteries where `/sys` and `/proc` report them.
pub struct LinuxHardwareSource {
    tracker: crate::hardware::HardwareTracker,
}

impl LinuxHardwareSource {
    pub fn new() -> Self {
        Self {
            tracker: crate::hardware::HardwareTracker::new(),
        }
    }
}

impl Default for LinuxHardwareSource {
    fn default() -> Self {
        Self::new()
    }
}

impl HardwareSource for LinuxHardwareSource {
    fn sample(&mut self, _busy_gpus: &[u64]) -> Hardware {
        crate::hardware::HardwareTracker::sample(&mut self.tracker)
    }

    fn gpu_node_engine(&self, _luid: u64, _node: u32) -> Option<usize> {
        None
    }

    fn refresh_gpus(&mut self, unknown: &HashSet<u64>) {
        crate::collector::HardwareSource::refresh_gpus(&mut self.tracker, unknown)
    }

    fn gpu_adapters(&self) -> GpuAdapters {
        GpuAdapters::default()
    }
}
