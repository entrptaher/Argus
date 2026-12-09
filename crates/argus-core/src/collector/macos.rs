//! macOS sampling sources over Mach, sysctl, and libproc.
//!
//! Only values these interfaces actually report are filled in; every other
//! model field keeps its unknown default. The Windows sources stay untouched.
//!
//! Permission reality (measured on macOS 26, standard user): the detailed
//! libproc flavors (`PROC_PIDTASKINFO`, `PROC_PIDTBSDINFO`, rusage) answer
//! only for processes owned by the caller's uid and fail with EPERM for the
//! rest, while `proc_pidpath`, the short BSD info, and the `KERN_PROC`
//! sysctl roster answer for every process. The process source therefore
//! takes identity (pid, parent, name, start time, state) from sysctl for
//! all processes and enriches the readable ones with libproc counters.
//! CPU and memory for other users' processes stay unknown unless the
//! host installed the privileged enrichment hook (`ENRICH_FN`, Phase A
//! helper), which matches the Windows design where a service supplies
//! what standard rights cannot read.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::gpu_process::GpuAdapters;
use crate::hardware::Hardware;
use crate::identity::ProcessBirthMs;
use crate::process::{ProcessCounters, ProcessRow};
use crate::sessions::LogonSession;
use crate::system::{CompressionStore, CycleUsage, SystemStats};

use super::{HardwareSource, ProcessSource, SystemSource};

#[allow(deprecated)]
fn mach_host() -> libc::mach_port_t {
    unsafe { libc::mach_host_self() }
}

#[allow(deprecated)]
fn mach_task() -> libc::mach_port_t {
    unsafe { libc::mach_task_self() }
}

fn sysctl_raw(name: &str, out: &mut [u8]) -> Option<usize> {
    let cname = CString::new(name).ok()?;
    let mut len = out.len();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            out.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len <= out.len()).then_some(len)
}

fn sysctl_u64(name: &str) -> Option<u64> {
    let mut buf = [0u8; 8];
    let len = sysctl_raw(name, &mut buf)?;
    (len == 8).then(|| u64::from_ne_bytes(buf))
}

fn sysctl_u32(name: &str) -> Option<u32> {
    let mut buf = [0u8; 4];
    let len = sysctl_raw(name, &mut buf)?;
    (len == 4).then(|| u32::from_ne_bytes(buf))
}

fn sysctl_string(name: &str) -> Option<String> {
    let cname = CString::new(name).ok()?;
    let mut len = 0usize;
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let got = sysctl_raw(name, &mut buf)?;
    buf.truncate(got);
    while buf.last() == Some(&0) {
        buf.pop();
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn logical_cpus() -> u32 {
    sysctl_u32("hw.logicalcpu")
        .or_else(|| sysctl_u32("hw.ncpu"))
        .filter(|&n| n > 0)
        .unwrap_or(1)
}

fn uptime_ms() -> u64 {
    let mut buf = [0u8; std::mem::size_of::<libc::timeval>()];
    let Some(len) = sysctl_raw("kern.boottime", &mut buf) else {
        return 0;
    };
    if len != buf.len() {
        return 0;
    }
    let boot: libc::timeval = unsafe { std::ptr::read(buf.as_ptr().cast::<libc::timeval>()) };
    let boot_ms = (boot.tv_sec as i64)
        .saturating_mul(1000)
        .saturating_add((boot.tv_usec as i64) / 1000);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default();
    now_ms.saturating_sub(boot_ms).max(0) as u64
}

/// Per-CPU tick counts `[user, system, idle, nice]` from
/// `host_processor_info(PROCESSOR_CPU_LOAD_INFO)`.
fn read_cpu_ticks() -> Option<Vec<[u32; 4]>> {
    let mut count: libc::natural_t = 0;
    let mut info: libc::processor_info_array_t = std::ptr::null_mut();
    let mut info_cnt: libc::mach_msg_type_number_t = 0;
    let rc = unsafe {
        libc::host_processor_info(
            mach_host(),
            libc::PROCESSOR_CPU_LOAD_INFO,
            &mut count,
            &mut info,
            &mut info_cnt,
        )
    };
    if rc != libc::KERN_SUCCESS || info.is_null() || count == 0 {
        return None;
    }
    let ticks: Vec<[u32; 4]> = (0..count as usize)
        .map(|i| {
            let load = unsafe { std::ptr::read(info.cast::<libc::processor_cpu_load_info>().add(i)) };
            load.cpu_ticks
        })
        .collect();
    // host_processor_info allocates the array in this task's VM space.
    unsafe {
        libc::vm_deallocate(
            mach_task(),
            info as libc::vm_address_t,
            (info_cnt as usize * std::mem::size_of::<libc::integer_t>()) as libc::vm_size_t,
        );
    }
    Some(ticks)
}

/// libproc taskinfo/rusage times are Mach absolute-time ticks, not
/// nanoseconds (measured: a child spinning one core for 1 s advances the
/// counter by ~1e9/41.67 on this machine, the 125/3 timebase). Convert with
/// the boot timebase; (1, 1) when it cannot be read.
#[allow(deprecated)]
fn ticks_to_ns(ticks: u64) -> u64 {
    use std::sync::OnceLock;
    static TIMEBASE: OnceLock<(u64, u64)> = OnceLock::new();
    let &(numer, denom) = TIMEBASE.get_or_init(|| {
        let mut tb = libc::mach_timebase_info {
            numer: 0,
            denom: 0,
        };
        let rc = unsafe { libc::mach_timebase_info(&mut tb) };
        if rc == 0 && tb.denom > 0 && tb.numer > 0 {
            (u64::from(tb.numer), u64::from(tb.denom))
        } else {
            (1, 1)
        }
    });
    (ticks as u128 * numer as u128 / denom as u128) as u64
}

/// The same Mach-tick to nanosecond conversion, for the privileged helper
/// (`argus-privileged`), which reads `proc_taskinfo` times as root and
/// must report nanoseconds on the wire. One conversion, shared.
pub fn mach_ticks_to_ns(ticks: u64) -> u64 {
    ticks_to_ns(ticks)
}

/// Privileged enrichment for pids this process may not read: given the
/// pids whose `PROC_PIDTASKINFO` failed with EPERM, return
/// `(pid, user_ns, sys_ns, resident_bytes, threads)` rows in nanoseconds.
/// Set once by the host when its privileged helper answers; unset keeps
/// the standard-user behaviour (those fields stay unknown).
pub type EnrichFn = fn(&[u32]) -> Vec<(u32, u64, u64, u64, u32)>;

/// The enrichment hook; see [`EnrichFn`].
pub static ENRICH_FN: std::sync::OnceLock<EnrichFn> = std::sync::OnceLock::new();

/// Installs the enrichment hook. Only the first installation counts.
pub fn set_enrich_fn(f: EnrichFn) {
    let _ = ENRICH_FN.set(f);
}

pub struct MacSystemSource {
    logical: u32,
    mem_total: u64,
    page_size: u64,
    previous: Option<Vec<[u32; 4]>>,
    precise_idle_fraction: Option<f64>,
    /// Last complete CPU totals, kept across an incomplete tick
    /// interval instead of resetting the totals to 0.
    prev_cpu: f32,
    prev_cpu_kernel: f32,
}

impl MacSystemSource {
    pub fn new() -> Self {
        let logical = logical_cpus();
        let previous = read_cpu_ticks();
        Self {
            logical,
            mem_total: sysctl_u64("hw.memsize").unwrap_or(0),
            page_size: sysctl_u64("hw.pagesize").unwrap_or(4096).max(1),
            previous,
            precise_idle_fraction: None,
            prev_cpu: 0.,
            prev_cpu_kernel: 0.,
        }
    }
}

impl Default for MacSystemSource {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemSource for MacSystemSource {
    fn sample(&mut self) -> SystemStats {
        let mut stats = SystemStats {
            logical_cpus: self.logical,
            mem_total: self.mem_total,
            uptime_ms: uptime_ms(),
            ..Default::default()
        };
        self.precise_idle_fraction = None;

        // CPU ticks: deltas against the previous reading give per-core usage.
        // `cpu_kernel` is the system-state share, bounded by the core's usage.
        let now = read_cpu_ticks();
        match (&self.previous, &now) {
            (Some(prev), Some(cur)) if prev.len() == cur.len() && !cur.is_empty() => {
                let mut idle_total = 0u64;
                let mut system_total = 0u64;
                let mut total = 0u64;
                let mut complete = true;
                for (p, c) in prev.iter().zip(cur.iter()) {
                    let delta: [u64; 4] = std::array::from_fn(|i| c[i].wrapping_sub(p[i]) as u64);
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
                    // Tick deltas from one pair of readings: a clean idle fraction.
                    self.precise_idle_fraction =
                        Some((idle_total as f64 / total as f64).clamp(0., 1.));
                } else {
                    // Incomplete interval: keep the last complete totals
                    // rather than reporting a fabricated 0 load.
                    stats.cpu = self.prev_cpu;
                    stats.cpu_kernel = self.prev_cpu_kernel;
                }
            }
            _ => {
                // No baseline (or a CPU-count change): keep the last
                // complete totals (0 before the first one), never a
                // fabricated zero-load reset.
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

        // Memory from HOST_VM_INFO64. Free pages already include speculative
        // pages; inactive pages hold reclaimable file data, so both count as
        // available (the macOS counterpart of Windows standby memory).
        // `mem_used = total - available` therefore covers active, wired, and
        // compressor pages. Commit, kernel pool, and disjoint memory lists
        // have no exact counterpart here and stay unknown (0 / None).
        let mut vm: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
        let mut count = libc::HOST_VM_INFO64_COUNT;
        let rc = unsafe {
            libc::host_statistics64(
                mach_host(),
                libc::HOST_VM_INFO64,
                (&mut vm as *mut libc::vm_statistics64).cast::<libc::integer_t>(),
                &mut count,
            )
        };
        if rc == libc::KERN_SUCCESS {
            let page = self.page_size;
            let free = vm.free_count as u64;
            let inactive = vm.inactive_count as u64;
            let available = free.saturating_add(inactive).saturating_mul(page);
            if stats.mem_total > 0 {
                stats.mem_available = available.min(stats.mem_total);
                stats.mem_used = stats.mem_total.saturating_sub(stats.mem_available);
            }
            stats.cached = inactive.saturating_mul(page);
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
        // ponytail: vm_statistics64 reports resident compressor pages, but
        // CompressionStore also needs the store process and its data ratio,
        // which macOS does not publish. Ceiling: no compression readout until
        // a source gives pid + data + compressed together; None stays honest.
        None
    }

    fn sessions(&mut self) -> Vec<LogonSession> {
        // Built from the roster uids by the process sample that runs
        // just before this call (`roster` publishes them); before the
        // first sample there is nobody to list.
        last_sessions()
    }
}

// `struct extern_proc` (<sys/proc.h>), fields past `p_comm` are opaque:
// only identity and state are read. The kernel reports 296 bytes per entry.
#[repr(C)]
#[allow(dead_code)]
struct ExternProc {
    starttime: [u8; 16], // union p_un: struct timeval at offset 0
    vmspace: *mut std::ffi::c_void,
    sigacts: *mut std::ffi::c_void,
    flag: i32,
    stat: u8,
    _pad1: [u8; 3],
    pid: i32,
    oppid: i32,
    dupfd: i32,
    user_stack: *mut std::ffi::c_void,
    exit_thread: *mut std::ffi::c_void,
    debugger: i32,
    sigwait: u32,
    estcpu: u32,
    cpticks: i32,
    pctcpu: i32,
    wchan: *mut std::ffi::c_void,
    wmesg: *mut std::ffi::c_char,
    swtime: u32,
    slptime: u32,
    realtimer: [u8; 32],
    rtime: [u8; 16],
    uticks: u64,
    sticks: u64,
    iticks: u64,
    traceflag: i32,
    _pad2: [u8; 4],
    tracep: *mut std::ffi::c_void,
    siglist: i32,
    _pad3: [u8; 4],
    textvp: *mut std::ffi::c_void,
    holdcnt: i32,
    sigmask: u32,
    sigignore: u32,
    sigcatch: u32,
    priority: u8,
    usrpri: u8,
    nice: i8,
    comm: [u8; 17], // MAXCOMLEN (16) + NUL
    _pad4: [u8; 4],
    pgrp: *mut std::ffi::c_void,
    addr: *mut std::ffi::c_void,
    xstat: u16,
    acflag: u16,
    _pad5: [u8; 4],
    ru: *mut std::ffi::c_void,
}
const _: () = assert!(std::mem::size_of::<ExternProc>() == 296);
const _: () = assert!(std::mem::offset_of!(ExternProc, stat) == 36);
const _: () = assert!(std::mem::offset_of!(ExternProc, pid) == 40);
const _: () = assert!(std::mem::offset_of!(ExternProc, comm) == 243);

// `struct eproc` (<sys/sysctl.h>): 352 bytes. Only `e_ppid` at offset 264 is
// read; credentials and vmspace stay opaque slabs of their kernel sizes.
#[repr(C)]
#[allow(dead_code)]
struct Eproc {
    _pointers: [*mut std::ffi::c_void; 2],
    _pcred: [u8; 104],
    _ucred: [u8; 76],
    _vmspace: [*mut std::ffi::c_void; 8],
    ppid: i32,
    _rest: [u8; 352 - 268],
}
const _: () = assert!(std::mem::size_of::<Eproc>() == 352);
const _: () = assert!(std::mem::offset_of!(Eproc, ppid) == 264);

#[repr(C)]
struct KinfoProc {
    proc_: ExternProc,
    eproc: Eproc,
}
const _: () = assert!(std::mem::size_of::<KinfoProc>() == 648);

struct RosterEntry {
    pid: u32,
    ppid: u32,
    start_ms: i64,
    stat: u8,
    comm: String,
    /// Real uid (`kp_eproc.e_pcred.p_ruid`), 0 when unreadable.
    uid: u32,
}

/// macOS reserves uids below 500 for system purposes; regular accounts
/// start at 500. Logon sessions are built for those accounts only:
/// processes of system uids belong to the system group (session 0),
/// as session-0 processes do on Windows.
const FIRST_USER_UID: u32 = 500;

/// Sessions published by the latest roster read, read back by
/// `MacSystemSource::sessions` in the same sample. One sampler thread
/// drives both sources, so a plain mutex hand-off is enough.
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
    static CACHE: std::sync::OnceLock<Mutex<HashMap<u32, Option<Arc<str>>>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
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

/// Distinct regular-account uids in roster order. The wrapped
/// `nobody` (-2) and `everyone` (-1) uids are not accounts either.
fn user_uids(entries: &[RosterEntry]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    for entry in entries {
        if entry.uid >= FIRST_USER_UID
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

/// The `KERN_PROC/KERN_PROC_ALL` sysctl snapshot: every process, including
/// pid 0 (kernel_task), which `proc_listallpids` omits.
fn roster() -> Vec<RosterEntry> {
    let mut mib: [libc::c_int; 3] = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL];
    let mut len = 0usize;
    // Two-pass: size query, then one allocating read (the list may change
    // between passes; a short second read just yields fewer entries).
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 || !len.is_multiple_of(std::mem::size_of::<KinfoProc>()) {
        return Vec::new();
    }
    let mut buf = vec![0u8; len];
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Vec::new();
    }
    buf.truncate(len);
    let count = buf.len() / std::mem::size_of::<KinfoProc>();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let entry: &KinfoProc = unsafe {
            &*(buf.as_ptr().add(i * std::mem::size_of::<KinfoProc>()).cast::<KinfoProc>())
        };
        let start: libc::timeval =
            unsafe { std::ptr::read(entry.proc_.starttime.as_ptr().cast::<libc::timeval>()) };
        let start_ms = (start.tv_sec as i64)
            .checked_mul(1000)
            .and_then(|s| s.checked_add((start.tv_usec as i64) / 1000))
            .unwrap_or(0);
        // `kp_eproc.e_pcred.p_ruid`: eproc starts at byte 296 of the
        // kinfo, `_pcred` at eproc+16 with a 72-byte lock and an 8-byte
        // ucred pointer before `p_ruid` (verified live against the SDK
        // headers and a dump of this process's own entry).
        let uid_offset = i * std::mem::size_of::<KinfoProc>() + 296 + 96;
        let uid = buf
            .get(uid_offset..uid_offset + 4)
            .map(|bytes| u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
            .unwrap_or(0);
        out.push(RosterEntry {
            pid: entry.proc_.pid.max(0) as u32,
            ppid: entry.eproc.ppid.max(0) as u32,
            start_ms,
            stat: entry.proc_.stat,
            comm: c_bytes(&entry.proc_.comm),
            uid,
        });
    }
    publish_sessions(build_sessions(&out));
    out
}

fn c_bytes(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn comm_name(comm: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = comm
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn pid_info<T>(pid: i32, flavor: libc::c_int) -> Option<T> {
    let mut info: T = unsafe { std::mem::zeroed() };
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            flavor,
            0,
            (&mut info as *mut T).cast(),
            std::mem::size_of::<T>() as libc::c_int,
        )
    };
    (n == std::mem::size_of::<T>() as libc::c_int).then_some(info)
}

fn pid_path(pid: i32) -> Option<Arc<str>> {
    if pid <= 0 {
        return None;
    }
    let mut buf = vec![0u8; 4096];
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate((n as usize).min(buf.len()));
    Some(String::from_utf8_lossy(&buf).into_owned().into())
}

/// Cumulative disk bytes read/written from `proc_pid_rusage(RUSAGE_INFO_V4)`.
/// (0, 0) when the flavor is unavailable or the process is not readable.
fn disk_io(pid: i32) -> (u64, u64) {
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V4,
            std::ptr::addr_of_mut!(info).cast(),
        )
    };
    if rc == 0 {
        (info.ri_diskio_bytesread, info.ri_diskio_byteswritten)
    } else {
        (0, 0)
    }
}

/// `PROC_PIDT_SHORTBSDINFO`.
const PROC_PIDT_SHORTBSDINFO: libc::c_int = 13;
/// `SSTOP` in <sys/proc.h>: a stopped process.
const SSTOP: u8 = 4;

#[derive(Clone, Copy)]
struct Previous {
    user_ns: u64,
    system_ns: u64,
    io_read: u64,
    io_write: u64,
    at: Instant,
}

pub struct MacProcessSource {
    previous: HashMap<(u32, i64), Previous>,
    sample_started: Option<Instant>,
    extra: crate::ExtraCounters,
}

impl MacProcessSource {
    pub fn new() -> Self {
        Self {
            previous: HashMap::new(),
            sample_started: None,
            extra: crate::ExtraCounters::Off,
        }
    }

    /// Whether `pid` is among the rows the extra counters were asked
    /// for. (`ExtraCounters::covers` is Windows-gated, so the check is
    /// spelled out here.)
    fn extra_covers(&self, pid: u32) -> bool {
        match &self.extra {
            crate::ExtraCounters::Off => false,
            crate::ExtraCounters::All => true,
            crate::ExtraCounters::Processes(pids) => pids.contains(&pid),
        }
    }
}

/// One process's argument list via `KERN_PROCARGS2`, mirroring the
/// parsing in `details::command_line`: an `int` argc, the executable
/// path, zero padding, then argc NUL-separated strings. The joined
/// result is capped so one process cannot bloat every snapshot.
fn cmdline_of(pid: u32) -> Option<Arc<str>> {
    const MAX_LEN: usize = 2048;
    let mut mib: [libc::c_int; 3] = [
        libc::CTL_KERN,
        libc::KERN_PROCARGS2,
        libc::pid_t::try_from(pid).ok()?,
    ];
    let mut len = 0usize;
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len < size_of::<libc::c_int>() || len > 512 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(len);
    let argc =
        i32::from_ne_bytes(buf[..size_of::<libc::c_int>()].try_into().ok()?).max(0) as usize;
    if argc == 0 {
        return None;
    }
    let cstring_end = |from: usize| buf[from..].iter().position(|&b| b == 0).map(|e| from + e);
    let mut pos = cstring_end(size_of::<libc::c_int>())? + 1;
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    let mut args = Vec::new();
    for _ in 0..argc.min(256) {
        let end = cstring_end(pos)?;
        if end == pos {
            break;
        }
        args.push(String::from_utf8_lossy(&buf[pos..end]).into_owned());
        pos = end + 1;
    }
    let joined: String = args.join(" ");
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

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGWindowListCopyWindowInfo(
        option: u32,
        relative_window_id: u32,
    ) -> *mut std::ffi::c_void;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(
        allocator: *const std::ffi::c_void,
        c_string: *const std::ffi::c_char,
        encoding: u32,
    ) -> *const std::ffi::c_void;
    fn CFArrayGetCount(array: *const std::ffi::c_void) -> isize;
    fn CFArrayGetValueAtIndex(
        array: *const std::ffi::c_void,
        index: isize,
    ) -> *const std::ffi::c_void;
    fn CFDictionaryGetValue(
        dict: *const std::ffi::c_void,
        key: *const std::ffi::c_void,
    ) -> *const std::ffi::c_void;
    // No exported CFNumberGetInt64 exists; kind 4 is kCFNumberSInt64Type.
    fn CFNumberGetValue(
        number: *const std::ffi::c_void,
        kind: i32,
        value: *mut std::ffi::c_void,
    ) -> u8;
    fn CFRelease(value: *const std::ffi::c_void);
}

const CF_UTF8: u32 = 0x0800_0100;
/// `kCGWindowListOptionOnScreenOnly`.
const CG_ON_SCREEN_ONLY: u32 = 1;

/// The cached `kCGWindowOwnerPID` key string, created once and never
/// released (it lives for the process). 0 when creation failed.
fn window_owner_pid_key() -> *const std::ffi::c_void {
    static KEY: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let ptr = *KEY.get_or_init(|| {
        let Ok(c_text) = CString::new("kCGWindowOwnerPID") else {
            return 0;
        };
        unsafe {
            CFStringCreateWithCString(
                std::ptr::null(),
                c_text.as_ptr(),
                CF_UTF8,
            )
        }
        .cast::<u8>() as usize
    });
    ptr as *const std::ffi::c_void
}

/// Pids owning an on-screen window, from `CGWindowListCopyWindowInfo`.
/// Any failure (including the screen-recording permission withholding
/// the list) yields an empty set: no process is presented as owning a
/// window it cannot be shown to own.
fn window_owner_pids() -> HashSet<u32> {
    let mut out = HashSet::new();
    let key = window_owner_pid_key();
    if key.is_null() {
        return out;
    }
    let array = unsafe { CGWindowListCopyWindowInfo(CG_ON_SCREEN_ONLY, 0) };
    if array.is_null() {
        return out;
    }
    let count = unsafe { CFArrayGetCount(array) };
    for i in 0..count.max(0) {
        let dict = unsafe { CFArrayGetValueAtIndex(array, i) };
        if dict.is_null() {
            continue;
        }
        let value = unsafe { CFDictionaryGetValue(dict, key) };
        if value.is_null() {
            continue;
        }
        let mut pid: i64 = 0;
        if unsafe { CFNumberGetValue(value, 4, std::ptr::addr_of_mut!(pid).cast()) } != 0 && pid > 0 {
            out.insert(pid as u32);
        }
    }
    unsafe { CFRelease(array) };
    out
}

impl Default for MacProcessSource {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessSource for MacProcessSource {
    fn sample_started(&self) -> Option<Instant> {
        self.sample_started
    }

    fn set_extra_counters(&mut self, rows: crate::ExtraCounters) {
        // ProcessExtra stays None on macOS for now; the stored request
        // gates the per-row command line below, the one extra fact
        // with a cheap sysctl source.
        self.extra = rows;
    }

    fn sample(&mut self, logical_cpus: u32, _precise_idle_fraction: Option<f64>) -> Vec<ProcessRow> {
        let now = Instant::now();
        self.sample_started = Some(now);
        let logical = f64::from(logical_cpus.max(1));
        let entries = roster();
        let session_ids = session_index_map(&entries);
        // Command lines rebuilt per sample, only for rows the extra
        // counters were asked for (bounded by that request).
        let mut cmdlines: HashMap<(u32, i64), Arc<str>> = HashMap::new();
        let mut rows = Vec::with_capacity(entries.len());
        let mut next: HashMap<(u32, i64), Previous> = HashMap::new();

        // Privileged enrichment pre-pass (only when the host installed the
        // hook): read taskinfo once per pid, collect the EPERM pids, and
        // ask the helper for exactly those. The cached taskinfo is reused
        // in the loop below, so the hook costs no extra query for readable
        // processes. Times arrive as nanoseconds (the helper converts with
        // `mach_ticks_to_ns`), matching the fields filled from `task`.
        let enrich_hook = ENRICH_FN.get().copied();
        let mut task_cache: HashMap<u32, Option<libc::proc_taskinfo>> = HashMap::new();
        let mut enriched: HashMap<u32, (u64, u64, u64, u32)> = HashMap::new();
        if enrich_hook.is_some() {
            let mut needy: Vec<u32> = Vec::new();
            for entry in &entries {
                // pid 0 (kernel_task) has no taskinfo to read and is
                // never sent to the helper.
                let task = (entry.pid > 0).then(|| {
                    pid_info::<libc::proc_taskinfo>(
                        entry.pid as i32,
                        libc::PROC_PIDTASKINFO,
                    )
                });
                let task = task.flatten();
                if task.is_none() && entry.pid > 0 {
                    needy.push(entry.pid);
                }
                task_cache.insert(entry.pid, task);
            }
            if let Some(f) = enrich_hook {
                for (pid, user_ns, system_ns, resident, threads) in f(&needy) {
                    enriched.insert(pid, (user_ns, system_ns, resident, threads));
                }
            }
        }

        for entry in &entries {
            let pid = entry.pid as i32;
            // Enrichment is attempted for every process: what the kernel
            // refuses (other users' processes) comes back as a zero fill,
            // which `pid_info` rejects by the short return.
            let task = match enrich_hook {
                Some(_) => task_cache.get(&entry.pid).cloned().flatten(),
                // pid 0 has no taskinfo (and no rusage): skip the call.
                None if pid > 0 => pid_info::<libc::proc_taskinfo>(pid, libc::PROC_PIDTASKINFO),
                None => None,
            };
            let bsd = task.as_ref().map(|_| pid_info::<libc::proc_bsdinfo>(pid, libc::PROC_PIDTBSDINFO)).flatten();
            let short = if task.is_none() && pid > 0 {
                pid_info::<libc::proc_bsdshortinfo>(pid, PROC_PIDT_SHORTBSDINFO)
            } else {
                None
            };

            // Identity: sysctl start time is the instance key for every
            // process. Name prefers the executable's file name from
            // `proc_pidpath` (untruncated), then the registered BSD
            // name, then the truncated comm fields.
            let path = pid_path(pid);
            let name = {
                let from_path = path.as_ref().and_then(|p| {
                    let base = p.rsplit('/').next().unwrap_or(p).trim();
                    (!base.is_empty()).then(|| base.to_owned())
                });
                let from_bsd = bsd.as_ref().and_then(|b| {
                    let registered = c_bytes(
                        b.pbi_name
                            .iter()
                            .map(|&c| c as u8)
                            .collect::<Vec<_>>()
                            .as_slice(),
                    );
                    let registered = registered.trim().to_owned();
                    (!registered.is_empty()).then_some(registered)
                });
                from_path
                    .or(from_bsd)
                    .or_else(|| bsd.as_ref().map(|b| comm_name(&b.pbi_comm)).filter(|n| !n.is_empty()))
                    .or_else(|| short.as_ref().map(|s| comm_name(&s.pbsi_comm)).filter(|n| !n.is_empty()))
                    .unwrap_or_else(|| entry.comm.clone())
            };
            // ponytail: pbi_comm/pbsi_comm and the sysctl comm are truncated
            // to MAXCOMLEN (16) bytes by their ABIs. Ceiling: longer names
            // stay truncated until a full-name source is wired in Phase 2.

            let (mut user_ns, mut system_ns, io_read_total, io_write_total) = match &task {
                Some(t) => {
                    let (read, written) = if pid > 0 { disk_io(pid) } else { (0, 0) };
                    (
                        ticks_to_ns(t.pti_total_user),
                        ticks_to_ns(t.pti_total_system),
                        read,
                        written,
                    )
                }
                None => (0, 0, 0, 0),
            };
            // Helper-supplied counters for a pid this uid may not read:
            // they take the same rates path below (previous-sample deltas
            // included), so CPU percent and CPU time behave identically.
            // MERGE POINT (privileged helper): EPERM rows are filled
            // from `enrich_row` here; the hook itself is owned by the
            // helper crate and must not be redefined in this file.
            let enrich_row = if task.is_none() {
                enriched.get(&entry.pid).copied()
            } else {
                None
            };
            if let Some((helper_user_ns, helper_system_ns, _, _)) = enrich_row {
                user_ns = helper_user_ns;
                system_ns = helper_system_ns;
            }

            let key = (entry.pid, entry.start_ms);
            let (cpu, io_read, io_write) = match self.previous.get(&key) {
                Some(prev) => {
                    let secs = now.duration_since(prev.at).as_secs_f64();
                    if secs > 0. {
                        let delta_ns = user_ns
                            .saturating_add(system_ns)
                            .saturating_sub(prev.user_ns.saturating_add(prev.system_ns));
                        let cpu = (delta_ns as f64 / (secs * 1e9 * logical) * 100.)
                            .clamp(0., 100.) as f32;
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

            let (mut row_task, suspended) = match (&task, &bsd, &short) {
                (Some(t), _, _) => (Some(t.clone()), bsd.as_ref().is_some_and(|b| b.pbi_status == SSTOP as u32)),
                _ => (None, entry.stat == SSTOP),
            };
            // For processes the caller may not read (other users'
            // processes), CPU time, memory, and threads stay at the model's
            // unknown defaults unless the privileged helper supplied a row
            // above; I/O stays unknown either way (the helper does not read
            // rusage I/O counters).
            // A row whose major counters could not be read (taskinfo
            // refused and no helper row) is pending: the interface
            // shows it as missing its counters, not as zero.
            let counters_pending = task.is_none() && enrich_row.is_none();
            let readable = task.is_some();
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
                ..Default::default()
            };
            if let Some(t) = row_task.take() {
                row.counters = ProcessCounters {
                    cpu_user_time: user_ns / 1_000_000,
                    cpu_kernel_time: system_ns / 1_000_000,
                    virtual_size: t.pti_virtual_size,
                    page_faults: t.pti_faults.max(0) as u32,
                    io_read_total,
                    io_write_total,
                    ..Default::default()
                };
                // ponytail: libproc exposes only resident size, which
                // includes shared pages; true private bytes need a region
                // scan (Phase 2). Resident is the measured value shown in
                // both memory fields until then.
                row.private_ws = t.pti_resident_size;
                row.working_set = t.pti_resident_size;
                row.threads = t.pti_threadnum.max(0) as u32;
                row.base_priority = t.pti_priority;
            } else if let Some((_, _, resident, threads)) = enrich_row {
                // Helper row: the same fields the readable branch fills
                // from taskinfo. Virtual size, page faults, and I/O totals
                // are not on the Phase A wire and stay unknown.
                row.counters = ProcessCounters {
                    cpu_user_time: user_ns / 1_000_000,
                    cpu_kernel_time: system_ns / 1_000_000,
                    ..Default::default()
                };
                row.private_ws = resident;
                row.working_set = resident;
                row.threads = threads;
            }
            row.io_read = io_read;
            row.io_write = io_write;
            if readable && self.extra_covers(entry.pid) {
                if !cmdlines.contains_key(&key)
                    && let Some(line) = cmdline_of(entry.pid)
                {
                    cmdlines.insert(key, line);
                }
                if let Some(line) = cmdlines.get(&key) {
                    row.facts.command_line = Some(line.clone());
                }
            }
            rows.push(row);
        }
        self.previous = next;
        rows
    }

    fn cycle_usage(&self) -> Option<&CycleUsage> {
        None
    }

    fn app_window_owners(&self) -> HashSet<u32> {
        window_owner_pids()
    }
}

/// Per-process GPU time from the `IOAccelerator` user clients; the
/// implementation (IOKit enumeration and interval deltas) lives in
/// `macos_gpu` next to this module.
pub use super::macos_gpu::MacGpuSource;

/// Hardware sampling delegates to the macOS `HardwareTracker`: CPU identity,
/// memory size, physical disks, NICs, GPU names, and battery where present.
/// Sensors, clocks, throughput counters, and GPU utilization stay unknown.
pub struct MacHardwareSource {
    tracker: crate::hardware::HardwareTracker,
}

impl MacHardwareSource {
    pub fn new() -> Self {
        Self {
            tracker: crate::hardware::HardwareTracker::new(),
        }
    }
}

impl Default for MacHardwareSource {
    fn default() -> Self {
        Self::new()
    }
}

impl HardwareSource for MacHardwareSource {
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
