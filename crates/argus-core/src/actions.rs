//! Operations that change process state.

#[cfg(windows)]
use std::collections::HashMap;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::collections::HashSet;
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
#[cfg(windows)]
use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessIoPriority};
#[cfg(windows)]
use windows::Win32::Foundation::{FILETIME, HANDLE, STATUS_ACCESS_DENIED};
#[cfg(windows)]
use windows::Win32::System::Threading::{
    ABOVE_NORMAL_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcessId,
    GetPriorityClass, GetProcessTimes, HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, IsProcessCritical,
    MEMORY_PRIORITY, MEMORY_PRIORITY_INFORMATION, NORMAL_PRIORITY_CLASS, OpenProcess,
    PROCESS_ACCESS_RIGHTS, PROCESS_CREATION_FLAGS, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_SUSPEND_RESUME,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, ProcessMemoryPriority, ProcessPowerThrottling,
    REALTIME_PRIORITY_CLASS, SetPriorityClass, SetProcessInformation, TerminateProcess,
    WaitForSingleObject,
};

use crate::identity::{BirthTime, ProcessBirthMs, UnixBirthMs};
#[cfg(windows)]
use crate::identity::NtBirthTicks;
#[cfg(windows)]
use crate::process::{io_priority, list_lineage, memory_priority};
#[cfg(windows)]
use crate::util::{OwnedHandle, filetime_ticks};

pub use crate::error::ActionError;
pub use crate::process::{IoPriority, MemoryPriority};

/// Identity verification policy when opening a process handle. Shared by
/// the Windows handle path and the macOS pid path: both verify the pid's
/// birth time before acting, so a reused pid is never touched.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum InstancePolicy {
    Verified(UnixBirthMs),
    KernelBoot,
}

impl InstancePolicy {
    pub(crate) fn from_birth(birth: ProcessBirthMs) -> Result<Self, ActionError> {
        match birth.birth() {
            BirthTime::Pending => Err(ActionError::NotFound),
            BirthTime::KernelBoot => Ok(Self::KernelBoot),
            BirthTime::Verified(ms) => Ok(Self::Verified(ms)),
        }
    }

    fn matches(self, actual: ProcessBirthMs) -> bool {
        match self {
            Self::Verified(expected) => actual == ProcessBirthMs::from(expected),
            Self::KernelBoot => actual == ProcessBirthMs::KERNEL_BOOT,
        }
    }
}

/// Opens the process instance identified by `pid` + strictly positive `birth`
/// (Unix ms), always verifying `GetProcessTimes`.
#[cfg(windows)]
pub(crate) fn open_verified(
    pid: u32,
    birth: UnixBirthMs,
    access: PROCESS_ACCESS_RIGHTS,
) -> Result<OwnedHandle, ActionError> {
    open_with_policy(pid, InstancePolicy::Verified(birth), access)
}

/// Opens the process instance identified by `pid` + `policy`, always opening
/// `PROCESS_QUERY_LIMITED_INFORMATION` and calling `GetProcessTimes` so a
/// reused PID (including `KernelBoot`) is never acted on.
#[cfg(windows)]
pub(crate) fn open_with_policy(
    pid: u32,
    policy: InstancePolicy,
    access: PROCESS_ACCESS_RIGHTS,
) -> Result<OwnedHandle, ActionError> {
    let handle = unsafe { OpenProcess(access | PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .inspect_err(|error| {
            crate::diagnostics::warn(
                "process action OpenProcess",
                format!(
                    "{}; pid={pid}; access=0x{:08x}",
                    crate::diagnostics::code(error.code().0 as u32),
                    (access | PROCESS_QUERY_LIMITED_INFORMATION).0
                ),
            )
        })?;
    let handle = OwnedHandle(handle);
    let (mut created, mut exited, mut kernel, mut user) = Default::default();
    unsafe { GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user) }
        .inspect_err(|error| {
            crate::diagnostics::windows_failure("process action GetProcessTimes", error)
        })?;
    let created: FILETIME = created;
    let actual = NtBirthTicks(filetime_ticks(created)).to_birth_ms();
    if !policy.matches(actual) {
        return Err(ActionError::NotFound);
    }
    Ok(handle)
}

/// Terminates the process instance identified by `pid` + `create_time`.
#[cfg(windows)]
pub fn terminate(
    pid: u32,
    create_time: ProcessBirthMs,
    allow_critical: bool,
) -> Result<(), ActionError> {
    if pid == 0 || pid == 4 || pid == unsafe { GetCurrentProcessId() } {
        return Err(ActionError::Refused);
    }
    let policy = InstancePolicy::from_birth(create_time)?;
    let handle = open_with_policy(pid, policy, PROCESS_TERMINATE)?;
    permit_termination(criticality(&handle), allow_critical)?;
    unsafe { TerminateProcess(handle.0, 1) }?;
    Ok(())
}

/// Ends process instances (`pid`, `create_time`) and waits up to `wait` for
/// them to be gone; returns how many were ended. Each is raised to high
/// priority first: a process ended while starved of CPU (an idle-priority
/// WebView2 renderer on a busy machine, say) took half a minute to finish
/// exiting, keeping its files open all along; raised, about 0.1 s.
#[cfg(windows)]
pub fn end_and_wait(targets: &[(u32, ProcessBirthMs)], wait: Duration) -> usize {
    let me = unsafe { GetCurrentProcessId() };
    let access = PROCESS_TERMINATE | PROCESS_SET_INFORMATION | PROCESS_SYNCHRONIZE;
    let ended: Vec<OwnedHandle> = targets
        .iter()
        .filter(|&&(pid, _)| pid != 0 && pid != 4 && pid != me)
        .filter_map(|&(pid, create_time)| {
            let policy = InstancePolicy::from_birth(create_time).ok()?;
            let handle = open_with_policy(pid, policy, access).ok()?;
            permit_termination(criticality(&handle), false).ok()?;
            let _ = unsafe { SetPriorityClass(handle.0, HIGH_PRIORITY_CLASS) };
            unsafe { TerminateProcess(handle.0, 1) }.ok()?;
            Some(handle)
        })
        .collect();
    let deadline = Instant::now() + wait;
    for handle in &ended {
        let left = deadline.saturating_duration_since(Instant::now());
        unsafe { WaitForSingleObject(handle.0, left.as_millis() as u32) };
    }
    ended.len()
}

/// Query the same instance handle used for termination. IsProcessCritical
/// requires only QUERY_LIMITED_INFORMATION, which open_instance already has.
/// A denied or failed check is distinct from a successful negative answer.
#[cfg(windows)]
pub(crate) fn criticality(handle: &OwnedHandle) -> Result<bool, ActionError> {
    let mut critical = windows::core::BOOL::default();
    unsafe { IsProcessCritical(handle.0, &mut critical) }
        .inspect_err(|error| {
            crate::diagnostics::windows_failure("process action IsProcessCritical", error)
        })
        .map_err(|_| ActionError::CriticalityUnknown)?;
    Ok(critical.as_bool())
}

fn permit_termination(critical: Result<bool, ActionError>, allow: bool) -> Result<(), ActionError> {
    match critical? {
        true if !allow => Err(ActionError::Critical),
        _ => Ok(()),
    }
}

/// A process priority class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Priority {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
    Realtime,
}

#[cfg(windows)]
impl Priority {
    fn class(self) -> PROCESS_CREATION_FLAGS {
        match self {
            Priority::Idle => IDLE_PRIORITY_CLASS,
            Priority::BelowNormal => BELOW_NORMAL_PRIORITY_CLASS,
            Priority::Normal => NORMAL_PRIORITY_CLASS,
            Priority::AboveNormal => ABOVE_NORMAL_PRIORITY_CLASS,
            Priority::High => HIGH_PRIORITY_CLASS,
            Priority::Realtime => REALTIME_PRIORITY_CLASS,
        }
    }

    fn from_class(class: u32) -> Option<Self> {
        [
            Priority::Idle,
            Priority::BelowNormal,
            Priority::Normal,
            Priority::AboveNormal,
            Priority::High,
            Priority::Realtime,
        ]
        .into_iter()
        .find(|p| p.class().0 == class)
    }
}

#[cfg(target_os = "macos")]
impl Priority {
    // ponytail: Windows classes are coarse bands; nice has no bands, so each
    // class maps to one nice value (lower = more CPU). Negative nice needs
    // privilege, so AboveNormal and up fail with AccessDenied unprivileged
    // instead of the quiet clamp Windows applies to Realtime. Ceiling: map
    // by thresholds only if a caller ever needs the exact dialled value back.
    fn nice(self) -> libc::c_int {
        match self {
            Priority::Idle => 19,
            Priority::BelowNormal => 10,
            Priority::Normal => 0,
            Priority::AboveNormal => -5,
            Priority::High => -10,
            Priority::Realtime => -20,
        }
    }

    fn from_nice(nice: libc::c_int) -> Self {
        if nice <= -16 {
            Priority::Realtime
        } else if nice <= -8 {
            Priority::High
        } else if nice < 0 {
            Priority::AboveNormal
        } else if nice == 0 {
            Priority::Normal
        } else if nice <= 14 {
            Priority::BelowNormal
        } else {
            Priority::Idle
        }
    }
}

/// Sets the priority class of a process instance and returns the class it
/// ended up with: without the privilege to raise base priority (elevation),
/// Windows quietly turns "realtime" into "high".
#[cfg(windows)]
pub fn set_priority(
    pid: u32,
    create_time: ProcessBirthMs,
    priority: Priority,
) -> Result<Priority, ActionError> {
    let policy = InstancePolicy::from_birth(create_time)?;
    let handle = open_with_policy(pid, policy, PROCESS_SET_INFORMATION)?;
    unsafe { SetPriorityClass(handle.0, priority.class()) }?;
    Ok(Priority::from_class(unsafe { GetPriorityClass(handle.0) }).unwrap_or(priority))
}

/// Sets the I/O priority of a process instance and returns the one it ended
/// up with.
#[cfg(windows)]
pub fn set_io_priority(
    pid: u32,
    create_time: ProcessBirthMs,
    priority: IoPriority,
) -> Result<IoPriority, ActionError> {
    if !priority.settable() {
        return Err(ActionError::Refused);
    }
    let policy = InstancePolicy::from_birth(create_time)?;
    let handle = open_with_policy(pid, policy, PROCESS_SET_INFORMATION)?;
    let hint = priority.hint();
    let status = unsafe {
        crate::nt::NtSetInformationProcess(
            handle.0,
            ProcessIoPriority,
            (&hint as *const u32).cast(),
            size_of::<u32>() as u32,
        )
    };
    if status == STATUS_ACCESS_DENIED {
        return Err(ActionError::AccessDenied);
    }
    status.ok()?;
    Ok(io_priority(handle.0).unwrap_or(priority))
}

/// Sets the memory priority of a process instance and returns the one it
/// ended up with.
#[cfg(windows)]
pub fn set_memory_priority(
    pid: u32,
    create_time: ProcessBirthMs,
    priority: MemoryPriority,
) -> Result<MemoryPriority, ActionError> {
    let policy = InstancePolicy::from_birth(create_time)?;
    let handle = open_with_policy(pid, policy, PROCESS_SET_INFORMATION)?;
    let info = MEMORY_PRIORITY_INFORMATION {
        MemoryPriority: MEMORY_PRIORITY(priority.level()),
    };
    unsafe {
        SetProcessInformation(
            handle.0,
            ProcessMemoryPriority,
            (&info as *const MEMORY_PRIORITY_INFORMATION).cast(),
            size_of::<MEMORY_PRIORITY_INFORMATION>() as u32,
        )
    }?;
    Ok(memory_priority(handle.0).unwrap_or(priority))
}

/// Turns efficiency mode on or off the way Task Manager does: EcoQoS (the
/// scheduler prefers efficient cores and low clocks) plus the idle priority
/// class; turning it off hands QoS back to Windows and restores normal
/// priority if it is still idle.
#[cfg(windows)]
pub fn set_efficiency_mode(
    pid: u32,
    create_time: ProcessBirthMs,
    on: bool,
) -> Result<(), ActionError> {
    let policy = InstancePolicy::from_birth(create_time)?;
    let handle = open_with_policy(pid, policy, PROCESS_SET_INFORMATION)?;
    let mask = if on {
        PROCESS_POWER_THROTTLING_EXECUTION_SPEED
    } else {
        0
    };
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: mask,
        StateMask: mask,
    };
    unsafe {
        SetProcessInformation(
            handle.0,
            ProcessPowerThrottling,
            (&state as *const PROCESS_POWER_THROTTLING_STATE).cast(),
            size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    }?;
    if on {
        unsafe { SetPriorityClass(handle.0, IDLE_PRIORITY_CLASS) }?;
    } else if unsafe { GetPriorityClass(handle.0) } == IDLE_PRIORITY_CLASS.0 {
        unsafe { SetPriorityClass(handle.0, NORMAL_PRIORITY_CLASS) }?;
    }
    Ok(())
}

/// How long a suspend or resume waits for the live thread states to show it:
/// the native calls return before every thread has stopped or started again,
/// and the refresh that follows an action would read the old state.
#[cfg(windows)]
const SETTLE: Duration = Duration::from_millis(250);

/// Image names whose stall cannot be undone from Argus, though Windows does
/// not mark them critical: the Desktop Window Manager (the whole screen,
/// Argus's window included, stops updating) and Argus's own privileged
/// service (`argus-service.exe`, or `argus-service-<pid>-<stamp>.exe` as
/// Argus 0.5 and earlier named it), which every Argus waits on.
pub(crate) fn essential_image(name: &str) -> bool {
    let name = name.to_lowercase();
    #[cfg(target_os = "macos")]
    let macos_essential = name == "launchd"
        || name == "windowserver"
        || name == "kernel_task"
        || name.starts_with("argus-service");
    #[cfg(not(target_os = "macos"))]
    let macos_essential = false;
    name == "dwm.exe"
        || name == "argus-service.exe"
        || (name.starts_with("argus-service-") && name.ends_with(".exe"))
        || macos_essential
}

/// The file name of the process's image, from a handle with limited query rights.
#[cfg(windows)]
pub(crate) fn image_name(
    handle: windows::Win32::Foundation::HANDLE,
) -> Result<String, ActionError> {
    use windows::Win32::System::Threading::{PROCESS_NAME_WIN32, QueryFullProcessImageNameW};
    let mut buffer = [0u16; 1024];
    let mut length = buffer.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buffer.as_mut_ptr()),
            &mut length,
        )
    }?;
    let path = String::from_utf16_lossy(&buffer[..length as usize]);
    Ok(path.rsplit('\\').next().unwrap_or_default().to_owned())
}

#[cfg(windows)]
fn require_suspendable(handle: windows::Win32::Foundation::HANDLE) -> Result<(), ActionError> {
    // Query the already verified instance with limited query rights. A failed
    // query must stop the operation before any suspension.
    let mut critical = windows::core::BOOL::default();
    unsafe { windows::Win32::System::Threading::IsProcessCritical(handle, &mut critical) }?;
    if critical.as_bool() {
        return Err(ActionError::Critical);
    }
    if essential_image(&image_name(handle)?) {
        return Err(ActionError::Refused);
    }
    Ok(())
}

#[cfg(windows)]
fn process_exited(handle: HANDLE) -> bool {
    #[repr(C)]
    #[derive(Default)]
    struct BasicInformation {
        exit_status: i32,
        peb: usize,
        affinity_mask: usize,
        base_priority: i32,
        id: usize,
        parent: usize,
    }
    const STATUS_PENDING: i32 = 259;
    let mut info = BasicInformation::default();
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            windows::Wdk::System::Threading::ProcessBasicInformation,
            (&raw mut info).cast(),
            size_of::<BasicInformation>() as u32,
            std::ptr::null_mut(),
        )
    };
    status.is_ok() && info.exit_status != STATUS_PENDING
}

/// Waits up to `SETTLE` for the instance's suspension to satisfy the target
/// `suspend` state; an exited process (checked in O(1) via `ProcessBasicInformation`
/// or absent from the process list) settles immediately.
#[cfg(windows)]
fn settles(handle: HANDLE, pid: u32, birth: UnixBirthMs, suspend: bool) -> bool {
    use crate::process::Suspension;
    const BACKOFF_MS: [u64; 5] = [2, 4, 8, 12, 15];
    let done = |state: Option<Suspension>| {
        if suspend {
            matches!(state, None | Some(Suspension::All))
        } else {
            state != Some(Suspension::All)
        }
    };
    let start = Instant::now();
    let mut step = 0usize;
    loop {
        let delay_ms = BACKOFF_MS[step.min(BACKOFF_MS.len() - 1)];
        let remaining = SETTLE.saturating_sub(start.elapsed());
        if !remaining.is_zero() {
            std::thread::sleep(Duration::from_millis(delay_ms).min(remaining));
        }
        step = step.saturating_add(1);
        if process_exited(handle) {
            return true;
        }
        if crate::process::suspension(pid, birth).is_ok_and(done) {
            return true;
        }
        if start.elapsed() >= SETTLE {
            return false;
        }
    }
}

/// Suspends or resumes every thread of a process instance, the way Resource
/// Monitor's "Suspend process" does. Suspending is refused for the System
/// process, Argus itself, critical processes, whose stall hangs Windows, and
/// the images `essential_image` names. Processes Windows froze are left to
/// Windows in both directions: resuming does not thaw them.
///
/// Each native call moves every thread's suspend count by one, so a resume
/// undoes exactly one suspend: threads the program or a debugger suspended
/// on purpose stay suspended. A fully suspended process is not suspended
/// again, so suspending twice never needs two resumes. When another tool
/// suspended the process more than once, it stays suspended after a resume
/// (`StillSuspended`) and each further resume takes one more off.
#[cfg(windows)]
pub fn set_suspended(
    pid: u32,
    create_time: ProcessBirthMs,
    suspend: bool,
) -> Result<(), ActionError> {
    use crate::process::{Suspension, suspension};
    if pid == 0 || pid == 4 || pid == unsafe { GetCurrentProcessId() } {
        return Err(ActionError::Refused);
    }
    let BirthTime::Verified(birth) = create_time.birth() else {
        return Err(ActionError::NotFound);
    };
    let handle = open_verified(pid, birth, PROCESS_SUSPEND_RESUME)?;
    if crate::process::frozen(handle.0) {
        return Err(ActionError::Refused);
    }
    // The check before suspending and the polls confirming the new state read
    // the process list one after another: size its buffer once for them.
    let _queries = crate::nt::ProcessQueries::hold();
    let check = |status: windows::Win32::Foundation::NTSTATUS| {
        if status == STATUS_ACCESS_DENIED {
            return Err(ActionError::AccessDenied);
        }
        Ok(status.ok()?)
    };
    if suspend {
        require_suspendable(handle.0)?;
        // An unreadable state suspends anyway: skipping would leave the
        // process running unasked.
        if suspension(pid, birth) == Ok(Some(Suspension::All)) {
            return Ok(());
        }
        check(unsafe { crate::nt::NtSuspendProcess(handle.0) })?;
        // Best effort: the suspension holds either way, only the next
        // refresh might still list the process as running.
        settles(handle.0, pid, birth, true);
        return Ok(());
    }
    check(unsafe { crate::nt::NtResumeProcess(handle.0) })?;
    // Running, partly suspended by its own choice, or gone: resumed. Still
    // fully suspended, or unreadable throughout: not confirmed.
    if settles(handle.0, pid, birth, false) {
        Ok(())
    } else {
        Err(ActionError::StillSuspended)
    }
}

// ---------------------------------------------------------------------------
// macOS process actions.
//
// Same contract as the Windows path above: every operation first verifies
// the pid + birth instance (`InstancePolicy` against `PROC_PIDTBSDINFO`),
// then the essential-process guards run, and only then is a signal or
// setpriority issued. `libc` is already a macOS dependency of this crate.
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn macos_last_errno() -> libc::c_int {
    unsafe { *libc::__error() }
}

#[cfg(target_os = "macos")]
fn macos_clear_errno() {
    unsafe { *libc::__error() = 0 };
}

#[cfg(target_os = "macos")]
fn macos_from_errno(errno: libc::c_int) -> ActionError {
    // ponytail: `ActionError::Os` carries an HRESULT-shaped code on Windows;
    // a raw errno there would be misread as a Win32 code at the host
    // boundary. Map the errnos callers can act on and fail the rest plainly.
    match errno {
        libc::EPERM | libc::EACCES => ActionError::AccessDenied,
        libc::ESRCH => ActionError::NotFound,
        _ => ActionError::Failed,
    }
}

#[cfg(target_os = "macos")]
fn macos_bsd_info(pid: u32) -> Option<libc::proc_bsdinfo> {
    let pid = libc::pid_t::try_from(pid).ok()?;
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size_of::<libc::proc_bsdinfo>() as libc::c_int,
        )
    };
    // Requiring the returned pid to match guards a pid reused mid-call.
    (n == size_of::<libc::proc_bsdinfo>() as libc::c_int && info.pbi_pid == pid as u32).then_some(info)
}

#[cfg(target_os = "macos")]
fn macos_birth_ms(info: &libc::proc_bsdinfo) -> Option<ProcessBirthMs> {
    let sec = i64::try_from(info.pbi_start_tvsec).ok()?;
    let usec = i64::try_from(info.pbi_start_tvusec).ok()?;
    let ms = sec.checked_mul(1000)?.checked_add(usec / 1000)?;
    Some(ProcessBirthMs::from_raw(ms))
}

/// The birth time (Unix ms) of the process instance currently carrying
/// `pid`, from `PROC_PIDTBSDINFO`. This is the macOS counterpart of the
/// `GetProcessTimes` read the Windows verify path uses.
#[cfg(target_os = "macos")]
pub fn process_birth_ms(pid: u32) -> Result<ProcessBirthMs, ActionError> {
    macos_bsd_info(pid)
        .and_then(|info| macos_birth_ms(&info))
        .ok_or(ActionError::NotFound)
}

/// Verifies that `pid` still carries the instance `policy` names and returns
/// its birth time. The macOS counterpart of `open_with_policy`'s
/// `GetProcessTimes` check; there is no handle to hold, so callers must
/// re-verify immediately before acting.
#[cfg(target_os = "macos")]
pub(crate) fn verify_instance(
    pid: u32,
    policy: InstancePolicy,
) -> Result<ProcessBirthMs, ActionError> {
    let actual = process_birth_ms(pid)?;
    if policy.matches(actual) {
        Ok(actual)
    } else {
        Err(ActionError::NotFound)
    }
}

#[cfg(target_os = "macos")]
fn macos_refuse_system_or_self(pid: u32) -> Result<(), ActionError> {
    // pid 0 (kernel_task) and pid 1 (launchd) have no recoverable stall, and
    // acting on Argus itself is refused on Windows too.
    if pid == 0 || pid == 1 || pid == std::process::id() {
        Err(ActionError::Refused)
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn macos_signal(pid: u32, signal: libc::c_int) -> Result<(), ActionError> {
    let rc = unsafe { libc::kill(pid as libc::pid_t, signal) };
    if rc == 0 {
        Ok(())
    } else {
        let errno = macos_last_errno();
        crate::diagnostics::warn(
            "process action signal",
            format!("errno={errno}; pid={pid}; signal={signal}"),
        );
        Err(macos_from_errno(errno))
    }
}

#[cfg(target_os = "macos")]
fn macos_get_nice(pid: u32) -> Result<libc::c_int, ActionError> {
    macos_clear_errno();
    let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, pid as libc::id_t) };
    // -1 is a valid nice value; only an error when errno was set.
    if nice == -1 && macos_last_errno() != 0 {
        Err(macos_from_errno(macos_last_errno()))
    } else {
        Ok(nice)
    }
}

/// Privileged `setpriority` route: asks the Phase A helper (as root) to
/// set `nice` for `pid` and reports whether that succeeded. Installed by
/// the host when the helper answers; unset keeps the direct syscall,
/// which a standard user can only use to lower its own priorities.
#[cfg(target_os = "macos")]
pub type PrivilegeSetpriorityFn = fn(u32, i64) -> bool;

/// The privileged setpriority hook; see [`PrivilegeSetpriorityFn`].
#[cfg(target_os = "macos")]
pub static PRIVILEGE_SETPRIORITY: std::sync::OnceLock<PrivilegeSetpriorityFn> =
    std::sync::OnceLock::new();

/// Installs the privileged setpriority hook. Only the first installation
/// counts.
#[cfg(target_os = "macos")]
pub fn set_privilege_setpriority_hook(f: PrivilegeSetpriorityFn) {
    let _ = PRIVILEGE_SETPRIORITY.set(f);
}

#[cfg(target_os = "macos")]
fn macos_set_nice(pid: u32, nice: libc::c_int) -> Result<(), ActionError> {
    // The helper first: it is the only route that can raise a priority
    // (negative nice) or touch another user's process. A refusal falls
    // through to the direct syscall, whose errno maps as before.
    if let Some(f) = PRIVILEGE_SETPRIORITY.get().copied()
        && f(pid, i64::from(nice))
    {
        return Ok(());
    }
    let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, nice) };
    if rc == 0 {
        Ok(())
    } else {
        let errno = macos_last_errno();
        crate::diagnostics::warn(
            "process action setpriority",
            format!("errno={errno}; pid={pid}; nice={nice}"),
        );
        Err(macos_from_errno(errno))
    }
}

#[cfg(target_os = "macos")]
fn macos_image_name(pid: u32) -> Option<String> {
    let mut buf = vec![0u8; 4096];
    let n = unsafe {
        libc::proc_pidpath(
            pid as libc::pid_t,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
        )
    };
    if n <= 0 {
        return None;
    }
    let bytes = &buf[..(n as usize).min(buf.len())];
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let path = String::from_utf8_lossy(&bytes[..end]);
    Some(path.rsplit('/').next().unwrap_or_default().to_owned())
}

/// Whether the instance at `pid` is one whose stall or end cannot be undone
/// from Argus. macOS has no `IsProcessCritical`; the pid 0/1 floor plus the
/// `essential_image` names are the guard, and a process whose image cannot
/// be read is `CriticalityUnknown`, never permitted (the Windows rule that a
/// failed check never authorizes the operation).
#[cfg(target_os = "macos")]
fn macos_criticality(pid: u32) -> Result<bool, ActionError> {
    if pid == 0 || pid == 1 {
        return Ok(true);
    }
    match macos_image_name(pid) {
        Some(name) => Ok(essential_image(&name)),
        None => Err(ActionError::CriticalityUnknown),
    }
}

/// Direct children of `pid`, from `proc_listchildpids`.
///
/// ponytail: the collector's sysctl roster (`collector::macos::roster`) is
/// private to that module and this layer is not allowed to edit it, so the
/// per-parent libproc listing is used instead of a second full-roster copy.
/// Ceiling: switch to the shared roster if it is ever exposed `pub(crate)`.
#[cfg(target_os = "macos")]
fn macos_children(pid: u32) -> Vec<u32> {
    let mut capacity = 256usize;
    loop {
        let mut buf = vec![0i32; capacity];
        let rc = unsafe {
            libc::proc_listchildpids(
                pid as libc::pid_t,
                buf.as_mut_ptr().cast(),
                (capacity * size_of::<i32>()) as libc::c_int,
            )
        };
        if rc < 0 {
            return Vec::new();
        }
        // libproc reports the filled amount; taking at most `capacity`
        // entries and re-verifying each pid by birth time in the caller
        // keeps the count/bytes readings both safe (padding reads as pid 0).
        let shown = (rc as usize).min(capacity);
        if (rc as usize) < capacity || capacity >= 65_536 {
            return buf[..shown]
                .iter()
                .filter(|&&p| p > 0)
                .map(|&p| p as u32)
                .collect();
        }
        capacity *= 2;
    }
}

/// Terminates the process instance identified by `pid` + `create_time`.
#[cfg(target_os = "macos")]
pub fn terminate(
    pid: u32,
    create_time: ProcessBirthMs,
    allow_critical: bool,
) -> Result<(), ActionError> {
    macos_refuse_system_or_self(pid)?;
    let policy = InstancePolicy::from_birth(create_time)?;
    verify_instance(pid, policy)?;
    permit_termination(macos_criticality(pid), allow_critical)?;
    macos_signal(pid, libc::SIGKILL)
}

/// Ends the given instances and waits up to `wait` for them to be gone;
/// returns how many were ended. Mirrors the Windows path (best-effort
/// priority raise first), with birth re-reads instead of handle waits.
#[cfg(target_os = "macos")]
pub fn end_and_wait(targets: &[(u32, ProcessBirthMs)], wait: Duration) -> usize {
    let mut pending: Vec<(u32, ProcessBirthMs)> = Vec::new();
    for &(pid, create_time) in targets {
        if macos_refuse_system_or_self(pid).is_err() {
            continue;
        }
        let Ok(policy) = InstancePolicy::from_birth(create_time) else {
            continue;
        };
        if verify_instance(pid, policy).is_err()
            || permit_termination(macos_criticality(pid), false).is_err()
        {
            continue;
        }
        // Best effort, as on Windows: ending a starved process finishes
        // faster once it holds the CPU. Needs privilege; failure is ignored.
        let _ = unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, -10) };
        if macos_signal(pid, libc::SIGKILL).is_ok() {
            pending.push((pid, create_time));
        }
    }
    let ended = pending.len();
    let deadline = Instant::now() + wait;
    while !pending.is_empty() && Instant::now() < deadline {
        // Still the same instance when its birth still reads back equal;
        // gone or pid reused both settle the wait.
        pending.retain(|&(pid, create_time)| {
            matches!(process_birth_ms(pid), Ok(actual) if actual == create_time)
        });
        if !pending.is_empty() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    ended
}

/// Sets the priority class of a process instance and returns the class it
/// ended up with, read back through `getpriority`.
#[cfg(target_os = "macos")]
pub fn set_priority(
    pid: u32,
    create_time: ProcessBirthMs,
    priority: Priority,
) -> Result<Priority, ActionError> {
    let policy = InstancePolicy::from_birth(create_time)?;
    verify_instance(pid, policy)?;
    macos_set_nice(pid, priority.nice())?;
    Ok(macos_get_nice(pid).map(Priority::from_nice).unwrap_or(priority))
}

/// ponytail: macOS exposes no per-process I/O priority knob to set (the
/// scheduler-side `proc_policy` QoS classes are a different model with no
/// mapping to the Windows hint levels). Return the structured unsupported
/// error instead of simulating the unchanged hint. Upgrade path: map to
/// `proc_policy` QoS if the model ever grows those classes.
#[cfg(target_os = "macos")]
pub fn set_io_priority(
    pid: u32,
    create_time: ProcessBirthMs,
    priority: IoPriority,
) -> Result<IoPriority, ActionError> {
    let _ = (pid, create_time);
    if !priority.settable() {
        return Err(ActionError::Refused);
    }
    Err(ActionError::UnsupportedPlatform)
}

/// ponytail: no macOS equivalent of the Windows memory priority (page
/// residency trimming hint). Structured unsupported error, never a faked
/// success. Upgrade path: none known short of a new model field.
#[cfg(target_os = "macos")]
pub fn set_memory_priority(
    pid: u32,
    create_time: ProcessBirthMs,
    priority: MemoryPriority,
) -> Result<MemoryPriority, ActionError> {
    let _ = (pid, create_time, priority);
    Err(ActionError::UnsupportedPlatform)
}

/// ponytail: macOS has no EcoQoS/power-throttling equivalent to switch a
/// process into. Return the structured unsupported error; never simulate the
/// efficiency mode the Windows path applies. Upgrade path: `proc_policy`
/// QoS utility class if the model ever wants best-effort throttling.
#[cfg(target_os = "macos")]
pub fn set_efficiency_mode(
    pid: u32,
    create_time: ProcessBirthMs,
    on: bool,
) -> Result<(), ActionError> {
    let _ = (pid, create_time, on);
    Err(ActionError::UnsupportedPlatform)
}

#[cfg(target_os = "macos")]
fn macos_require_suspendable(pid: u32) -> Result<(), ActionError> {
    if macos_criticality(pid)? {
        return Err(ActionError::Critical);
    }
    Ok(())
}

/// Suspends or resumes a process instance with `SIGSTOP`/`SIGCONT`.
///
/// ponytail: signals are process-wide on macOS (no per-thread suspend
/// counts like the Windows path), so suspending twice needs only one
/// resume and there is no `StillSuspended` settle to poll: a delivered
/// `SIGCONT` has resumed the process. The essential-process guards are the
/// same ones the Windows suspend path runs.
#[cfg(target_os = "macos")]
pub fn set_suspended(
    pid: u32,
    create_time: ProcessBirthMs,
    suspend: bool,
) -> Result<(), ActionError> {
    macos_refuse_system_or_self(pid)?;
    let BirthTime::Verified(birth) = create_time.birth() else {
        return Err(ActionError::NotFound);
    };
    verify_instance(pid, InstancePolicy::Verified(birth))?;
    if suspend {
        macos_require_suspendable(pid)?;
        macos_signal(pid, libc::SIGSTOP)
    } else {
        macos_signal(pid, libc::SIGCONT)
    }
}

/// Terminates a process and all of its descendants, deepest first.
/// Descendants are enumerated per parent with `proc_listchildpids`; every
/// target retains its birth time and is verified again by `terminate_one`.
#[cfg(target_os = "macos")]
pub fn terminate_tree_with<E: From<ActionError>>(
    pid: u32,
    create_time: ProcessBirthMs,
    mut terminate_one: impl FnMut(u32, ProcessBirthMs) -> Result<(), E>,
    classify_error: impl Fn(&E) -> (bool, bool),
) -> Result<TreeKillReport, E> {
    if create_time.is_pending() {
        return Err(ActionError::NotFound.into());
    }
    match process_birth_ms(pid) {
        Ok(actual) if actual == create_time => {}
        _ => return Err(ActionError::NotFound.into()),
    }

    fn collect(
        pid: u32,
        birth: ProcessBirthMs,
        visited: &mut HashSet<u32>,
        deepest_first: &mut Vec<(u32, ProcessBirthMs)>,
    ) {
        for child in macos_children(pid) {
            if child == pid || !visited.insert(child) {
                continue;
            }
            let Ok(child_birth) = process_birth_ms(child) else {
                continue;
            };
            // A child must start after its parent; otherwise the parent pid
            // was reused (the Windows lineage rule).
            if birth.is_known() && child_birth.is_known() && birth <= child_birth {
                collect(child, child_birth, visited, deepest_first);
                deepest_first.push((child, child_birth));
            }
        }
    }

    let mut visited = HashSet::from([pid]);
    let mut deepest_first = Vec::new();
    collect(pid, create_time, &mut visited, &mut deepest_first);

    let mut report = TreeKillReport::default();
    for (p, c) in deepest_first {
        match terminate_one(p, c) {
            Ok(()) => report.note_outcome(true, false, false),
            Err(err) => {
                let (criticality_unknown, service_outdated) = classify_error(&err);
                report.note_outcome(false, criticality_unknown, service_outdated);
            }
        }
    }
    terminate_one(pid, create_time)?;
    report.terminated += 1;
    Ok(report)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct TreeKillReport {
    pub terminated: u32,
    pub failed: u32,
    pub criticality_unknown: u32,
    /// A descendant was denied while the privileged service needs an update,
    /// so the UI offers it. The count alone would lose that; a denied root
    /// fails the whole call with the error.
    pub service_outdated: bool,
}

impl TreeKillReport {
    /// Counts how ending one descendant went.
    fn note_outcome(&mut self, ok: bool, criticality_unknown: bool, service_outdated: bool) {
        if ok {
            self.terminated += 1;
        } else {
            self.failed += 1;
            self.criticality_unknown += u32::from(criticality_unknown);
            self.service_outdated |= service_outdated;
        }
    }
}

/// Terminates a process and all of its descendants, deepest first.
/// Enumerates locally while allowing the host to route individual operations
/// through its privileged service. Every target retains its creation time.
#[cfg(windows)]
pub fn terminate_tree_with<E: From<ActionError>>(
    pid: u32,
    create_time: ProcessBirthMs,
    mut terminate_one: impl FnMut(u32, ProcessBirthMs) -> Result<(), E>,
    classify_error: impl Fn(&E) -> (bool, bool),
) -> Result<TreeKillReport, E> {
    if create_time.is_pending() {
        return Err(ActionError::NotFound.into());
    }
    let procs = list_lineage();
    let mut children: HashMap<u32, Vec<(u32, ProcessBirthMs)>> = HashMap::new();
    let created: HashMap<u32, ProcessBirthMs> = procs.iter().map(|&(p, _, c)| (p, c)).collect();
    for &(p, parent, c) in &procs {
        // A child must start after its parent; otherwise the parent PID was reused.
        if let Some(&pc) = created.get(&parent)
            && pc.is_known()
            && c.is_known()
            && pc <= c
            && p != parent
        {
            children.entry(parent).or_default().push((p, c));
        }
    }
    if created.get(&pid) != Some(&create_time) {
        return Err(ActionError::NotFound.into());
    }

    // Post-order: collect descendants, then reverse so leaves go first.
    let mut order = Vec::new();
    let mut stack = vec![(pid, create_time)];
    while let Some((p, c)) = stack.pop() {
        order.push((p, c));
        if let Some(kids) = children.get(&p) {
            stack.extend(kids.iter().copied());
        }
    }
    let root = order.remove(0);

    let mut report = TreeKillReport::default();
    for (p, c) in order.into_iter().rev() {
        match terminate_one(p, c) {
            Ok(()) => report.note_outcome(true, false, false),
            Err(err) => {
                let (criticality_unknown, service_outdated) = classify_error(&err);
                report.note_outcome(false, criticality_unknown, service_outdated);
            }
        }
    }
    terminate_one(root.0, root.1)?;
    report.terminated += 1;
    Ok(report)
}

// ---------------------------------------------------------------------------
// Linux process actions.
//
// Same contract as the macOS path above: every operation first verifies
// the pid + birth instance (`InstancePolicy` against `/proc/<pid>/stat`
// starttime + `btime`, shared with the collector), then the
// essential-process guards run, and only then is a signal or
// setpriority issued. `libc` is a Linux dependency of this crate.
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
impl Priority {
    // ponytail: the same one-nice-per-class band mapping as macOS
    // (negative nice needs CAP_SYS_NICE or root, so AboveNormal and up
    // fail with AccessDenied unprivileged instead of a quiet clamp).
    fn nice(self) -> libc::c_int {
        match self {
            Priority::Idle => 19,
            Priority::BelowNormal => 10,
            Priority::Normal => 0,
            Priority::AboveNormal => -5,
            Priority::High => -10,
            Priority::Realtime => -20,
        }
    }

    fn from_nice(nice: libc::c_int) -> Self {
        if nice <= -16 {
            Priority::Realtime
        } else if nice <= -8 {
            Priority::High
        } else if nice < 0 {
            Priority::AboveNormal
        } else if nice == 0 {
            Priority::Normal
        } else if nice <= 14 {
            Priority::BelowNormal
        } else {
            Priority::Idle
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_last_errno() -> libc::c_int {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn linux_clear_errno() {
    unsafe { *libc::__errno_location() = 0 };
}

#[cfg(target_os = "linux")]
fn linux_from_errno(errno: libc::c_int) -> ActionError {
    // ponytail: same mapping as macOS — `ActionError::Os` carries an
    // HRESULT-shaped code on Windows, so a raw errno there would be
    // misread at the host boundary.
    match errno {
        libc::EPERM | libc::EACCES => ActionError::AccessDenied,
        libc::ESRCH => ActionError::NotFound,
        _ => ActionError::Failed,
    }
}

/// The birth time (Unix ms) of the process instance currently carrying
/// `pid`, from `btime` plus `/proc/<pid>/stat` starttime. This is the
/// Linux counterpart of the `GetProcessTimes` read the Windows verify
/// path uses, and the same computation the collector uses.
#[cfg(target_os = "linux")]
pub fn process_birth_ms(pid: u32) -> Result<ProcessBirthMs, ActionError> {
    crate::collector::linux::birth_ms_of(pid)
        .map(ProcessBirthMs::from_raw)
        .ok_or(ActionError::NotFound)
}

/// Verifies that `pid` still carries the instance `policy` names and
/// returns its birth time. The Linux counterpart of
/// `open_with_policy`'s check; there is no handle to hold, so callers
/// must re-verify immediately before acting.
#[cfg(target_os = "linux")]
pub(crate) fn verify_instance(
    pid: u32,
    policy: InstancePolicy,
) -> Result<ProcessBirthMs, ActionError> {
    let actual = process_birth_ms(pid)?;
    if policy.matches(actual) {
        Ok(actual)
    } else {
        Err(ActionError::NotFound)
    }
}

#[cfg(target_os = "linux")]
fn linux_refuse_system_or_self(pid: u32) -> Result<(), ActionError> {
    // pid 0 does not exist on Linux; pid 1 (systemd) has no
    // recoverable stall, and acting on Argus itself is refused on
    // Windows too.
    if pid == 0 || pid == 1 || pid == std::process::id() {
        Err(ActionError::Refused)
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn linux_signal(pid: u32, signal: libc::c_int) -> Result<(), ActionError> {
    let rc = unsafe { libc::kill(pid as libc::pid_t, signal) };
    if rc == 0 {
        Ok(())
    } else {
        let errno = linux_last_errno();
        crate::diagnostics::warn(
            "process action signal",
            format!("errno={errno}; pid={pid}; signal={signal}"),
        );
        Err(linux_from_errno(errno))
    }
}

#[cfg(target_os = "linux")]
fn linux_get_nice(pid: u32) -> Result<libc::c_int, ActionError> {
    linux_clear_errno();
    let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, pid as libc::id_t) };
    // -1 is a valid nice value; only an error when errno was set.
    if nice == -1 && linux_last_errno() != 0 {
        Err(linux_from_errno(linux_last_errno()))
    } else {
        Ok(nice)
    }
}

#[cfg(target_os = "linux")]
fn linux_set_nice(pid: u32, nice: libc::c_int) -> Result<(), ActionError> {
    // Negative nice needs CAP_SYS_NICE or root; the errno map above
    // reports that as AccessDenied instead of clamping quietly.
    let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, nice) };
    if rc == 0 {
        Ok(())
    } else {
        let errno = linux_last_errno();
        crate::diagnostics::warn(
            "process action setpriority",
            format!("errno={errno}; pid={pid}; nice={nice}"),
        );
        Err(linux_from_errno(errno))
    }
}

#[cfg(target_os = "linux")]
fn linux_image_name(pid: u32) -> Option<String> {
    if let Ok(target) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        let text = target.to_string_lossy();
        let text = text.strip_suffix(" (deleted)").unwrap_or(&text);
        let base = text.rsplit('/').next().unwrap_or_default();
        if !base.is_empty() {
            return Some(base.to_owned());
        }
    }
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    crate::collector::linux::parse_stat(&text)
        .map(|stat| stat.comm)
        .filter(|comm| !comm.is_empty())
}

/// Whether the instance at `pid` is one whose stall or end cannot be
/// undone from Argus. Linux has no `IsProcessCritical`; the pid 0/1
/// floor plus the `essential_image` names are the guard, and a
/// process whose image cannot be read is `CriticalityUnknown`, never
/// permitted (the Windows rule that a failed check never authorizes
/// the operation).
#[cfg(target_os = "linux")]
fn linux_criticality(pid: u32) -> Result<bool, ActionError> {
    if pid == 0 || pid == 1 {
        return Ok(true);
    }
    match linux_image_name(pid) {
        Some(name) => Ok(essential_image(&name)
            || matches!(
                name.to_lowercase().as_str(),
                "systemd" | "systemd-journald" | "init"
            )),
        None => Err(ActionError::CriticalityUnknown),
    }
}

/// Direct children of every pid, from one `/proc` roster pass of
/// `stat` ppids (ppid -> children pids).
///
/// ponytail: the collector's roster is private to that module, so
/// this layer reads the ppids itself (the macOS path does the same
/// with `proc_listchildpids`). Ceiling: share the roster if it is
/// ever exposed `pub(crate)`.
#[cfg(target_os = "linux")]
fn linux_children_map() -> std::collections::HashMap<u32, Vec<u32>> {
    let mut children: std::collections::HashMap<u32, Vec<u32>> = std::collections::HashMap::new();
    let Ok(read) = std::fs::read_dir("/proc") else {
        return children;
    };
    for entry in read.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        if let Some(stat) = crate::collector::linux::parse_stat(&text)
            && stat.ppid != pid
        {
            children.entry(stat.ppid).or_default().push(pid);
        }
    }
    children
}

/// Terminates the process instance identified by `pid` + `create_time`.
#[cfg(target_os = "linux")]
pub fn terminate(
    pid: u32,
    create_time: ProcessBirthMs,
    allow_critical: bool,
) -> Result<(), ActionError> {
    linux_refuse_system_or_self(pid)?;
    let policy = InstancePolicy::from_birth(create_time)?;
    verify_instance(pid, policy)?;
    permit_termination(linux_criticality(pid), allow_critical)?;
    linux_signal(pid, libc::SIGKILL)
}

/// Ends the given instances and waits up to `wait` for them to be
/// gone; returns how many were ended. Mirrors the macOS path
/// (best-effort priority raise first), with birth re-reads instead
/// of handle waits.
#[cfg(target_os = "linux")]
pub fn end_and_wait(targets: &[(u32, ProcessBirthMs)], wait: Duration) -> usize {
    let mut pending: Vec<(u32, ProcessBirthMs)> = Vec::new();
    for &(pid, create_time) in targets {
        if linux_refuse_system_or_self(pid).is_err() {
            continue;
        }
        let Ok(policy) = InstancePolicy::from_birth(create_time) else {
            continue;
        };
        if verify_instance(pid, policy).is_err()
            || permit_termination(linux_criticality(pid), false).is_err()
        {
            continue;
        }
        // Best effort, as on Windows: ending a starved process
        // finishes faster once it holds the CPU. Needs privilege;
        // failure is ignored.
        let _ = unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, -10) };
        if linux_signal(pid, libc::SIGKILL).is_ok() {
            pending.push((pid, create_time));
        }
    }
    let ended = pending.len();
    let deadline = Instant::now() + wait;
    while !pending.is_empty() && Instant::now() < deadline {
        pending.retain(|&(pid, create_time)| {
            matches!(process_birth_ms(pid), Ok(actual) if actual == create_time)
        });
        if !pending.is_empty() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    ended
}

/// Sets the priority class of a process instance and returns the
/// class it ended up with, read back through `getpriority`.
#[cfg(target_os = "linux")]
pub fn set_priority(
    pid: u32,
    create_time: ProcessBirthMs,
    priority: Priority,
) -> Result<Priority, ActionError> {
    let policy = InstancePolicy::from_birth(create_time)?;
    verify_instance(pid, policy)?;
    linux_set_nice(pid, priority.nice())?;
    Ok(linux_get_nice(pid).map(Priority::from_nice).unwrap_or(priority))
}

/// ponytail: Linux `ioprio_set` could carry this, but mapping the
/// Windows hint levels onto idle/best-effort/real-time classes is a
/// model decision this phase does not take. Return the structured
/// unsupported error, as on macOS, instead of simulating the hint.
#[cfg(target_os = "linux")]
pub fn set_io_priority(
    pid: u32,
    create_time: ProcessBirthMs,
    priority: IoPriority,
) -> Result<IoPriority, ActionError> {
    let _ = (pid, create_time);
    if !priority.settable() {
        return Err(ActionError::Refused);
    }
    Err(ActionError::UnsupportedPlatform)
}

/// ponytail: no Linux equivalent of the Windows memory priority
/// (page residency trimming hint). Structured unsupported error,
/// never a faked success.
#[cfg(target_os = "linux")]
pub fn set_memory_priority(
    pid: u32,
    create_time: ProcessBirthMs,
    priority: MemoryPriority,
) -> Result<MemoryPriority, ActionError> {
    let _ = (pid, create_time, priority);
    Err(ActionError::UnsupportedPlatform)
}

/// ponytail: Linux has no EcoQoS/power-throttling equivalent to
/// switch a process into. Return the structured unsupported error;
/// never simulate the efficiency mode the Windows path applies.
#[cfg(target_os = "linux")]
pub fn set_efficiency_mode(
    pid: u32,
    create_time: ProcessBirthMs,
    on: bool,
) -> Result<(), ActionError> {
    let _ = (pid, create_time, on);
    Err(ActionError::UnsupportedPlatform)
}

#[cfg(target_os = "linux")]
fn linux_require_suspendable(pid: u32) -> Result<(), ActionError> {
    if linux_criticality(pid)? {
        return Err(ActionError::Critical);
    }
    Ok(())
}

/// Suspends or resumes a process instance with `SIGSTOP`/`SIGCONT`.
///
/// ponytail: signals are process-wide on Linux (no per-thread
/// suspend counts like the Windows path), so suspending twice needs
/// only one resume, exactly as on macOS.
#[cfg(target_os = "linux")]
pub fn set_suspended(
    pid: u32,
    create_time: ProcessBirthMs,
    suspend: bool,
) -> Result<(), ActionError> {
    linux_refuse_system_or_self(pid)?;
    let BirthTime::Verified(birth) = create_time.birth() else {
        return Err(ActionError::NotFound);
    };
    verify_instance(pid, InstancePolicy::Verified(birth))?;
    if suspend {
        linux_require_suspendable(pid)?;
        linux_signal(pid, libc::SIGSTOP)
    } else {
        linux_signal(pid, libc::SIGCONT)
    }
}

/// Terminates a process and all of its descendants, deepest first.
/// Descendants come from one `/proc` ppid pass; every target retains
/// its birth time and is verified again by `terminate_one`.
#[cfg(target_os = "linux")]
pub fn terminate_tree_with<E: From<ActionError>>(
    pid: u32,
    create_time: ProcessBirthMs,
    mut terminate_one: impl FnMut(u32, ProcessBirthMs) -> Result<(), E>,
    classify_error: impl Fn(&E) -> (bool, bool),
) -> Result<TreeKillReport, E> {
    if create_time.is_pending() {
        return Err(ActionError::NotFound.into());
    }
    match process_birth_ms(pid) {
        Ok(actual) if actual == create_time => {}
        _ => return Err(ActionError::NotFound.into()),
    }
    let children = linux_children_map();

    fn collect(
        pid: u32,
        birth: ProcessBirthMs,
        children: &std::collections::HashMap<u32, Vec<u32>>,
        visited: &mut HashSet<u32>,
        deepest_first: &mut Vec<(u32, ProcessBirthMs)>,
    ) {
        if let Some(kids) = children.get(&pid) {
            for &child in kids {
                if child == pid || !visited.insert(child) {
                    continue;
                }
                let Ok(child_birth) = process_birth_ms(child) else {
                    continue;
                };
                // A child must start after its parent; otherwise the
                // parent pid was reused (the Windows lineage rule).
                if birth.is_known() && child_birth.is_known() && birth <= child_birth {
                    collect(child, child_birth, children, visited, deepest_first);
                    deepest_first.push((child, child_birth));
                }
            }
        }
    }

    let mut visited = HashSet::from([pid]);
    let mut deepest_first = Vec::new();
    collect(pid, create_time, &children, &mut visited, &mut deepest_first);

    let mut report = TreeKillReport::default();
    for (p, c) in deepest_first {
        match terminate_one(p, c) {
            Ok(()) => report.note_outcome(true, false, false),
            Err(err) => {
                let (criticality_unknown, service_outdated) = classify_error(&err);
                report.note_outcome(false, criticality_unknown, service_outdated);
            }
        }
    }
    terminate_one(pid, create_time)?;
    report.terminated += 1;
    Ok(report)
}

#[cfg(all(test, windows))]
mod tests {
    /// Waits up to two seconds for the suspend APCs to reach every thread.
    fn settles(pid: u32, created: crate::identity::UnixBirthMs, want: bool) -> bool {
        use crate::process::{Suspension, suspension};
        let want = if want {
            Suspension::All
        } else {
            Suspension::None
        };
        (0..40).any(|_| {
            let now = suspension(pid, created) == Ok(Some(want));
            if !now {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            now
        })
    }

    /// Ends the child however the test ends: `Child` doesn't on drop, and a
    /// suspended one would never finish on its own.
    struct KillOnDrop(std::process::Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn io_and_memory_priorities_are_set_on_the_instance_and_read_back() {
        use super::{IoPriority, MemoryPriority};
        use std::os::windows::process::CommandExt;
        let child = KillOnDrop(
            std::process::Command::new("ping")
                .args(["-n", "30", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .creation_flags(windows::Win32::System::Threading::CREATE_NO_WINDOW.0)
                .spawn()
                .unwrap(),
        );
        let pid = child.0.id();
        let created = crate::process::list_lineage()
            .into_iter()
            .find(|&(p, ..)| p == pid)
            .unwrap()
            .2;
        let policy = super::InstancePolicy::from_birth(created).unwrap();
        let handle =
            super::open_with_policy(pid, policy, super::PROCESS_QUERY_LIMITED_INFORMATION).unwrap();
        // The child inherits its levels from whatever runs the tests (a CI
        // runner starts it at low I/O priority), so only readability is given.
        assert!(super::io_priority(handle.0).is_some());
        assert!(super::memory_priority(handle.0).is_some());
        for priority in [IoPriority::VeryLow, IoPriority::Low, IoPriority::Normal] {
            assert_eq!(
                super::set_io_priority(pid, created, priority).unwrap(),
                priority
            );
            assert_eq!(super::io_priority(handle.0), Some(priority));
        }
        for priority in [IoPriority::High, IoPriority::Critical] {
            assert!(matches!(
                super::set_io_priority(pid, created, priority),
                Err(super::ActionError::Refused)
            ));
        }
        for priority in [
            MemoryPriority::VeryLow,
            MemoryPriority::Low,
            MemoryPriority::Medium,
            MemoryPriority::BelowNormal,
            MemoryPriority::Normal,
        ] {
            assert_eq!(
                super::set_memory_priority(pid, created, priority).unwrap(),
                priority
            );
            assert_eq!(super::memory_priority(handle.0), Some(priority));
        }
        // Another instance under the same PID is never touched.
        let wrong = ProcessBirthMs::from_raw(created.raw() + 1);
        assert!(matches!(
            super::set_io_priority(pid, wrong, IoPriority::Low),
            Err(super::ActionError::NotFound)
        ));
        assert!(matches!(
            super::set_memory_priority(pid, wrong, MemoryPriority::Low),
            Err(super::ActionError::NotFound)
        ));
    }

    #[test]
    fn a_resume_undoes_one_suspend_and_keeps_the_programs_own() {
        use std::os::windows::process::CommandExt;
        let child = KillOnDrop(
            std::process::Command::new("ping")
                .args(["-n", "30", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .creation_flags(windows::Win32::System::Threading::CREATE_NO_WINDOW.0)
                .spawn()
                .unwrap(),
        );
        let pid = child.0.id();
        let created = crate::process::list_lineage()
            .into_iter()
            .find(|&(p, ..)| p == pid)
            .unwrap()
            .2;
        let birth = UnixBirthMs::try_from(created).unwrap();
        for stale in [
            ProcessBirthMs::KERNEL_BOOT,
            ProcessBirthMs::PENDING,
            ProcessBirthMs::from_raw(created.raw() + 1),
        ] {
            assert!(matches!(
                super::set_suspended(pid, stale, true),
                Err(super::ActionError::NotFound)
            ));
        }
        // A running process is not frozen, and a suspended one only suspended.
        let handle = super::open_verified(pid, birth, super::PROCESS_SUSPEND_RESUME).unwrap();
        assert!(!crate::process::frozen(handle.0));
        super::set_suspended(pid, created, true).unwrap();
        // The call returns once the threads show it.
        assert_eq!(
            crate::process::suspension(pid, birth).unwrap(),
            Some(crate::process::Suspension::All)
        );
        assert!(!crate::process::frozen(handle.0));
        // Suspending an already suspended process leaves its count alone, so
        // one resume undoes both calls.
        super::set_suspended(pid, created, true).unwrap();
        super::set_suspended(pid, created, false).unwrap();
        assert!(settles(pid, birth, false));

        // Another tool's extra suspend survives one resume, and the next one clears it.
        super::set_suspended(pid, created, true).unwrap();
        assert!(unsafe { crate::nt::NtSuspendProcess(handle.0) }.is_ok());
        assert!(matches!(
            super::set_suspended(pid, created, false),
            Err(super::ActionError::StillSuspended)
        ));
        super::set_suspended(pid, created, false).unwrap();
        assert!(settles(pid, birth, false));

        // A thread the program suspended itself stays suspended after a
        // suspend and resume, while the rest run again.
        let mut buf = crate::util::AlignedBuf::with_capacity(512 * 1024);
        crate::nt::query_system_information(
            windows::Wdk::System::SystemInformation::SystemProcessInformation,
            &mut buf,
        )
        .unwrap();
        let threads: Vec<u32> = crate::nt::ProcessIter::new(&buf)
            .find(|e| e.info.unique_process_id.0 as usize as u32 == pid)
            .map(|e| {
                e.threads
                    .iter()
                    .map(|t| t.unique_thread.0 as usize as u32)
                    .collect()
            })
            .unwrap();
        if threads.len() < 2 {
            return; // Nothing would be left running to tell the cases apart.
        }
        use windows::Win32::System::Threading::{OpenThread, SuspendThread, THREAD_SUSPEND_RESUME};
        let own = super::OwnedHandle(
            unsafe { OpenThread(THREAD_SUSPEND_RESUME, false, threads[0]) }.unwrap(),
        );
        assert_ne!(unsafe { SuspendThread(own.0) }, u32::MAX);
        super::set_suspended(pid, created, true).unwrap();
        super::set_suspended(pid, created, false).unwrap();
        assert_eq!(
            crate::process::suspension(pid, birth).unwrap(),
            Some(crate::process::Suspension::Partial)
        );
    }

    #[test]
    fn the_desktop_window_manager_and_argus_service_are_essential() {
        for name in [
            "dwm.exe",
            "DWM.EXE",
            "argus-service.exe",
            "argus-service-123-456.exe",
        ] {
            assert!(super::essential_image(name), "{name}");
        }
        for name in [
            "explorer.exe",
            "argus.exe",
            "argus-service.txt",
            "notdwm.exe",
        ] {
            assert!(!super::essential_image(name), "{name}");
        }
        use windows::Win32::System::Threading::GetCurrentProcess;
        let own = super::image_name(unsafe { GetCurrentProcess() }).unwrap();
        assert!(own.to_lowercase().ends_with(".exe") && !own.contains('\\'));
    }

    #[test]
    fn suspension_requires_a_successful_critical_process_query() {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Threading::GetCurrentProcess;
        assert!(super::require_suspendable(HANDLE::default()).is_err());
        assert!(super::require_suspendable(unsafe { GetCurrentProcess() }).is_ok());
    }

    #[test]
    fn unresolved_identity_never_uses_the_legacy_pid_only_action_path() {
        assert!(matches!(
            super::InstancePolicy::from_birth(ProcessBirthMs::PENDING),
            Err(super::ActionError::NotFound)
        ));
        assert!(matches!(
            super::open_with_policy(
                std::process::id(),
                super::InstancePolicy::KernelBoot,
                super::PROCESS_QUERY_LIMITED_INFORMATION
            ),
            Err(super::ActionError::NotFound)
        ));
        let other_pid = std::process::id().max(5).wrapping_add(1);
        for birth in [ProcessBirthMs::PENDING, ProcessBirthMs::KERNEL_BOOT] {
            assert!(matches!(
                super::set_suspended(other_pid, birth, true),
                Err(super::ActionError::NotFound)
            ));
            assert!(matches!(
                crate::app_windows::control(
                    std::process::id(),
                    birth,
                    None,
                    crate::app_windows::WindowAction::Minimize
                ),
                Err(super::ActionError::NotFound)
            ));
            assert!(matches!(
                crate::debugger::attach(std::process::id(), birth),
                Err(super::ActionError::NotFound)
            ));
        }
    }

    #[test]
    fn settles_short_circuits_immediately_when_target_exits() {
        use std::os::windows::{io::AsRawHandle, process::CommandExt};
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "exit 0"])
            .stdout(std::process::Stdio::null())
            .creation_flags(windows::Win32::System::Threading::CREATE_NO_WINDOW.0)
            .spawn()
            .unwrap();
        let pid = child.id();
        let handle = HANDLE(child.as_raw_handle());
        let (mut created, mut exited, mut kernel, mut user) = Default::default();
        unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) }
            .unwrap();
        let birth =
            UnixBirthMs::try_from(NtBirthTicks(filetime_ticks(created)).to_birth_ms()).unwrap();
        let _ = child.wait();
        let started = Instant::now();
        assert!(super::settles(handle, pid, birth, false));
        assert!(started.elapsed() < Duration::from_millis(100));
    }
    use super::*;

    #[test]
    fn criticality_unknown_never_authorizes_an_operation_even_when_forced() {
        for allow in [false, true] {
            let mut called = false;
            let result = permit_termination(Err(ActionError::CriticalityUnknown), allow)
                .map(|()| called = true);
            assert!(matches!(result, Err(ActionError::CriticalityUnknown)));
            assert!(!called);
            assert!(permit_termination(Ok(false), allow).is_ok());
        }
        assert!(matches!(
            permit_termination(Ok(true), false),
            Err(ActionError::Critical)
        ));
        assert!(permit_termination(Ok(true), true).is_ok());
        let mut report = TreeKillReport::default();
        report.note_outcome(false, true, false);
        assert_eq!((report.failed, report.criticality_unknown), (1, 1));
    }

    #[test]
    fn criticality_uses_limited_query_on_the_owned_dacl_fixture() {
        use std::ffi::c_void;
        use std::os::windows::{io::AsRawHandle, process::CommandExt};
        use std::process::{Command, Stdio};
        type Handle = *mut c_void;
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                s: *const u16,
                revision: u32,
                sd: *mut Handle,
                len: *mut u32,
            ) -> i32;
            fn SetKernelObjectSecurity(h: Handle, info: u32, sd: Handle) -> i32;
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn LocalFree(h: Handle) -> Handle;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "actions::tests::criticality_child", "--ignored"])
            .creation_flags(0x08000000)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let sddl: Vec<u16> = "D:P(D;;0x0400;;;WD)(A;;0x00121001;;;WD)"
            .encode_utf16()
            .chain([0])
            .collect();
        let mut sd = std::ptr::null_mut();
        unsafe {
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut sd,
                    std::ptr::null_mut()
                ),
                0
            );
            let result = SetKernelObjectSecurity(child.as_raw_handle(), 4, sd);
            LocalFree(sd);
            assert_ne!(result, 0);
        }
        let (mut child_created, mut exited, mut kernel, mut user) = Default::default();
        unsafe {
            GetProcessTimes(
                HANDLE(child.as_raw_handle()),
                &mut child_created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        }
        .unwrap();
        let child_birth =
            UnixBirthMs::try_from(NtBirthTicks(filetime_ticks(child_created)).to_birth_ms())
                .unwrap();
        // CI may enable SeDebugPrivilege on the process token. Limit only this
        // thread's access checks so parallel tests keep their original rights.
        use windows::Win32::Security::{
            CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, ImpersonateLoggedOnUser, RevertToSelf,
            TOKEN_DUPLICATE, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = windows::Win32::Foundation::HANDLE::default();
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &mut token,
            )
        }
        .unwrap();
        let token = OwnedHandle(token);
        let mut restricted = windows::Win32::Foundation::HANDLE::default();
        unsafe {
            CreateRestrictedToken(
                token.0,
                DISABLE_MAX_PRIVILEGE,
                None,
                None,
                None,
                &mut restricted,
            )
        }
        .unwrap();
        let restricted = OwnedHandle(restricted);
        struct Revert;
        impl Drop for Revert {
            fn drop(&mut self) {
                if unsafe { RevertToSelf() }.is_err() {
                    std::process::abort();
                }
            }
        }
        unsafe { ImpersonateLoggedOnUser(restricted.0) }.unwrap();
        let revert = Revert;
        let full = unsafe {
            OpenProcess(
                windows::Win32::System::Threading::PROCESS_QUERY_INFORMATION,
                false,
                child.id(),
            )
        };
        if let Ok(handle) = full {
            drop(OwnedHandle(handle));
            panic!("fixture must deny full query");
        }
        let handle = open_verified(child.id(), child_birth, PROCESS_TERMINATE).unwrap();
        assert!(matches!(criticality(&handle), Ok(false)));
        assert!(permit_termination(criticality(&handle), false).is_ok());
        drop(handle);
        drop(revert);
        // No termination request is issued. EOF lets only this helper exit itself.
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    }

    #[test]
    #[ignore = "owned subprocess fixture, called by the parent regression"]
    fn criticality_child() {
        use std::io::Read;
        let mut byte = [0u8];
        let _ = std::io::stdin().read(&mut byte);
    }

    #[test]
    fn errors_keep_their_wire_form() {
        // The UI (`actions.<action>.error.<kind>`) and the service protocol read these tags.
        let json = |e: ActionError| serde_json::to_string(&e).unwrap();
        assert_eq!(
            json(ActionError::AccessDenied),
            r#"{"kind":"accessDenied"}"#
        );
        assert_eq!(json(ActionError::NotFound), r#"{"kind":"notFound"}"#);
        assert_eq!(json(ActionError::Critical), r#"{"kind":"critical"}"#);
        assert_eq!(
            json(ActionError::CriticalityUnknown),
            r#"{"kind":"criticalityUnknown"}"#
        );
        assert_eq!(json(ActionError::Refused), r#"{"kind":"refused"}"#);
        assert_eq!(
            json(ActionError::StillSuspended),
            r#"{"kind":"stillSuspended"}"#
        );
        assert_eq!(json(ActionError::Ipv4Only), r#"{"kind":"ipv4Only"}"#);
        assert_eq!(
            json(ActionError::Os { code: 0x8007_0020 }),
            r#"{"kind":"os","message":{"code":2147942432}}"#
        );
        assert_eq!(
            json(ActionError::Shell { code: 0x7C }),
            r#"{"kind":"shell","message":{"code":124}}"#
        );
        assert_eq!(json(ActionError::Failed), r#"{"kind":"failed"}"#);
        assert!(matches!(
            serde_json::from_str(r#"{"kind":"stillSuspended"}"#),
            Ok(ActionError::StillSuspended)
        ));
    }

    #[test]
    fn a_tree_report_keeps_whether_updating_the_service_would_help() {
        let mut report = TreeKillReport::default();
        report.note_outcome(true, false, false);
        report.note_outcome(false, false, false);
        report.note_outcome(false, true, false);
        // Gone or denied for good: an update would not help.
        assert!(!report.service_outdated);
        report.note_outcome(false, false, true);
        report.note_outcome(true, false, false);
        assert_eq!(
            (report.terminated, report.failed, report.criticality_unknown),
            (2, 3, 1)
        );
        assert!(report.service_outdated);
        // As the UI and the service protocol read it.
        assert_eq!(
            serde_json::to_string(&report).unwrap(),
            r#"{"terminated":2,"failed":3,"criticalityUnknown":1,"serviceOutdated":true}"#
        );
    }
}
