//! On-demand file-handle scanning. Run only in a disposable helper process:
//! querying or closing a foreign file handle can block inside a filesystem.

use serde::{Deserialize, Serialize};

use crate::error::ActionError;
use crate::identity::ProcessBirthMs;

pub const MAX_LOCKERS: usize = 128;
pub const MAX_PATH_BYTES: usize = 8192;
pub const MAX_HANDLES: usize = 200_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Cursor {
    pub pid: u32,
    pub handle: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandleLocker {
    pub pid: u32,
    pub create_time: ProcessBirthMs,
    pub name: String,
    pub path: String,
    pub count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PathValidationError {
    TooManyPaths,
    LocalPathsOnly,
}

pub use crate::error::HandleScanIssue;

impl From<PathValidationError> for HandleScanIssue {
    fn from(error: PathValidationError) -> Self {
        match error {
            PathValidationError::TooManyPaths => Self::TooManyPaths,
            PathValidationError::LocalPathsOnly => Self::LocalPathsOnly,
        }
    }
}

impl From<PathValidationError> for ActionError {
    fn from(error: PathValidationError) -> Self {
        Self::HandleScan(error.into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum HandleFailure {
    AccessDenied,
    TargetGone,
    Failed,
    Busy,
    NoHelper,
    StartFailed {
        code: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    TimeLimit,
    HelperExited,
    Unavailable,
    Action {
        error: ActionError,
    },
    ServiceIncomplete {
        service: Box<HandleFailure>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local: Option<Box<HandleFailure>>,
    },
    ServiceIncompleteLocal {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local: Option<Box<HandleFailure>>,
    },
    BothIncomplete {
        error: Box<HandleFailure>,
    },
    ServiceOutdated {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local: Option<Box<HandleFailure>>,
    },
    ServiceUnavailable {
        code: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local: Option<Box<HandleFailure>>,
    },
    Text {
        message: String,
    },
}

fn deserialize_optional_handle_failure<'de, D>(
    deserializer: D,
) -> Result<Option<HandleFailure>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum WireFailure {
        Text(String),
        Structured(HandleFailure),
    }
    Ok(
        Option::<WireFailure>::deserialize(deserializer)?.map(|wire| match wire {
            WireFailure::Text(message) => HandleFailure::Text { message },
            WireFailure::Structured(failure) => failure,
        }),
    )
}

impl HandleFailure {
    pub fn involves_service(&self) -> bool {
        matches!(
            self,
            Self::ServiceIncomplete { .. }
                | Self::ServiceIncompleteLocal { .. }
                | Self::BothIncomplete { .. }
                | Self::ServiceOutdated { .. }
                | Self::ServiceUnavailable { .. }
        )
    }

    pub fn from_action_error(error: ActionError) -> Self {
        match error {
            ActionError::AccessDenied => Self::AccessDenied,
            ActionError::NotFound => Self::TargetGone,
            other @ (ActionError::HandleScan(_) | ActionError::Os { .. }) => {
                Self::Action { error: other }
            }
            _ => Self::Failed,
        }
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HandleSummary {
    pub available: bool,
    pub via_service: bool,
    pub elevated: bool,
    pub checked: usize,
    pub denied_processes: usize,
    pub skipped: usize,
    pub timeouts: usize,
    pub truncated: bool,
    #[serde(default, deserialize_with = "deserialize_optional_handle_failure")]
    pub error: Option<HandleFailure>,
}

impl HandleSummary {
    pub fn incomplete(&self) -> bool {
        !self.available
            || self.denied_processes > 0
            || self.skipped > 0
            || self.timeouts > 0
            || self.truncated
            || self.error.is_some()
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandleReport {
    pub lockers: Vec<HandleLocker>,
    pub summary: HandleSummary,
}

/// A cursor is emitted before any potentially blocking foreign-handle call,
/// including DuplicateHandle/GetFileType and the final CloseHandle, and before
/// each process is opened and its handles listed (with `handle: u64::MAX`,
/// so a stall there skips the process). The host watchdog can retain hits and
/// resume strictly after an interrupted cursor.
#[derive(Debug, Serialize, Deserialize)]
pub enum ScanEvent {
    Ready,
    Progress {
        cursor: Cursor,
        checked: usize,
        denied: usize,
        skipped: usize,
    },
    Found(HandleLocker),
    Done(HandleSummary),
    Error(ActionError),
}

#[cfg(windows)]
mod native {
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::time::{Duration, Instant};

    use windows::Wdk::Foundation::{NtQueryObject, OBJECT_ATTRIBUTES, OBJECT_INFORMATION_CLASS};
    use windows::Wdk::Storage::FileSystem::{
        FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
    };
    use windows::Wdk::System::SystemInformation::SystemProcessInformation;
    use windows::Win32::Foundation::{
        DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, OBJECT_ATTRIBUTE_FLAGS, UNICODE_STRING,
    };
    use windows::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ID_INFO,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
        FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType,
        OPEN_EXISTING, QueryDosDeviceW, SYNCHRONIZE,
    };
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, PROCESS_ACCESS_RIGHTS, PROCESS_DUP_HANDLE,
        PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::core::{PCWSTR, PWSTR};

    use super::{
        Cursor, HandleLocker, HandleScanIssue, HandleSummary, MAX_HANDLES, MAX_LOCKERS,
        MAX_PATH_BYTES, PathValidationError, ScanEvent,
    };
    use crate::error::ActionError;
    use crate::identity::NtBirthTicks;
    use crate::nt::{self, ProcessIter, UnicodeString};
    use crate::paths::PathResolver;
    use crate::util::{AlignedBuf, OwnedHandle, filetime_ticks, from_wide, wide};

    pub fn validate_paths(paths: &[String]) -> Result<(), PathValidationError> {
        if paths.is_empty()
            || paths.len() > 32
            || paths.iter().map(String::len).sum::<usize>() > MAX_PATH_BYTES
        {
            return Err(PathValidationError::TooManyPaths);
        }
        for path in paths {
            let path = path.strip_prefix(r"\\?\").unwrap_or(path);
            let b = path.as_bytes();
            if b.len() < 3
                || !b[0].is_ascii_alphabetic()
                || b[1] != b':'
                || !matches!(b[2], b'\\' | b'/')
                || path.chars().any(char::is_control)
                || path[3..].contains([':', '"', '<', '>', '|', '?', '*'])
                || path[3..].split(['\\', '/']).any(|p| p == "." || p == "..")
            {
                return Err(PathValidationError::LocalPathsOnly);
            }
        }
        Ok(())
    }

    fn nt_error(status: i32) -> ActionError {
        match status as u32 {
            0xc000_0022 => ActionError::AccessDenied,
            0xc000_000f | 0xc000_0034 | 0xc000_003a => ActionError::NotFound,
            0xc000_050b => ActionError::HandleScan(HandleScanIssue::ReparsePoint),
            code => ActionError::HandleScan(HandleScanIssue::NtStatus(code)),
        }
    }

    /// Maps only local disk DOS devices. NtCreateFile's OBJ_DONT_REPARSE then
    /// prevents a junction from turning a SYSTEM query into an SMB connection.
    fn open_target(path: &str) -> Result<OwnedHandle, ActionError> {
        let path = path
            .strip_prefix(r"\\?\")
            .unwrap_or(path)
            .replace('/', "\\");
        let mut device = [0u16; 1024];
        let drive = wide(&path[..2]);
        if unsafe { QueryDosDeviceW(PCWSTR(drive.as_ptr()), Some(&mut device)) } == 0 {
            return Err(windows::core::Error::from_thread().into());
        }
        let device = from_wide(&device);
        if !device
            .strip_prefix(r"\Device\HarddiskVolume")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        {
            return Err(ActionError::HandleScan(HandleScanIssue::LocalDisksOnly));
        }
        let mut name = wide(&format!("{device}{}", &path[2..]));
        let mut unicode = UNICODE_STRING {
            Length: ((name.len() - 1) * 2) as u16,
            MaximumLength: (name.len() * 2) as u16,
            Buffer: PWSTR(name.as_mut_ptr()),
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            ObjectName: &mut unicode,
            Attributes: OBJECT_ATTRIBUTE_FLAGS(0x40 | 0x1000),
            ..Default::default()
        };
        let mut handle = HANDLE::default();
        let mut io = IO_STATUS_BLOCK::default();
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                &attributes,
                &mut io,
                None,
                Default::default(),
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_OPEN,
                FILE_OPEN_FOR_BACKUP_INTENT | FILE_SYNCHRONOUS_IO_NONALERT,
                None,
                0,
            )
        };
        if status.0 < 0 {
            return Err(nt_error(status.0));
        }
        Ok(OwnedHandle(handle))
    }

    fn object_text(handle: HANDLE, class: i32) -> Option<String> {
        let mut buffer = AlignedBuf::with_capacity(1024);
        for _ in 0..3 {
            let mut needed = 0;
            let status = unsafe {
                NtQueryObject(
                    Some(handle),
                    OBJECT_INFORMATION_CLASS(class),
                    Some(buffer.as_mut_ptr()),
                    buffer.len() as u32,
                    Some(&mut needed),
                )
            };
            if matches!(
                status.0,
                nt::STATUS_INFO_LENGTH_MISMATCH
                    | nt::STATUS_BUFFER_TOO_SMALL
                    | nt::STATUS_BUFFER_OVERFLOW
            ) {
                if needed as usize <= buffer.len() || needed > 128 * 1024 {
                    return None;
                }
                buffer.grow_to(needed as usize);
                continue;
            }
            if status.0 < 0 {
                return None;
            }
            let text = unsafe { *(buffer.as_ptr().cast::<UnicodeString>()) };
            if text.length == 0 {
                return Some(String::new());
            }
            let start = text.buffer as usize;
            let base = buffer.as_ptr() as usize;
            if !text.length.is_multiple_of(2)
                || !start.is_multiple_of(2)
                || start < base
                || start.checked_add(text.length as usize)? > base + buffer.len()
            {
                return None;
            }
            return Some(unsafe { text.to_string_lossy() });
        }
        None
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FileIdentity {
        Wide(u64, [u8; 16]),
        Legacy(u32, u64),
    }

    fn file_identity(handle: HANDLE) -> Option<FileIdentity> {
        let mut id = FILE_ID_INFO::default();
        if unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                (&mut id as *mut FILE_ID_INFO).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        }
        .is_ok()
            && id.FileId.Identifier != [0; 16]
        {
            return Some(FileIdentity::Wide(
                id.VolumeSerialNumber,
                id.FileId.Identifier,
            ));
        }
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(handle, &mut info) }.ok()?;
        let id = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        (id != 0).then_some(FileIdentity::Legacy(info.dwVolumeSerialNumber, id))
    }

    fn eq_path(a: &str, b: &str) -> bool {
        let a: Vec<_> = a.encode_utf16().collect();
        let b: Vec<_> = b.encode_utf16().collect();
        (unsafe { CompareStringOrdinal(&a, &b, true) }) == CSTR_EQUAL
    }

    pub(super) fn beneath(name: &str, directory: &str) -> bool {
        let name: Vec<_> = name.encode_utf16().collect();
        let directory: Vec<_> = directory.encode_utf16().collect();
        let Some(prefix) = name.get(..directory.len()) else {
            return false;
        };
        (unsafe { CompareStringOrdinal(prefix, &directory, true) }) == CSTR_EQUAL
            && (name.len() == directory.len() || name.get(directory.len()) == Some(&(b'\\' as u16)))
    }

    struct Target {
        _handle: OwnedHandle,
        name: String,
        volume: String,
        directory: bool,
        identity: Option<FileIdentity>,
    }

    fn targets(paths: &[String]) -> Result<Vec<Target>, ActionError> {
        validate_paths(paths)?;
        paths
            .iter()
            .map(|path| {
                let handle = open_target(path)?;
                let name = object_text(handle.0, 1)
                    .ok_or(ActionError::HandleScan(HandleScanIssue::UnresolvedName))?;
                let mut info = BY_HANDLE_FILE_INFORMATION::default();
                unsafe { GetFileInformationByHandle(handle.0, &mut info) }?;
                let identity = file_identity(handle.0);
                let volume = name.split('\\').take(3).collect::<Vec<_>>().join("\\");
                Ok(Target {
                    _handle: handle,
                    name: name.trim_end_matches('\\').into(),
                    volume,
                    directory: info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0,
                    identity,
                })
            })
            .collect()
    }

    struct Instance {
        created: NtBirthTicks,
        name: String,
        handles: usize,
    }

    /// Where the scan finds each process's file handles.
    enum Listing {
        /// The system-wide handle table, grouped by process in handle order.
        Table(BTreeMap<u32, Vec<usize>>),
        /// The system-wide table is too large to read at once (a process leaking
        /// millions of handles has made it hundreds of MB), so each process's own
        /// table is read once the process is open. Processes that cannot be
        /// opened are skipped without reading anything.
        PerProcess { file_type: u32, buffer: AlignedBuf },
    }

    /// Bounds one process's table in `Listing::PerProcess`, inside the helper's
    /// 256 MB job limit. A process with more handles (about 3 million) is left
    /// out and the result marked truncated.
    const MAX_PROCESS_TABLE_BYTES: usize = 128 * 1024 * 1024;

    /// `anchor` is a File handle of this process; its type index is the one
    /// file handles have.
    fn listing(me: u32, anchor: HANDLE, after: Option<Cursor>) -> Result<Listing, ActionError> {
        let mut table = AlignedBuf::with_capacity(1024 * 1024);
        let returned = match nt::query_system_information(
            nt::SYSTEM_EXTENDED_HANDLE_INFORMATION,
            &mut table,
        ) {
            Ok(returned) => returned,
            Err(status) if status.0 == nt::STATUS_INFO_LENGTH_MISMATCH => {
                drop(table);
                let mut buffer = AlignedBuf::with_capacity(64 * 1024);
                let own = nt::process_handles(
                    unsafe { GetCurrentProcess() },
                    0,
                    MAX_PROCESS_TABLE_BYTES,
                    &mut buffer,
                )
                .map_err(|s| nt_error(s.0))?;
                let file_type = own
                    .iter()
                    .find(|e| e.handle == anchor.0 as usize)
                    .map(|e| e.object_type)
                    .ok_or(ActionError::HandleScan(HandleScanIssue::UnknownFileType))?;
                return Ok(Listing::PerProcess { file_type, buffer });
            }
            Err(status) => return Err(nt_error(status.0)),
        };
        let entries = nt::handle_entries(&table, returned)
            .ok_or(ActionError::HandleScan(HandleScanIssue::UnknownTable))?;
        let file_type = entries
            .iter()
            .find(|e| e.pid == me as usize && e.handle == anchor.0 as usize)
            .map(|e| e.object_type)
            .ok_or(ActionError::HandleScan(HandleScanIssue::UnknownFileType))?;
        let mut processes: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for e in entries {
            if e.object_type == file_type
                && e.pid <= u32::MAX as usize
                && e.pid != me as usize
                && after.is_none_or(|after| {
                    Cursor {
                        pid: e.pid as u32,
                        handle: e.handle as u64,
                    } > after
                })
            {
                processes.entry(e.pid as u32).or_default().push(e.handle);
            }
        }
        for handles in processes.values_mut() {
            handles.sort_unstable();
        }
        Ok(Listing::Table(processes))
    }

    /// Opens `pid` if it is still the instance created at `created` (FILETIME ticks).
    fn open_instance(
        pid: u32,
        created: NtBirthTicks,
        access: PROCESS_ACCESS_RIGHTS,
    ) -> Option<OwnedHandle> {
        let process = OwnedHandle(unsafe { OpenProcess(access, false, pid) }.ok()?);
        let (mut c, mut e, mut k, mut u) = Default::default();
        (unsafe { GetProcessTimes(process.0, &mut c, &mut e, &mut k, &mut u) }.is_ok()
            && NtBirthTicks(filetime_ticks(c)) == created)
            .then_some(process)
    }

    pub fn scan(
        paths: &[String],
        after: Option<Cursor>,
        mut emit: impl FnMut(ScanEvent) -> bool,
    ) -> Result<(), ActionError> {
        let start = Instant::now();
        let targets = targets(paths)?;
        let me = std::process::id();
        // NUL is a File object too, and exists even when a target is a directory.
        let anchor = OwnedHandle(unsafe {
            CreateFileW(
                PCWSTR(wide("NUL").as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                Default::default(),
                None,
            )
        }?);
        let mut processes = AlignedBuf::with_capacity(1024 * 1024);
        nt::query_system_information(SystemProcessInformation, &mut processes)
            .map_err(|s| nt_error(s.0))?;
        let instances: HashMap<u32, Instance> = ProcessIter::new(&processes)
            .map(|p| {
                (
                    p.info.unique_process_id.0 as usize as u32,
                    Instance {
                        created: NtBirthTicks(p.info.create_time),
                        name: unsafe { p.info.image_name.to_string_lossy() },
                        handles: p.info.handle_count as usize,
                    },
                )
            })
            .collect();
        drop(processes);
        let mut listing = listing(me, anchor.0, after)?;
        let (pids, access): (Vec<u32>, _) = match &listing {
            Listing::Table(processes) => (
                processes.keys().copied().collect(),
                PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
            ),
            Listing::PerProcess { .. } => {
                let mut pids: Vec<u32> = instances
                    .keys()
                    .copied()
                    .filter(|&pid| {
                        pid != 0
                            && pid != me
                            && after.is_none_or(|after| whole_process(pid) > after)
                    })
                    .collect();
                pids.sort_unstable();
                (pids, PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION)
            }
        };
        let mut summary = HandleSummary {
            available: true,
            elevated: crate::privilege::is_elevated(),
            ..Default::default()
        };
        let resolver = PathResolver::new();
        let mut hit_pids = HashSet::new();
        let over_budget = |summary: &HandleSummary| {
            start.elapsed() > Duration::from_secs(12)
                || summary.checked + summary.skipped >= MAX_HANDLES
        };
        'processes: for pid in pids {
            if over_budget(&summary) {
                summary.truncated = true;
                break;
            }
            let Some(instance) = instances.get(&pid) else {
                continue;
            };
            // Reading a table with millions of entries takes a while: report
            // progress first, and should it stall, a restart skips the process.
            if !emit(ScanEvent::Progress {
                cursor: whole_process(pid),
                checked: summary.checked,
                denied: summary.denied_processes,
                skipped: summary.skipped,
            }) {
                return Ok(());
            }
            let Some(process) = open_instance(pid, instance.created, access) else {
                summary.denied_processes += 1;
                continue;
            };
            let handles = match &mut listing {
                Listing::Table(processes) => processes.remove(&pid).unwrap_or_default(),
                Listing::PerProcess { file_type, buffer } => {
                    match nt::process_handles(
                        process.0,
                        instance.handles,
                        MAX_PROCESS_TABLE_BYTES,
                        buffer,
                    ) {
                        Ok(entries) => {
                            let mut handles: Vec<usize> = entries
                                .iter()
                                .filter(|e| {
                                    e.object_type == *file_type
                                        && after.is_none_or(|after| {
                                            Cursor {
                                                pid,
                                                handle: e.handle as u64,
                                            } > after
                                        })
                                })
                                .map(|e| e.handle)
                                .collect();
                            handles.sort_unstable();
                            handles
                        }
                        Err(status) if status.0 == nt::STATUS_INFO_LENGTH_MISMATCH => {
                            summary.truncated = true;
                            continue;
                        }
                        Err(_) => {
                            summary.denied_processes += 1;
                            continue;
                        }
                    }
                }
            };
            for handle in handles {
                if over_budget(&summary) {
                    summary.truncated = true;
                    break 'processes;
                }
                if !emit(ScanEvent::Progress {
                    cursor: Cursor {
                        pid,
                        handle: handle as u64,
                    },
                    checked: summary.checked,
                    denied: summary.denied_processes,
                    skipped: summary.skipped,
                }) {
                    return Ok(());
                }
                let mut duplicate = HANDLE::default();
                if unsafe {
                    DuplicateHandle(
                        process.0,
                        HANDLE(handle as *mut _),
                        GetCurrentProcess(),
                        &mut duplicate,
                        0,
                        false,
                        DUPLICATE_SAME_ACCESS,
                    )
                }
                .is_err()
                {
                    summary.skipped += 1;
                    continue;
                }
                let duplicate = OwnedHandle(duplicate);
                // A handle can be reused after enumeration. Recheck its type before any
                // file query, and avoid pipes/devices whose name queries can block.
                let Some(kind) = object_text(duplicate.0, 2) else {
                    summary.skipped += 1;
                    continue;
                };
                if kind != "File" {
                    continue;
                }
                let file_type = unsafe { GetFileType(duplicate.0) };
                if file_type != FILE_TYPE_DISK {
                    if file_type.0 == 0 {
                        summary.skipped += 1;
                    }
                    continue;
                }
                let Some(path) = object_text(duplicate.0, 1) else {
                    summary.skipped += 1;
                    continue;
                };
                summary.checked += 1;
                let mut identity = None;
                let mut identity_read = false;
                let matched = targets.iter().any(|target| {
                    if target.directory {
                        return beneath(&path, &target.name);
                    }
                    // Only query file IDs on the target's volume, so hard-link aliases
                    // match without probing unrelated network filesystem handles.
                    if !beneath(&path, &target.volume) {
                        return false;
                    }
                    if !identity_read {
                        identity = file_identity(duplicate.0);
                        identity_read = true;
                    }
                    match (target.identity, identity) {
                        (Some(a), Some(b)) => a == b,
                        _ => eq_path(&path, &target.name),
                    }
                });
                if matched {
                    if !hit_pids.contains(&pid) && hit_pids.len() >= MAX_LOCKERS {
                        summary.truncated = true;
                        break 'processes;
                    }
                    hit_pids.insert(pid);
                    let path = resolver.to_dos(&path).unwrap_or(path);
                    if !emit(ScanEvent::Found(HandleLocker {
                        pid,
                        create_time: instance.created.to_birth_ms(),
                        name: instance.name.chars().take(256).collect(),
                        path: path.chars().take(1024).collect(),
                        count: 1,
                    })) {
                        return Ok(());
                    }
                }
            }
        }
        emit(ScanEvent::Done(summary));
        Ok(())
    }

    /// The cursor after every handle of `pid`: resuming after it skips the process.
    fn whole_process(pid: u32) -> Cursor {
        Cursor {
            pid,
            handle: u64::MAX,
        }
    }
}

#[cfg(all(test, windows))]
use native::beneath;
#[cfg(windows)]
pub use native::{scan, validate_paths};

#[cfg(target_os = "macos")]
mod native {
    use std::collections::{HashMap, HashSet};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use super::{
        Cursor, HandleLocker, HandleSummary, MAX_HANDLES, MAX_LOCKERS, MAX_PATH_BYTES,
        PathValidationError, ScanEvent,
    };
    use crate::error::ActionError;
    use crate::identity::ProcessBirthMs;

    /// `PROC_PIDFDVNODEPATHINFO` in <sys/proc_info.h>; the `libc` crate does
    // not carry the `proc_pidfdinfo` flavor constants.
    const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;
    // `struct vnode_fdinfowithpath` layout (SDK <sys/proc_info.h>):
    // `proc_fileinfo` (24 bytes), then `vnode_info_path` whose
    // `vnode_info` is `vinfo_stat` (136 bytes) + type/pad (8) + `fsid_t`
    // (8) = 152 bytes, so `vip_path` starts at 176. Inside `vinfo_stat`,
    // `vst_dev` is at 0 and `vst_ino` at 8.
    const PATH_OFFSET: usize = 176;
    const DEV_OFFSET: usize = 24;
    const INO_OFFSET: usize = 32;
    const FDINFO_BUFFER: usize = 2048;

    pub fn validate_paths(paths: &[String]) -> Result<(), PathValidationError> {
        if paths.is_empty()
            || paths.len() > 32
            || paths.iter().map(String::len).sum::<usize>() > MAX_PATH_BYTES
        {
            return Err(PathValidationError::TooManyPaths);
        }
        for path in paths {
            if !path.starts_with('/')
                || path.chars().any(char::is_control)
                || path.split('/').any(|part| part == "." || part == "..")
            {
                return Err(PathValidationError::LocalPathsOnly);
            }
        }
        Ok(())
    }

    fn map_io(error: &std::io::Error) -> ActionError {
        match error.kind() {
            std::io::ErrorKind::NotFound => ActionError::NotFound,
            std::io::ErrorKind::PermissionDenied => ActionError::AccessDenied,
            _ => ActionError::Failed,
        }
    }

    struct Target {
        canonical: PathBuf,
        directory: bool,
        dev: u64,
        ino: u64,
    }

    fn targets(paths: &[String]) -> Result<Vec<Target>, ActionError> {
        validate_paths(paths)?;
        let mut out = Vec::with_capacity(paths.len());
        for path in paths {
            let canonical = std::fs::canonicalize(path).map_err(|e| map_io(&e))?;
            let metadata = std::fs::metadata(&canonical).map_err(|e| map_io(&e))?;
            out.push(Target {
                canonical,
                directory: metadata.is_dir(),
                dev: metadata.dev(),
                ino: metadata.ino(),
            });
        }
        Ok(out)
    }

    fn all_pids() -> Option<Vec<u32>> {
        let mut size = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if size <= 0 {
            return None;
        }
        for _ in 0..4 {
            let mut buf = vec![0u8; size as usize];
            let n = unsafe {
                libc::proc_listallpids(buf.as_mut_ptr().cast(), size)
            };
            if n < 0 {
                // The roster grew between calls; ask for the new size.
                size = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
                if size <= 0 {
                    return None;
                }
                continue;
            }
            let pid_size = std::mem::size_of::<libc::pid_t>();
            let mut pids = Vec::with_capacity((n as usize) / pid_size);
            for chunk in buf[..(n as usize).min(buf.len())].chunks_exact(pid_size) {
                let pid = libc::pid_t::from_ne_bytes(chunk.try_into().ok()?);
                if pid > 0 {
                    pids.push(pid as u32);
                }
            }
            pids.sort_unstable();
            pids.dedup();
            return Some(pids);
        }
        None
    }

    enum FdList {
        Listed(usize),
        Denied,
        TooLarge,
    }

    /// Lists `pid`'s descriptors into the raw `buf` (8-byte
    /// `proc_fdinfo` entries: fd `i32`, then type `u32`), growing it up to
    /// a cap. The kernel answers `PROC_PIDLISTFDS` per process; a process
    /// we may not read (another user's) fails here and is skipped, never
    /// fatal.
    fn list_fds(pid: u32, buf: &mut Vec<u8>) -> FdList {
        const ENTRY: usize = std::mem::size_of::<libc::proc_fdinfo>();
        const MAX_BYTES: usize = ENTRY * (1 << 20);
        loop {
            let n = unsafe {
                libc::proc_pidinfo(
                    pid as libc::pid_t,
                    libc::PROC_PIDLISTFDS,
                    0,
                    buf.as_mut_ptr().cast(),
                    buf.len() as libc::c_int,
                )
            };
            if n >= 0 {
                return FdList::Listed((n as usize) / ENTRY);
            }
            let errno = std::io::Error::last_os_error().raw_os_error();
            if errno == Some(libc::EPERM)
                || errno == Some(libc::EACCES)
                || errno == Some(libc::ESRCH)
            {
                return FdList::Denied;
            }
            if buf.len() >= MAX_BYTES {
                return FdList::TooLarge;
            }
            buf.resize((buf.len() * 2).min(MAX_BYTES), 0);
        }
    }

    fn process_name(pid: u32) -> String {
        let pid = pid as libc::pid_t;
        let mut buf = vec![0u8; 1024];
        let n = unsafe { libc::proc_name(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n > 0 {
            buf.truncate((n as usize).min(buf.len()));
            let name = String::from_utf8_lossy(&buf).trim_end_matches('\0').to_owned();
            if !name.is_empty() {
                return name;
            }
        }
        let mut path = vec![0u8; 4096];
        let n = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
        if n > 0 {
            path.truncate((n as usize).min(path.len()));
            let path = String::from_utf8_lossy(&path);
            return path.rsplit('/').next().unwrap_or_default().to_owned();
        }
        String::new()
    }

    fn identity(
        pid: u32,
        cache: &mut HashMap<u32, (ProcessBirthMs, String)>,
    ) -> (ProcessBirthMs, String) {
        cache
            .entry(pid)
            .or_insert_with(|| {
                // Birth stays unknown (PENDING) when the kernel will not
                // tell us, e.g. for another user's process.
                let birth = crate::actions::process_birth_ms(pid)
                    .unwrap_or(ProcessBirthMs::PENDING);
                (birth, process_name(pid))
            })
            .clone()
    }

    /// The cursor after every handle of `pid`: resuming after it skips the process.
    fn whole_process(pid: u32) -> Cursor {
        Cursor {
            pid,
            handle: u64::MAX,
        }
    }

    // ponytail: unlike the Windows scan this never duplicates or closes a
    // foreign handle; `proc_pidfdinfo` only reads kernel fd metadata, so
    // the caller's own descriptors are reported too. It can still do heavy
    // syscall work over hundreds of pids, so it keeps the Windows budget
    // (12 s / `MAX_HANDLES`) and reports a cursor before every potentially
    // slow call. The host calls it off-thread, on demand.
    pub fn scan(
        paths: &[String],
        after: Option<Cursor>,
        mut emit: impl FnMut(ScanEvent) -> bool,
    ) -> Result<(), ActionError> {
        let start = Instant::now();
        let targets = targets(paths)?;
        let pids = all_pids().ok_or(ActionError::Failed)?;
        let mut summary = HandleSummary {
            available: true,
            ..Default::default()
        };
        let mut identities: HashMap<u32, (ProcessBirthMs, String)> = HashMap::new();
        let mut hit_pids: HashSet<u32> = HashSet::new();
        let mut fd_buf: Vec<u8> = vec![0u8; 8192 * std::mem::size_of::<libc::proc_fdinfo>()];
        let mut info_buf = vec![0u8; FDINFO_BUFFER];
        let over_budget = |summary: &HandleSummary| {
            start.elapsed() > Duration::from_secs(12)
                || summary.checked + summary.skipped >= MAX_HANDLES
        };

        'pids: for pid in pids {
            if let Some(after) = after {
                if pid < after.pid || (pid == after.pid && after.handle == u64::MAX) {
                    continue;
                }
            }
            if over_budget(&summary) {
                summary.truncated = true;
                break;
            }
            if !emit(ScanEvent::Progress {
                cursor: whole_process(pid),
                checked: summary.checked,
                denied: summary.denied_processes,
                skipped: summary.skipped,
            }) {
                return Ok(());
            }
            let count = match list_fds(pid, &mut fd_buf) {
                FdList::Listed(count) => count,
                FdList::TooLarge => {
                    summary.truncated = true;
                    continue;
                }
                FdList::Denied => {
                    summary.denied_processes += 1;
                    continue;
                }
            };
            // Snapshot the vnode descriptors first; `fd_buf` is reused for
            // the next pid while we emit below. Entries are 8 bytes:
            // `proc_fd` (`i32`) then `proc_fdtype` (`u32`).
            let entry = std::mem::size_of::<libc::proc_fdinfo>();
            let vnode_fds: Vec<i32> = fd_buf[..count * entry]
                .chunks_exact(entry)
                .filter_map(|slot| {
                    let fd = i32::from_ne_bytes(slot[..4].try_into().ok()?);
                    let fdtype = u32::from_ne_bytes(slot[4..8].try_into().ok()?);
                    (fdtype == libc::PROX_FDTYPE_VNODE as u32 && fd >= 0).then_some(fd)
                })
                .collect();
            for fd in vnode_fds {
                if over_budget(&summary) {
                    summary.truncated = true;
                    break 'pids;
                }
                if let Some(after) = after {
                    if pid == after.pid && (fd as u64) <= after.handle {
                        continue;
                    }
                }
                if !emit(ScanEvent::Progress {
                    cursor: Cursor { pid, handle: fd as u64 },
                    checked: summary.checked,
                    denied: summary.denied_processes,
                    skipped: summary.skipped,
                }) {
                    return Ok(());
                }
                let n = unsafe {
                    libc::proc_pidfdinfo(
                        pid as libc::pid_t,
                        fd,
                        PROC_PIDFDVNODEPATHINFO,
                        info_buf.as_mut_ptr().cast(),
                        info_buf.len() as libc::c_int,
                    )
                };
                if n < (PATH_OFFSET + 1) as libc::c_int {
                    summary.skipped += 1;
                    continue;
                }
                let n = (n as usize).min(info_buf.len());
                let path_bytes = &info_buf[PATH_OFFSET..n];
                let end = path_bytes.iter().position(|&b| b == 0).unwrap_or(path_bytes.len());
                let path = String::from_utf8_lossy(&path_bytes[..end]).into_owned();
                summary.checked += 1;
                let dev = u32::from_ne_bytes(
                    info_buf[DEV_OFFSET..DEV_OFFSET + 4].try_into().unwrap(),
                ) as u64;
                let ino = u64::from_ne_bytes(
                    info_buf[INO_OFFSET..INO_OFFSET + 8].try_into().unwrap(),
                );
                let path_buf = Path::new(&path);
                let matched = targets.iter().any(|target| {
                    if target.directory {
                        path_buf.starts_with(&target.canonical)
                    } else {
                        path_buf == target.canonical
                            || (dev, ino) == (target.dev, target.ino)
                    }
                });
                if !matched {
                    continue;
                }
                if !hit_pids.contains(&pid) && hit_pids.len() >= MAX_LOCKERS {
                    summary.truncated = true;
                    break 'pids;
                }
                hit_pids.insert(pid);
                let (create_time, name) = identity(pid, &mut identities);
                if !emit(ScanEvent::Found(HandleLocker {
                    pid,
                    create_time,
                    name: name.chars().take(256).collect(),
                    path: path.chars().take(1024).collect(),
                    count: 1,
                })) {
                    return Ok(());
                }
            }
        }
        emit(ScanEvent::Done(summary));
        Ok(())
    }
}

#[cfg(target_os = "macos")]
pub use native::{scan, validate_paths};

#[cfg(target_os = "linux")]
mod native {
    use std::collections::{HashMap, HashSet};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use super::{
        Cursor, HandleLocker, HandleSummary, MAX_HANDLES, MAX_LOCKERS, MAX_PATH_BYTES,
        PathValidationError, ScanEvent,
    };
    use crate::error::ActionError;
    use crate::identity::ProcessBirthMs;

    pub fn validate_paths(paths: &[String]) -> Result<(), PathValidationError> {
        if paths.is_empty()
            || paths.len() > 32
            || paths.iter().map(String::len).sum::<usize>() > MAX_PATH_BYTES
        {
            return Err(PathValidationError::TooManyPaths);
        }
        for path in paths {
            if !path.starts_with('/')
                || path.chars().any(char::is_control)
                || path.split('/').any(|part| part == "." || part == "..")
            {
                return Err(PathValidationError::LocalPathsOnly);
            }
        }
        Ok(())
    }

    fn map_io(error: &std::io::Error) -> ActionError {
        match error.kind() {
            std::io::ErrorKind::NotFound => ActionError::NotFound,
            std::io::ErrorKind::PermissionDenied => ActionError::AccessDenied,
            _ => ActionError::Failed,
        }
    }

    struct Target {
        canonical: PathBuf,
        directory: bool,
        dev: u64,
        ino: u64,
    }

    fn targets(paths: &[String]) -> Result<Vec<Target>, ActionError> {
        validate_paths(paths)?;
        let mut out = Vec::with_capacity(paths.len());
        for path in paths {
            let canonical = std::fs::canonicalize(path).map_err(|e| map_io(&e))?;
            let metadata = std::fs::metadata(&canonical).map_err(|e| map_io(&e))?;
            out.push(Target {
                canonical,
                directory: metadata.is_dir(),
                dev: metadata.dev(),
                ino: metadata.ino(),
            });
        }
        Ok(out)
    }

    fn all_pids() -> Vec<u32> {
        let mut out: Vec<u32> = Vec::new();
        if let Ok(read) = std::fs::read_dir("/proc") {
            for entry in read.flatten() {
                if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() {
                    out.push(pid);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    fn process_name(pid: u32) -> String {
        if let Ok(target) = std::fs::read_link(format!("/proc/{pid}/exe")) {
            let text = target.to_string_lossy();
            let text = text.strip_suffix(" (deleted)").unwrap_or(&text);
            let base = text.rsplit('/').next().unwrap_or_default();
            if !base.is_empty() {
                return base.to_owned();
            }
        }
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|text| crate::collector::linux::parse_stat(&text))
            .map(|stat| stat.comm)
            .unwrap_or_default()
    }

    fn identity(
        pid: u32,
        cache: &mut HashMap<u32, (ProcessBirthMs, String)>,
    ) -> (ProcessBirthMs, String) {
        cache
            .entry(pid)
            .or_insert_with(|| {
                // Birth stays unknown (PENDING) only when `/proc`
                // will not tell us (the process exited mid-scan).
                let birth = crate::actions::process_birth_ms(pid)
                    .unwrap_or(ProcessBirthMs::PENDING);
                (birth, process_name(pid))
            })
            .clone()
    }

    /// The cursor after every handle of `pid`: resuming after it
    /// skips the process.
    fn whole_process(pid: u32) -> Cursor {
        Cursor {
            pid,
            handle: u64::MAX,
        }
    }

    // ponytail: unlike the Windows scan this never duplicates or
    // closes a foreign handle; reading `/proc/<pid>/fd` symlinks
    // only reads kernel metadata, so the caller's own descriptors
    // are reported too. It can still do heavy work over hundreds of
    // pids, so it keeps the Windows budget (12 s / `MAX_HANDLES`)
    // and reports a cursor before every potentially slow call. The
    // host calls it off-thread, on demand.
    pub fn scan(
        paths: &[String],
        after: Option<Cursor>,
        mut emit: impl FnMut(ScanEvent) -> bool,
    ) -> Result<(), ActionError> {
        let start = Instant::now();
        let targets = targets(paths)?;
        let pids = all_pids();
        let mut summary = HandleSummary {
            available: true,
            ..Default::default()
        };
        let mut identities: HashMap<u32, (ProcessBirthMs, String)> = HashMap::new();
        let mut hit_pids: HashSet<u32> = HashSet::new();
        let over_budget = |summary: &HandleSummary| {
            start.elapsed() > Duration::from_secs(12)
                || summary.checked + summary.skipped >= MAX_HANDLES
        };

        'pids: for pid in pids {
            if let Some(after) = after
                && (pid < after.pid || (pid == after.pid && after.handle == u64::MAX))
            {
                continue;
            }
            if over_budget(&summary) {
                summary.truncated = true;
                break;
            }
            if !emit(ScanEvent::Progress {
                cursor: whole_process(pid),
                checked: summary.checked,
                denied: summary.denied_processes,
                skipped: summary.skipped,
            }) {
                return Ok(());
            }
            // A process we may not read (another user's) fails the
            // fd listing and is counted denied, never fatal.
            let fds = match std::fs::read_dir(format!("/proc/{pid}/fd")) {
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    summary.denied_processes += 1;
                    continue;
                }
                Err(_) => continue,
            };
            let mut entries: Vec<(u64, PathBuf)> = Vec::new();
            for entry in fds.flatten() {
                if let Ok(fd) = entry.file_name().to_string_lossy().parse::<u64>() {
                    entries.push((fd, entry.path()));
                }
            }
            entries.sort_by_key(|(fd, _)| *fd);
            for (fd, link) in entries {
                if over_budget(&summary) {
                    summary.truncated = true;
                    break 'pids;
                }
                if let Some(after) = after
                    && pid == after.pid
                    && fd <= after.handle
                {
                    continue;
                }
                if !emit(ScanEvent::Progress {
                    cursor: Cursor { pid, handle: fd },
                    checked: summary.checked,
                    denied: summary.denied_processes,
                    skipped: summary.skipped,
                }) {
                    return Ok(());
                }
                let Ok(target) = std::fs::read_link(&link) else {
                    // The descriptor closed between listing and
                    // reading (or the pid exited): skipped.
                    summary.skipped += 1;
                    continue;
                };
                let raw = target.to_string_lossy().into_owned();
                let text = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
                let path_buf = Path::new(text);
                summary.checked += 1;
                // The fd symlink states the path as opened; a target
                // reached through a symlinked directory names the
                // canonical file by (dev, ino) instead.
                let matched = targets.iter().any(|target| {
                    if target.directory {
                        path_buf.starts_with(&target.canonical)
                    } else if path_buf == target.canonical.as_path() {
                        true
                    } else {
                        std::fs::metadata(path_buf).is_ok_and(|meta| {
                            meta.dev() == target.dev && meta.ino() == target.ino
                        })
                    }
                });
                if !matched {
                    continue;
                }
                if !hit_pids.contains(&pid) && hit_pids.len() >= MAX_LOCKERS {
                    summary.truncated = true;
                    break 'pids;
                }
                hit_pids.insert(pid);
                let (create_time, name) = identity(pid, &mut identities);
                if !emit(ScanEvent::Found(HandleLocker {
                    pid,
                    create_time,
                    name: name.chars().take(256).collect(),
                    path: text.chars().take(1024).collect(),
                    count: 1,
                })) {
                    return Ok(());
                }
            }
        }
        emit(ScanEvent::Done(summary));
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use native::{scan, validate_paths};

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::validate_paths;

    #[test]
    fn accepts_absolute_local_paths_only() {
        assert!(validate_paths(&["/tmp/file.txt".into()]).is_ok());
        assert!(validate_paths(&["relative/file.txt".into()]).is_err());
        assert!(validate_paths(&["/tmp/../etc/hosts".into()]).is_err());
        assert!(validate_paths(&["/tmp/./file".into()]).is_err());
        assert!(validate_paths(&["https://example.invalid/x".into()]).is_err());
        assert!(validate_paths(&[]).is_err());
    }
}

#[cfg(test)]
#[cfg(windows)]
mod tests {
    use super::*;
    #[test]
    fn rejects_remote_device_relative_and_traversal_targets() {
        for path in [
            r"\\host\share\file",
            r"\\?\UNC\host\share\file",
            r"\\.\PhysicalDrive0",
            r"C:relative",
            r"C:\a\..\b",
            "C:\\a\0b",
            r"C:\a:stream",
        ] {
            assert!(validate_paths(&[path.into()]).is_err(), "{path:?}");
        }
        assert!(validate_paths(&[r"D:\工作\文件.txt".into()]).is_ok());
        assert!(validate_paths(&[r"\\?\D:\工作".into()]).is_ok());
    }
    #[test]
    fn directory_matching_has_a_component_boundary() {
        assert!(beneath(
            r"\Device\HarddiskVolume3\Test\a",
            r"\Device\HarddiskVolume3\test"
        ));
        assert!(!beneath(
            r"\Device\HarddiskVolume3\Test-other",
            r"\Device\HarddiskVolume3\Test"
        ));
        assert!(!beneath(
            r"\Device\HarddiskVolume30\Test",
            r"\Device\HarddiskVolume3"
        ));
    }
}
