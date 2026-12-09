//! Programs that start at logon or boot: Run keys, Startup folders, packaged
//! startup tasks and non-system scheduled tasks. Each source retains its own
//! identity and Windows enabled/disabled state.

#[cfg(windows)]
mod packaged;
#[cfg(windows)]
mod scheduled;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupItem {
    /// `<location>|<entry>`; pass back to [`set_enabled`].
    pub id: String,
    pub name: String,
    /// Original registry value, shortcut name or packaged task identifier.
    pub entry: String,
    pub command: String,
    /// Executable the command runs, when it could be resolved.
    pub path: Option<String>,
    /// Run key, Startup folder or `package`.
    pub location: &'static str,
    /// Applies to all users (needs administrator rights to change).
    pub machine: bool,
    pub enabled: bool,
    /// `managed` or `unavailable`; None when the switch can be changed.
    pub blocked: Option<&'static str>,
    /// False when the target executable no longer exists.
    pub exists: bool,
    pub publisher: Option<String>,
    pub description: Option<String>,
    pub icon: Option<u32>,
}

/// Locations of scheduled tasks, as opposed to Run keys, Startup folders and
/// packaged startup tasks.
const TASK_LOCATIONS: [&str; 4] = ["userTask", "commonTask", "systemTask", "otherTask"];

/// Whether the entry an ID names (`<location>|<name>`, as `set_enabled` and
/// `delete` route it) is a scheduled task. A task's own security settings
/// decide who may change or delete it, not file or registry permissions.
pub fn is_task_id(id: &str) -> bool {
    id.split_once('|')
        .is_some_and(|(location, _)| TASK_LOCATIONS.contains(&location))
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct StartupItemWire {
    id: String,
    name: String,
    entry: String,
    command: String,
    path: Option<String>,
    location: String,
    machine: bool,
    enabled: bool,
    blocked: Option<String>,
    exists: bool,
    publisher: Option<String>,
    description: Option<String>,
    icon: Option<u32>,
}

impl<'de> serde::Deserialize<'de> for StartupItem {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = <StartupItemWire as serde::Deserialize>::deserialize(deserializer)?;
        Ok(Self {
            id: w.id,
            name: w.name,
            entry: w.entry,
            command: w.command,
            path: w.path,
            location: if w.location.is_empty() {
                ""
            } else {
                crate::serde_intern::intern(&w.location, crate::serde_intern::STARTUP_LOCATIONS)
            },
            machine: w.machine,
            enabled: w.enabled,
            blocked: w
                .blocked
                .map(|s| crate::serde_intern::intern(&s, crate::serde_intern::STARTUP_BLOCKED)),
            exists: w.exists,
            publisher: w.publisher,
            description: w.description,
            icon: w.icon,
        })
    }
}

#[cfg(windows)]
mod native {
    use std::{io::ErrorKind, os::windows::fs::OpenOptionsExt, path::Path};

    use windows::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, FILETIME, MAX_PATH, WIN32_ERROR,
    };
    use windows::Win32::Storage::FileSystem::{DELETE, FILE_FLAG_OPEN_REPARSE_POINT};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, IPersistFile,
        STGM_READ,
    };
    use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY,
        REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
        RegCreateKeyExW, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW,
    };
    use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    use windows::Win32::UI::Shell::{
        FO_DELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOCONFIRMMKDIR, FOF_NOERRORUI,
        FOF_SILENT, IShellLinkW, SHFILEOPSTRUCTW, SHFileOperationW, ShellLink,
    };
    use windows::core::{Interface, PCWSTR, PWSTR};

    use super::{StartupItem, packaged, scheduled};
    pub(super) use crate::actions::ActionError;
    use crate::meta::{MetaStore, version_info};
    use crate::util::from_wide;
    pub(super) use crate::util::wide;

    pub(super) const APPROVED: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

    #[derive(Debug, Clone, Copy)]
    struct Location {
        id: &'static str,
        root: HKEY,
        /// Registry key holding the entries, or None for a Startup folder.
        key: Option<&'static str>,
        /// Startup folder, relative to an environment variable.
        folder: Option<(&'static str, &'static str)>,
        approved: &'static str,
    }

    // HKEY wraps a raw pointer; these are predefined, process-independent handles.
    unsafe impl Sync for Location {}

    const LOCATIONS: &[Location] = &[
        Location {
            id: "hkcuRun",
            root: HKEY_CURRENT_USER,
            key: Some(r"Software\Microsoft\Windows\CurrentVersion\Run"),
            folder: None,
            approved: "Run",
        },
        Location {
            id: "hklmRun",
            root: HKEY_LOCAL_MACHINE,
            key: Some(r"Software\Microsoft\Windows\CurrentVersion\Run"),
            folder: None,
            approved: "Run",
        },
        Location {
            id: "hklmRun32",
            root: HKEY_LOCAL_MACHINE,
            key: Some(r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
            folder: None,
            approved: "Run32",
        },
        Location {
            id: "userFolder",
            root: HKEY_CURRENT_USER,
            key: None,
            folder: Some(("APPDATA", r"Microsoft\Windows\Start Menu\Programs\Startup")),
            approved: "StartupFolder",
        },
        Location {
            id: "commonFolder",
            root: HKEY_LOCAL_MACHINE,
            key: None,
            folder: Some((
                "ProgramData",
                r"Microsoft\Windows\Start Menu\Programs\StartUp",
            )),
            approved: "StartupFolder",
        },
    ];

    /// Closes a registry key on drop.
    pub(super) struct Key(pub(super) HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    pub(super) fn open_key(
        root: HKEY,
        path: &str,
        access: windows::Win32::System::Registry::REG_SAM_FLAGS,
    ) -> Option<Key> {
        let w = wide(path);
        let mut key = HKEY::default();
        let result = unsafe { RegOpenKeyExW(root, PCWSTR(w.as_ptr()), None, access, &mut key) };
        if result != ERROR_SUCCESS && result.0 != 2 {
            crate::diagnostics::warn(
                "startup RegOpenKeyExW",
                format!(
                    "{}; machine={}; key={}",
                    crate::diagnostics::code(result.0),
                    root == HKEY_LOCAL_MACHINE,
                    crate::diagnostics::path(Path::new(path))
                ),
            );
        }
        (result == ERROR_SUCCESS).then_some(Key(key))
    }

    pub fn list(meta: &MetaStore) -> Vec<StartupItem> {
        let mut out = Vec::new();
        for loc in LOCATIONS {
            let entries = match (loc.key, loc.folder) {
                (Some(key), _) => registry_entries(loc.root, key),
                (None, Some(folder)) => folder_entries(folder),
                _ => Vec::new(),
            };
            let approved = open_key(loc.root, &format!(r"{APPROVED}\{}", loc.approved), KEY_READ);
            for (name, command, path) in entries {
                let enabled = approved.as_ref().is_none_or(|k| is_enabled(k, &name));
                let exists = path.as_deref().is_some_and(|p| Path::new(p).is_file());
                let (publisher, description, icon) = match path.as_deref().filter(|_| exists) {
                    Some(p) => {
                        let v = version_info(p);
                        let icon = meta.get_or_request(p).and_then(|m| m.icon);
                        (v.company, v.description, icon)
                    }
                    None => (None, None, None),
                };
                out.push(StartupItem {
                    id: format!("{}|{}", loc.id, name),
                    name: display_name(
                        &name,
                        loc.folder.is_some(),
                        description.as_deref(),
                        path.as_deref(),
                    ),
                    entry: name,
                    command,
                    path,
                    location: loc.id,
                    machine: loc.root == HKEY_LOCAL_MACHINE,
                    enabled,
                    blocked: None,
                    exists,
                    publisher,
                    description,
                    icon,
                });
            }
        }
        out.extend(packaged::list(meta));
        out.extend(scheduled::list(meta));
        out
    }

    pub(super) fn display_name(
        entry: &str,
        shortcut: bool,
        description: Option<&str>,
        path: Option<&str>,
    ) -> String {
        if shortcut {
            return if entry.to_ascii_lowercase().ends_with(".lnk") {
                entry[..entry.len() - 4].to_owned()
            } else {
                entry.to_owned()
            };
        }
        description
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| {
                path.and_then(|p| Path::new(p).file_name())
                    .map(|s| s.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| entry.to_owned())
    }

    fn registry_entries(root: HKEY, path: &str) -> Vec<(String, String, Option<String>)> {
        let Some(key) = open_key(root, path, KEY_READ) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut name = vec![0u16; 16384];
        let mut data = vec![0u8; 64 * 1024];
        for index in 0.. {
            let mut name_len = name.len() as u32;
            let mut data_len = data.len() as u32;
            let mut kind = 0u32;
            let r = unsafe {
                RegEnumValueW(
                    key.0,
                    index,
                    Some(PWSTR(name.as_mut_ptr())),
                    &mut name_len,
                    None,
                    Some(&mut kind),
                    Some(data.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            if r != ERROR_SUCCESS {
                break; // ERROR_NO_MORE_ITEMS (or an oversized value we skip)
            }
            if kind != REG_SZ.0 && kind != REG_EXPAND_SZ.0 {
                continue;
            }
            let value = from_wide(unsafe {
                std::slice::from_raw_parts(data.as_ptr() as *const u16, data_len as usize / 2)
            });
            let command = expand(value.trim());
            if command.is_empty() {
                continue;
            }
            let path = exe_from_command(&command);
            out.push((
                String::from_utf16_lossy(&name[..name_len as usize]),
                command,
                path,
            ));
        }
        out
    }

    fn folder_entries((var, rel): (&str, &str)) -> Vec<(String, String, Option<String>)> {
        let Ok(base) = std::env::var(var) else {
            return Vec::new();
        };
        let dir = Path::new(&base).join(rel);
        let Ok(read) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in read.flatten() {
            let file = entry.file_name().to_string_lossy().into_owned();
            if file.eq_ignore_ascii_case("desktop.ini") || !entry.path().is_file() {
                continue;
            }
            let full = entry.path().to_string_lossy().into_owned();
            let (command, path) = if file.to_lowercase().ends_with(".lnk") {
                match resolve_shortcut(&full) {
                    Some((target, args)) if args.is_empty() => {
                        (format!("\"{target}\""), Some(target))
                    }
                    Some((target, args)) => (format!("\"{target}\" {args}"), Some(target)),
                    None => (full.clone(), None),
                }
            } else {
                (format!("\"{full}\""), Some(full.clone()))
            };
            out.push((file, command, path));
        }
        out
    }

    pub(super) fn expand(s: &str) -> String {
        if !s.contains('%') {
            return s.to_owned();
        }
        let w = wide(s);
        let mut buf = vec![0u16; 4096];
        let n = unsafe { ExpandEnvironmentStringsW(PCWSTR(w.as_ptr()), Some(&mut buf)) };
        if n == 0 || n as usize > buf.len() {
            s.to_owned()
        } else {
            from_wide(&buf)
        }
    }

    /// The executable a command line runs, resolved the way CreateProcess does
    /// for unquoted paths containing spaces.
    pub(super) fn exe_from_command(command: &str) -> Option<String> {
        exe_from_command_with_path(command, std::env::var_os("PATH").as_deref())
    }

    pub(super) fn exe_from_command_with_path(
        command: &str,
        search_path: Option<&std::ffi::OsStr>,
    ) -> Option<String> {
        let cmd = command.trim();
        let quoted = cmd.strip_prefix('"');
        let first = if let Some(rest) = quoted {
            rest.split('"').next().filter(|s| !s.is_empty())?
        } else {
            let mut candidates = cmd
                .match_indices([' ', '\t'])
                .map(|(i, _)| &cmd[..i])
                .chain(std::iter::once(cmd))
                .peekable();
            let first = *candidates.peek()?;
            for candidate in candidates {
                if Path::new(candidate).is_file() {
                    return Some(candidate.to_owned());
                }
                let with_exe = format!("{candidate}.exe");
                if !candidate.to_ascii_lowercase().ends_with(".exe")
                    && Path::new(&with_exe).is_file()
                {
                    return Some(with_exe);
                }
            }
            first
        };
        if !first.contains(['\\', '/', ':']) {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            // The unquoted candidates have already been tried in the current directory.
            let dirs = quoted
                .map(|_| std::path::PathBuf::new())
                .into_iter()
                .chain(std::iter::once(Path::new(&root).join("System32")))
                .chain(search_path.into_iter().flat_map(std::env::split_paths));
            let with_exe = Path::new(first)
                .extension()
                .is_none()
                .then(|| format!("{first}.exe"));
            for dir in dirs {
                for name in std::iter::once(first).chain(with_exe.as_deref()) {
                    let file = dir.join(name);
                    if file.is_file() {
                        return Some(
                            std::path::absolute(&file)
                                .unwrap_or(file)
                                .to_string_lossy()
                                .into_owned(),
                        );
                    }
                }
            }
        }
        Some(first.to_owned())
    }

    /// Target and arguments of a `.lnk` shortcut.
    fn resolve_shortcut(path: &str) -> Option<(String, String)> {
        unsafe {
            // Fine on any thread: MTA if nobody initialized COM here yet.
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let link: IShellLinkW =
                CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
            let file: IPersistFile = link.cast().ok()?;
            let w = wide(path);
            file.Load(PCWSTR(w.as_ptr()), STGM_READ).ok()?;
            let mut target = vec![0u16; MAX_PATH as usize * 4];
            link.GetPath(&mut target, std::ptr::null_mut(), 0).ok()?;
            let mut args = vec![0u16; 4096];
            let _ = link.GetArguments(&mut args);
            let target = from_wide(&target);
            (!target.is_empty()).then(|| (target, from_wide(&args)))
        }
    }

    /// `StartupApproved` values are 12 bytes; an odd first byte means disabled.
    fn is_enabled(approved: &Key, name: &str) -> bool {
        let w = wide(name);
        let mut data = [0u8; 12];
        let mut len = data.len() as u32;
        let mut kind = REG_VALUE_TYPE::default();
        let r = unsafe {
            RegQueryValueExW(
                approved.0,
                PCWSTR(w.as_ptr()),
                None,
                Some(&mut kind),
                Some(data.as_mut_ptr()),
                Some(&mut len),
            )
        };
        r != ERROR_SUCCESS || len == 0 || data[0] & 1 == 0
    }

    /// Enables or disables an entry the way Task Manager does, without touching the
    /// entry itself.
    pub fn set_enabled(id: &str, enabled: bool) -> Result<(), ActionError> {
        let (loc_id, name) = id.split_once('|').ok_or(ActionError::NotFound)?;
        if loc_id == "package" {
            return packaged::set_enabled(name, enabled);
        }
        if scheduled::is_task_location(loc_id) {
            return scheduled::set_enabled(name, enabled);
        }
        let loc = LOCATIONS
            .iter()
            .find(|l| l.id == loc_id)
            .ok_or(ActionError::NotFound)?;

        let mut data = [0u8; 12];
        if enabled {
            data[0] = 0x02;
        } else {
            data[0] = 0x03;
            let ft: FILETIME = unsafe { GetSystemTimeAsFileTime() };
            data[4..8].copy_from_slice(&ft.dwLowDateTime.to_le_bytes());
            data[8..12].copy_from_slice(&ft.dwHighDateTime.to_le_bytes());
        }

        let path = wide(&format!(r"{APPROVED}\{}", loc.approved));
        let mut key = HKEY::default();
        let r = unsafe {
            RegCreateKeyExW(
                loc.root,
                PCWSTR(path.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut key,
                None,
            )
        };
        r.ok().inspect_err(|error| {
            crate::diagnostics::windows_failure("startup RegCreateKeyExW", error)
        })?;
        let key = Key(key);
        let value = wide(name);
        unsafe { RegSetValueExW(key.0, PCWSTR(value.as_ptr()), None, REG_BINARY, Some(&data)) }
            .ok()
            .inspect_err(|error| {
                crate::diagnostics::windows_failure("startup RegSetValueExW", error)
            })?;
        Ok(())
    }

    /// Deletes an entry: its Run key value, its file in a Startup folder (to the
    /// Recycle Bin), or its Task Scheduler registration. Packaged tasks belong to
    /// their app and are not deleted.
    pub fn delete(id: &str) -> Result<(), ActionError> {
        let (loc_id, name) = id.split_once('|').ok_or(ActionError::NotFound)?;
        if loc_id == "package" {
            return Err(ActionError::Refused);
        }
        if scheduled::is_task_location(loc_id) {
            return scheduled::delete(name);
        }
        let loc = LOCATIONS
            .iter()
            .find(|l| l.id == loc_id)
            .ok_or(ActionError::NotFound)?;
        match (loc.key, loc.folder) {
            (Some(key), _) => delete_value(loc.root, key, name)?,
            (None, Some((var, rel))) => {
                let base = std::env::var(var).map_err(|_| ActionError::NotFound)?;
                remove_file(&Path::new(&base).join(rel), name, true)?;
            }
            _ => return Err(ActionError::NotFound),
        }
        forget_switch(loc.root, loc.approved, name);
        Ok(())
    }

    /// A failed registry call as the action's error: a key or value not there
    /// is gone already.
    fn registry_error(event: &'static str, result: WIN32_ERROR) -> ActionError {
        if result == ERROR_FILE_NOT_FOUND {
            return ActionError::NotFound;
        }
        let error = windows::core::Error::from(result.to_hresult());
        crate::diagnostics::windows_failure(event, &error);
        error.into()
    }

    pub(super) fn delete_value(root: HKEY, path: &str, name: &str) -> Result<(), ActionError> {
        let path = wide(path);
        let mut key = HKEY::default();
        let opened =
            unsafe { RegOpenKeyExW(root, PCWSTR(path.as_ptr()), None, KEY_SET_VALUE, &mut key) };
        if opened != ERROR_SUCCESS {
            return Err(registry_error("startup delete RegOpenKeyExW", opened));
        }
        let key = Key(key);
        let value = wide(name);
        let deleted = unsafe { RegDeleteValueW(key.0, PCWSTR(value.as_ptr())) };
        if deleted != ERROR_SUCCESS {
            return Err(registry_error("startup RegDeleteValueW", deleted));
        }
        Ok(())
    }

    /// Takes away the switch Windows keeps for an entry deleted, so that one
    /// added later under the name starts enabled. Failing to is only logged:
    /// the entry itself is gone.
    fn forget_switch(root: HKEY, approved: &str, name: &str) {
        let path = wide(&format!(r"{APPROVED}\{approved}"));
        let mut key = HKEY::default();
        if unsafe { RegOpenKeyExW(root, PCWSTR(path.as_ptr()), None, KEY_SET_VALUE, &mut key) }
            != ERROR_SUCCESS
        {
            return;
        }
        let key = Key(key);
        let value = wide(name);
        let result = unsafe { RegDeleteValueW(key.0, PCWSTR(value.as_ptr())) };
        if result != ERROR_SUCCESS && result != ERROR_FILE_NOT_FOUND {
            crate::diagnostics::warn(
                "startup forget switch RegDeleteValueW",
                crate::diagnostics::code(result.0),
            );
        }
    }

    /// Deletes the file `name` in `folder`, to the Recycle Bin with `recycle`,
    /// asking and showing nothing. Only a plain name in the folder itself goes.
    pub(super) fn remove_file(folder: &Path, name: &str, recycle: bool) -> Result<(), ActionError> {
        if matches!(name, "" | "." | "..") || name.contains(['\\', '/', ':', '\0']) {
            return Err(ActionError::Refused);
        }
        let path = folder.join(name);
        if !path.is_file() {
            return Err(ActionError::NotFound);
        }
        // Check the caller's delete access on the directory entry itself before
        // handing it to the Shell. Release the handle before the recycle operation.
        if let Err(error) = std::fs::File::options()
            .access_mode(DELETE.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&path)
        {
            crate::diagnostics::file_failure("startup open for deletion", &path, &error);
            return Err(match error.kind() {
                ErrorKind::PermissionDenied => ActionError::AccessDenied,
                ErrorKind::NotFound => ActionError::NotFound,
                _ => ActionError::io(&error),
            });
        }
        // The paths, each ended by a NUL, and the list by another.
        let mut from = wide(&path.to_string_lossy());
        from.push(0);
        let silent = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_NOCONFIRMMKDIR;
        let flags = if recycle {
            silent | FOF_ALLOWUNDO
        } else {
            silent
        };
        let mut operation = SHFILEOPSTRUCTW {
            wFunc: FO_DELETE,
            pFrom: PCWSTR(from.as_ptr()),
            fFlags: flags.0 as u16,
            ..Default::default()
        };
        let code = unsafe { SHFileOperationW(&mut operation) };
        if code == 0 && !operation.fAnyOperationsAborted.as_bool() {
            return Ok(());
        }
        crate::diagnostics::warn(
            "startup SHFileOperationW",
            format!(
                "{}; aborted={}; recycle={recycle}",
                crate::diagnostics::code(code as u32),
                operation.fAnyOperationsAborted.as_bool()
            ),
        );
        Err(shell_error(code as u32))
    }

    /// What `SHFileOperationW` returned, as the action's error: a Win32 code,
    /// or for the common causes one of the shell's own (`DE_*`, 0x71 and up).
    fn shell_error(code: u32) -> ActionError {
        match code {
            // DE_ACCESSDENIEDSRC
            5 | 0x78 => ActionError::AccessDenied,
            // DE_INVALIDFILES
            2 | 3 | 0x7C => ActionError::NotFound,
            1..0x71 => windows::core::Error::from(WIN32_ERROR(code).to_hresult()).into(),
            _ => ActionError::Shell { code },
        }
    }
}

#[cfg(windows)]
use native::{Key, exe_from_command, expand};
#[cfg(windows)]
pub use native::{delete, list, set_enabled};

#[cfg(target_os = "macos")]
mod macos_native {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use serde_json::Value;

    use super::StartupItem;
    use crate::actions::ActionError;
    use crate::meta::MetaStore;

    // ponytail: scope mapping. The user's own LaunchAgents are the only
    // entries a standard user may change; /Library plists apply to every
    // user (machine = true) and their changes need administrator rights.
    const USER_AGENT_LOCATION: &str = "userLaunchAgent";
    const AGENT_LOCATION: &str = "launchAgent";
    const DAEMON_LOCATION: &str = "launchDaemon";

    fn io_error(error: &std::io::Error) -> ActionError {
        match error.kind() {
            std::io::ErrorKind::PermissionDenied => ActionError::AccessDenied,
            std::io::ErrorKind::NotFound => ActionError::NotFound,
            _ => ActionError::Failed,
        }
    }

    unsafe extern "C" {
        fn getuid() -> u32;
    }

    fn uid() -> u32 {
        unsafe { getuid() }
    }

    /// Labels `launchctl print-disabled gui/<uid>` reports as disabled.
    /// The output is a dictionary print (`"label" => disabled` lines);
    /// anything unrecognized is skipped, so a format change degrades to
    /// the plist `Disabled` key alone instead of failing the list.
    pub(super) fn parse_disabled_services(text: &str) -> std::collections::HashSet<String> {
        let mut out = std::collections::HashSet::new();
        for line in text.lines() {
            let line = line.trim();
            if !line.contains("=> disabled") {
                continue;
            }
            if let Some(start) = line.find('"')
                && let Some(end) = line[start + 1..].find('"').map(|e| start + 1 + e)
                && end > start + 1
            {
                out.insert(line[start + 1..end].to_owned());
            }
        }
        out
    }

    fn disabled_labels() -> std::collections::HashSet<String> {
        let target = format!("gui/{}", uid());
        Command::new("/bin/launchctl")
            .args(["print-disabled", &target])
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| {
                parse_disabled_services(&String::from_utf8_lossy(&output.stdout))
            })
            .unwrap_or_default()
    }

    /// The job label of the plist at `path`: its `Label` key, else the
    /// file stem (launchd labels are conventionally the file name).
    fn label_of(path: &Path) -> String {
        read_plist(path)
            .and_then(|value| {
                value
                    .get("Label")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .or_else(|| {
                path.file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
            })
            .unwrap_or_default()
    }

    fn dirs() -> Vec<(&'static str, bool, PathBuf)> {
        let mut out = Vec::new();
        if let Some(home) = std::env::var_os("HOME") {
            out.push((
                USER_AGENT_LOCATION,
                false,
                PathBuf::from(home).join("Library").join("LaunchAgents"),
            ));
        }
        out.push((
            AGENT_LOCATION,
            true,
            PathBuf::from("/Library/LaunchAgents"),
        ));
        out.push((
            DAEMON_LOCATION,
            true,
            PathBuf::from("/Library/LaunchDaemons"),
        ));
        out
    }

    /// The plist as JSON via the built-in plutil; None when it cannot be
    /// converted (the entry is still listed from its file name).
    fn read_plist(file: &Path) -> Option<Value> {
        let output = Command::new("/usr/bin/plutil")
            .args(["-convert", "json", "-o", "-"])
            .arg(file)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        serde_json::from_slice(&output.stdout).ok()
    }

    fn quote(arg: &str) -> String {
        if arg.is_empty() || arg.contains([' ', '\t', '"']) {
            format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            arg.to_owned()
        }
    }

    fn plist_files(dir: &Path) -> Vec<PathBuf> {
        let Ok(read) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut files: Vec<PathBuf> = read
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("plist"))
            })
            .collect();
        files.sort();
        files
    }

    fn item_from_plist(
        location: &'static str,
        machine: bool,
        file: &Path,
        disabled_labels: &std::collections::HashSet<String>,
    ) -> StartupItem {
        let file_name = file
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stem = file
            .file_stem()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let base = StartupItem {
            id: format!("{location}|{file_name}"),
            name: stem.clone(),
            entry: file_name,
            command: String::new(),
            path: None,
            location,
            machine,
            enabled: true,
            blocked: None,
            exists: false,
            publisher: None,
            description: None,
            icon: None,
        };
        let Some(value) = read_plist(file).filter(Value::is_object) else {
            // ponytail: an unreadable plist still names a startup entry;
            // list it with its own path as the command. The file stem
            // stands in for its label in the disabled-overrides check.
            return StartupItem {
                command: file.to_string_lossy().into_owned(),
                enabled: !disabled_labels.contains(&stem),
                ..base
            };
        };
        let arguments: Vec<String> = value
            .get("ProgramArguments")
            .and_then(Value::as_array)
            .map(|args| {
                args.iter()
                    .filter_map(|arg| arg.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let program = value
            .get("Program")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| arguments.first().cloned());
        let command = if arguments.is_empty() {
            program.clone().unwrap_or_default()
        } else {
            arguments.iter().map(|arg| quote(arg)).collect::<Vec<_>>().join(" ")
        };
        // Enabled needs both keys: the plist's `Disabled` and launchd's
        // per-label override (`launchctl disable` keeps its set outside
        // the plist and survives edits to it).
        let disabled = value
            .get("Disabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let label = value
            .get("Label")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| stem.clone());
        StartupItem {
            name: label.clone(),
            exists: program.as_deref().is_some_and(|path| Path::new(path).is_file()),
            enabled: !disabled && !disabled_labels.contains(&label),
            command,
            path: program,
            ..base
        }
    }

    pub fn list(_meta: &MetaStore) -> Vec<StartupItem> {
        // One `print-disabled` read for the whole list.
        let disabled_labels = disabled_labels();
        let mut out = Vec::new();
        for (location, machine, dir) in dirs() {
            for file in plist_files(&dir) {
                out.push(item_from_plist(location, machine, &file, &disabled_labels));
            }
        }
        out
    }

    /// The file an ID (`<location>|<file name>`) names, and whether it is a
    /// machine-scope plist a standard user may not change. Only a plain
    /// plist file name inside its own directory resolves.
    fn locate(id: &str) -> Result<(bool, PathBuf), ActionError> {
        let (location, name) = id.split_once('|').ok_or(ActionError::NotFound)?;
        if !matches!(location, USER_AGENT_LOCATION | AGENT_LOCATION | DAEMON_LOCATION) {
            return Err(ActionError::NotFound);
        }
        if matches!(name, "" | "." | "..")
            || name.contains(['\\', '/', ':', '\0'])
            || !name.to_lowercase().ends_with(".plist")
        {
            return Err(ActionError::Refused);
        }
        let (_, machine, dir) = dirs()
            .into_iter()
            .find(|(loc, _, _)| *loc == location)
            .ok_or(ActionError::NotFound)?;
        let path = dir.join(name);
        if !path.is_file() {
            return Err(ActionError::NotFound);
        }
        Ok((machine, path))
    }

    fn plutil_failed(output: &std::process::Output, event: &'static str) -> ActionError {
        crate::diagnostics::warn(
            event,
            format!("exit={}", output.status.code().unwrap_or(-1)),
        );
        let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
        if stderr.contains("permission") || stderr.contains("not permitted") {
            ActionError::AccessDenied
        } else {
            ActionError::Failed
        }
    }

    pub fn set_enabled(id: &str, enabled: bool) -> Result<(), ActionError> {
        let (machine, path) = locate(id)?;
        if machine {
            return Err(ActionError::AccessDenied);
        }
        let value = if enabled { "NO" } else { "YES" };
        let output = Command::new("/usr/bin/plutil")
            .args(["-replace", "Disabled", "-bool", value])
            .arg(&path)
            .output()
            .map_err(|error| io_error(&error))?;
        if !output.status.success() {
            return Err(plutil_failed(&output, "startup plutil set Disabled"));
        }
        // The plist override alone does not change a job launchd has
        // already loaded (or not loaded): keep its per-label override
        // in step. A job that is not loaded refuses the call; that
        // refusal is ignored because the plist now carries the state
        // for the next load.
        let label = label_of(&path);
        if !label.is_empty() {
            let verb = if enabled { "enable" } else { "disable" };
            let target = format!("gui/{}/{label}", uid());
            let _ = Command::new("/bin/launchctl")
                .args([verb, &target])
                .output();
        }
        Ok(())
    }

    pub fn delete(id: &str) -> Result<(), ActionError> {
        let (machine, path) = locate(id)?;
        if machine {
            return Err(ActionError::AccessDenied);
        }
        // ponytail: the plist file goes. A job launchd has already loaded
        // keeps running until it is unloaded or the machine restarts.
        std::fs::remove_file(&path).map_err(|error| io_error(&error))
    }
}

#[cfg(target_os = "macos")]
pub use macos_native::{delete, list, set_enabled};

#[cfg(target_os = "linux")]
mod linux_native {
    use std::path::{Path, PathBuf};

    use super::StartupItem;
    use crate::actions::ActionError;
    use crate::meta::MetaStore;

    // ponytail: the XDG autostart directories. The user's own
    // `~/.config/autostart` is the only directory a standard user
    // may change; `/etc/xdg/autostart` applies to every user
    // (machine = true) and a user entry shadows it by file name.
    const USER_AUTOSTART_LOCATION: &str = "userAutostart";
    const SYSTEM_AUTOSTART_LOCATION: &str = "systemAutostart";

    fn io_error(error: &std::io::Error) -> ActionError {
        match error.kind() {
            std::io::ErrorKind::PermissionDenied => ActionError::AccessDenied,
            std::io::ErrorKind::NotFound => ActionError::NotFound,
            _ => ActionError::Failed,
        }
    }

    fn config_home() -> PathBuf {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg);
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".config");
        }
        PathBuf::from(".config")
    }

    fn user_dir() -> PathBuf {
        config_home().join("autostart")
    }

    fn system_dir() -> PathBuf {
        PathBuf::from("/etc/xdg/autostart")
    }

    /// The `[Desktop Entry]` keys of one `.desktop` file. Localized
    /// keys (`Name[fr]`) are ignored: the unlocalized key is kept.
    #[derive(Default)]
    struct DesktopEntry {
        name: Option<String>,
        exec: Option<String>,
        hidden: bool,
    }

    fn parse_desktop(text: &str) -> DesktopEntry {
        let mut entry = DesktopEntry::default();
        let mut in_entry = false;
        for raw in text.lines() {
            let line = raw.trim();
            if line.starts_with('[') {
                in_entry = line == "[Desktop Entry]";
                continue;
            }
            if !in_entry {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "Name" if entry.name.is_none() => entry.name = Some(value.to_owned()),
                "Exec" if entry.exec.is_none() => entry.exec = Some(value.to_owned()),
                "Hidden" => {
                    entry.hidden = value.eq_ignore_ascii_case("true");
                }
                _ => {}
            }
        }
        entry
    }

    /// The first token of an `Exec` line (its program). Field codes
    /// (`%f` and friends) belong to later tokens, so they never
    /// reach the path.
    fn exec_program(exec: &str) -> Option<String> {
        let mut chars = exec.trim().chars().peekable();
        let mut token = String::new();
        let mut quoted = false;
        while let Some(c) = chars.next() {
            match c {
                '\\' if quoted => {
                    if let Some(next) = chars.next() {
                        token.push(next);
                    }
                }
                '"' => quoted = !quoted,
                c if !quoted && c.is_whitespace() => break,
                c => token.push(c),
            }
        }
        (!token.is_empty()).then_some(token)
    }

    fn is_masked(path: &Path) -> bool {
        std::fs::read_link(path).is_ok_and(|target| target == Path::new("/dev/null"))
    }

    fn desktop_files(dir: &Path) -> Vec<PathBuf> {
        let Ok(read) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut files: Vec<PathBuf> = read
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("desktop"))
            })
            .collect();
        files.sort();
        files
    }

    fn item_from_desktop(
        location: &'static str,
        machine: bool,
        file: &Path,
        enabled: bool,
    ) -> StartupItem {
        let file_name = file
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stem = file
            .file_stem()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let parsed = std::fs::read_to_string(file)
            .map(|text| parse_desktop(&text))
            .unwrap_or_default();
        let command = parsed.exec.clone().unwrap_or_default();
        let program = exec_program(&command);
        StartupItem {
            id: format!("{location}|{file_name}"),
            name: parsed.name.unwrap_or(stem),
            entry: file_name,
            command,
            exists: program
                .as_deref()
                .is_some_and(|path| Path::new(path).is_file()),
            path: program,
            location,
            machine,
            enabled,
            blocked: None,
            publisher: None,
            description: None,
            icon: None,
        }
    }

    pub fn list(_meta: &MetaStore) -> Vec<StartupItem> {
        // The union of both directories by file name, the user copy
        // shadowing the system one (the XDG override rule). Enabled
        // is the effective entry's `Hidden` and the masked-symlink
        // state: a `/dev/null` symlink in the user directory masks
        // the entry outright.
        let mut out = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for file in desktop_files(&user_dir()) {
            let masked = is_masked(&file);
            let parsed_hidden = !masked
                && std::fs::read_to_string(&file)
                    .map(|text| parse_desktop(&text).hidden)
                    .unwrap_or(false);
            if let Some(name) = file.file_name() {
                seen.insert(name.to_string_lossy().into_owned());
            }
            out.push(item_from_desktop(
                USER_AUTOSTART_LOCATION,
                false,
                &file,
                !masked && !parsed_hidden,
            ));
        }
        for file in desktop_files(&system_dir()) {
            let name = file
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            if seen.contains(&name) {
                continue;
            }
            let hidden = std::fs::read_to_string(&file)
                .map(|text| parse_desktop(&text).hidden)
                .unwrap_or(false);
            out.push(item_from_desktop(
                SYSTEM_AUTOSTART_LOCATION,
                true,
                &file,
                !hidden,
            ));
        }
        out
    }

    /// The file names an ID (`<location>|<file name>`) names in both
    /// directories. Only a plain `.desktop` file name resolves.
    fn locate(id: &str) -> Result<(bool, PathBuf, PathBuf), ActionError> {
        let (location, name) = id.split_once('|').ok_or(ActionError::NotFound)?;
        let machine = match location {
            USER_AUTOSTART_LOCATION => false,
            SYSTEM_AUTOSTART_LOCATION => true,
            _ => return Err(ActionError::NotFound),
        };
        if matches!(name, "" | "." | "..")
            || name.contains(['\\', '/', ':', '\0'])
            || !name.to_lowercase().ends_with(".desktop")
        {
            return Err(ActionError::Refused);
        }
        Ok((machine, user_dir().join(name), system_dir().join(name)))
    }

    /// Sets `Hidden=<true|false>` in the `[Desktop Entry]` section of
    /// `path`, replacing the existing line or inserting one after
    /// the section header. Other lines are preserved verbatim.
    fn set_hidden(path: &Path, hidden: bool) -> Result<(), ActionError> {
        let text = std::fs::read_to_string(path).map_err(|e| io_error(&e))?;
        let want = if hidden { "true" } else { "false" };
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        let mut section_at: Option<usize> = None;
        let mut hidden_at: Option<usize> = None;
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                if trimmed == "[Desktop Entry]" && section_at.is_none() {
                    section_at = Some(i);
                }
                continue;
            }
            if section_at.is_some()
                && hidden_at.is_none()
                && trimmed
                    .split_once('=')
                    .is_some_and(|(key, _)| key.trim() == "Hidden")
            {
                hidden_at = Some(i);
            }
        }
        let new_line = format!("Hidden={want}");
        match hidden_at {
            Some(at) => lines[at] = new_line,
            None => match section_at {
                Some(at) => lines.insert(at + 1, new_line),
                None => {
                    lines.insert(0, "[Desktop Entry]".to_owned());
                    lines.insert(1, new_line);
                }
            },
        }
        let mut body = lines.join("\n");
        body.push('\n');
        std::fs::write(path, body).map_err(|e| io_error(&e))
    }

    pub fn set_enabled(id: &str, enabled: bool) -> Result<(), ActionError> {
        let (_machine, user_file, system_file) = locate(id)?;
        let user_masked = is_masked(&user_file);
        let user_exists = std::fs::symlink_metadata(&user_file).is_ok();
        let system_exists = system_file.is_file();
        if enabled {
            if user_masked {
                // Unmasking is removing the `/dev/null` symlink; any
                // system entry it masked comes back enabled.
                return std::fs::remove_file(&user_file).map_err(|e| io_error(&e));
            }
            if user_exists {
                // A user-owned file keeps its customizations: clear
                // its Hidden flag instead of deleting the file.
                return set_hidden(&user_file, false);
            }
            if system_exists {
                // Already enabled (no user override).
                return Ok(());
            }
            return Err(ActionError::NotFound);
        }
        // Disabling.
        if user_exists && !user_masked {
            return set_hidden(&user_file, true);
        }
        if user_masked {
            return Ok(());
        }
        if system_exists {
            // Shadow the system entry with a user copy carrying
            // Hidden=true (the file content is the system entry's).
            let dir = user_dir();
            std::fs::create_dir_all(&dir).map_err(|e| io_error(&e))?;
            std::fs::copy(&system_file, &user_file).map_err(|e| io_error(&e))?;
            return set_hidden(&user_file, true);
        }
        Err(ActionError::NotFound)
    }

    pub fn delete(id: &str) -> Result<(), ActionError> {
        let (_machine, user_file, system_file) = locate(id)?;
        // Only the user copy may be removed. Deleting it on a system
        // entry un-shadows that entry; deleting a system-only entry
        // needs administrator rights.
        if std::fs::symlink_metadata(&user_file).is_ok() {
            return std::fs::remove_file(&user_file).map_err(|e| io_error(&e));
        }
        if system_file.is_file() {
            return Err(ActionError::AccessDenied);
        }
        Err(ActionError::NotFound)
    }

    #[cfg(test)]
    mod tests {
        use super::{exec_program, parse_desktop};

        #[test]
        fn parses_desktop_entry_keys_and_program() {
            let parsed = parse_desktop(
                "[Desktop Entry]\nName=Example App\nExec=\"/opt/my app/run\" --flag %u\nHidden=true\n\n[Other]\nName=Wrong\n",
            );
            assert_eq!(parsed.name.as_deref(), Some("Example App"));
            assert!(parsed.hidden);
            assert_eq!(exec_program(parsed.exec.as_deref().unwrap()), Some("/opt/my app/run".into()));
            assert_eq!(exec_program("foo --bar"), Some("foo".into()));
            assert_eq!(exec_program(""), None);
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_native::{delete, list, set_enabled};

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::macos_native::parse_disabled_services;

    #[test]
    fn disabled_services_parse_tolerantly() {
        let text = "\n\t{\n\t\t\"com.example.off\" => disabled\n\t\t\"com.example.on\" => enabled\n\t\tweird line\n\t\t\"com.example.also-off\" => disabled\n\t}\n";
        let set = parse_disabled_services(text);
        assert!(set.contains("com.example.off"));
        assert!(set.contains("com.example.also-off"));
        assert!(!set.contains("com.example.on"));
        assert_eq!(set.len(), 2);
        assert!(parse_disabled_services("").is_empty());
        assert!(parse_disabled_services("garbage\n").is_empty());
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::native::*;
    use super::*;
    use crate::util::wide;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ, RegQueryValueExW, RegSetValueExW,
    };
    use windows::core::PCWSTR;

    #[test]
    fn a_task_id_is_told_by_the_location_the_actions_route_by() {
        for location in TASK_LOCATIONS {
            let id = format!(r"{location}|\Contoso\Updater");
            assert!(is_task_id(&id), "{id}");
            assert!(scheduled::is_task_location(id.split_once('|').unwrap().0));
        }
        for id in [
            "hkcuRun|Updater",
            "userFolder|Updater.lnk",
            "package|Contoso.Updater_8wekyb3d8bbwe|Updater",
            "Updater|userTask",
            "userTask",
        ] {
            assert!(!is_task_id(id), "{id}");
        }
    }

    #[test]
    fn command_separators_preserve_quoted_and_unquoted_paths() {
        let dir = std::env::temp_dir().join(unique("argus startup "));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("Contoso Tool.exe");
        std::fs::write(&path, []).unwrap();
        let exe = path.to_str().unwrap();
        let quoted = exe_from_command_with_path(&format!("\"{exe}\" /arg"), None);
        let spaced = exe_from_command_with_path(&format!("{exe} /arg"), None);
        let tabbed = exe_from_command_with_path(&format!("{exe}\t/arg"), None);
        std::fs::remove_dir_all(dir).unwrap();
        for result in [quoted, spaced, tabbed] {
            assert_eq!(result.as_deref(), Some(exe));
        }
        assert_eq!(
            exe_from_command_with_path("ContosoMissing.exe\t/arg", None).as_deref(),
            Some("ContosoMissing.exe")
        );
    }

    #[test]
    fn bare_commands_search_path_in_order_with_optional_exe_extension() {
        let dir = std::env::temp_dir().join(unique("argus-path-"));
        let first = dir.join("first");
        let second = dir.join("second");
        for folder in [&first, &second] {
            std::fs::create_dir_all(folder).unwrap();
            std::fs::write(folder.join("ContosoTool.exe"), []).unwrap();
        }
        let search = std::env::join_paths([first.clone(), second]).unwrap();
        let found = [
            "ContosoTool",
            "ContosoTool.exe /arg",
            "\"ContosoTool.exe\" /arg",
        ]
        .map(|cmd| exe_from_command_with_path(cmd, Some(&search)));
        let missing = exe_from_command_with_path("ContosoMissing.exe /arg", Some(&search));
        std::fs::remove_dir_all(dir).unwrap();
        for result in found {
            assert_eq!(
                result.as_deref().map(std::path::Path::new),
                Some(first.join("ContosoTool.exe").as_path())
            );
        }
        assert_eq!(missing.as_deref(), Some("ContosoMissing.exe"));
    }

    #[test]
    fn startup_names_prefer_program_metadata_without_losing_shortcut_names() {
        assert_eq!(
            display_name(
                "MicrosoftEdgeAutoLaunch_random",
                false,
                Some("Microsoft Edge"),
                Some(r"C:\Apps\msedge.exe")
            ),
            "Microsoft Edge"
        );
        assert_eq!(
            display_name("internal-id", false, None, Some(r"C:\Apps\Example.exe")),
            "Example.exe"
        );
        assert_eq!(
            display_name(
                "Launch hidden.LNK",
                true,
                Some("Example"),
                Some(r"C:\Apps\Example.exe")
            ),
            "Launch hidden"
        );
        assert_eq!(display_name("Value.lnk", false, None, None), "Value.lnk");
        assert_eq!(
            display_name("Missing app", false, Some(" "), None),
            "Missing app"
        );
    }

    /// A name no entry has, and none of another test run.
    fn unique(prefix: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |time| time.subsec_nanos());
        format!("{prefix}{}x{nanos}", std::process::id())
    }

    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

    /// Deletes a value of the test's own, whatever became of it.
    struct Cleanup(String, String);

    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = delete_value(HKEY_CURRENT_USER, &self.0, &self.1);
        }
    }

    fn value_exists(path: &str, name: &str) -> bool {
        let Some(key) = open_key(HKEY_CURRENT_USER, path, KEY_READ) else {
            return false;
        };
        let name = wide(name);
        let result =
            unsafe { RegQueryValueExW(key.0, PCWSTR(name.as_ptr()), None, None, None, None) };
        result == ERROR_SUCCESS
    }

    /// A Run value of the test's own, disabled so that it has a switch too,
    /// goes with its switch; deleting it again says it is gone.
    #[test]
    fn a_run_entry_is_deleted_with_its_switch() {
        let name = unique("Argus test entry ");
        let switch = format!(r"{APPROVED}\Run");
        let _value = Cleanup(RUN.into(), name.clone());
        let _switch = Cleanup(switch.clone(), name.clone());
        let command = wide(r#""C:\Windows\System32\cmd.exe" /c exit"#);
        let key = open_key(HKEY_CURRENT_USER, RUN, KEY_SET_VALUE).expect("Run key");
        unsafe {
            RegSetValueExW(
                key.0,
                PCWSTR(wide(&name).as_ptr()),
                None,
                REG_SZ,
                Some(std::slice::from_raw_parts(
                    command.as_ptr().cast(),
                    command.len() * 2,
                )),
            )
        }
        .ok()
        .expect("test value");
        drop(key);
        let id = format!("hkcuRun|{name}");
        set_enabled(&id, false).expect("switch");
        assert!(value_exists(RUN, &name) && value_exists(&switch, &name));

        delete(&id).expect("deleted");
        assert!(!value_exists(RUN, &name), "the entry is gone");
        assert!(!value_exists(&switch, &name), "and its switch");
        assert!(matches!(delete(&id), Err(ActionError::NotFound)));
    }

    #[test]
    fn entries_for_all_users_need_administrator_rights_and_packages_stay() {
        // Never there, so nothing is deleted either way: without the rights
        // the key does not open, with them the value is not found.
        let result = delete(&format!("hklmRun|{}", unique("Argus missing ")));
        if crate::privilege::is_elevated() {
            assert!(matches!(result, Err(ActionError::NotFound)));
        } else {
            assert!(matches!(result, Err(ActionError::AccessDenied)));
        }
        assert!(matches!(
            delete("package|Some.App!Task"),
            Err(ActionError::Refused)
        ));
        assert!(matches!(
            delete("elsewhere|name"),
            Err(ActionError::NotFound)
        ));
        assert!(matches!(delete("no separator"), Err(ActionError::NotFound)));
    }

    /// A folder of the test's own with a file in it, taken apart afterwards
    /// whatever its permissions became.
    struct Folder(std::path::PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::process::Command::new("icacls")
                .arg(&self.0)
                .args(["/reset", "/t", "/q"])
                .output();
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn folder_with(file: &str) -> Folder {
        let folder = std::env::temp_dir().join(unique("argus-startup-"));
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join(file), "test").unwrap();
        Folder(folder)
    }

    #[test]
    fn a_startup_file_goes_and_only_by_its_own_name() {
        let folder = folder_with("Test app.lnk");
        for name in ["", ".", "..", r"..\Test app.lnk", "a/b", "C:x", "x\0y"] {
            assert!(matches!(
                remove_file(&folder.0, name, false),
                Err(ActionError::Refused)
            ));
        }
        assert!(matches!(
            remove_file(&folder.0, "Other.lnk", false),
            Err(ActionError::NotFound)
        ));
        remove_file(&folder.0, "Test app.lnk", false).expect("deleted");
        assert!(!folder.0.join("Test app.lnk").exists());
    }

    /// A file nobody may delete is refused as access denied, with no window
    /// shown to ask.
    #[test]
    fn a_startup_file_without_the_rights_is_access_denied() {
        let folder = folder_with("Locked.lnk");
        // Everyone (S-1-1-0) is denied deleting the file and the folder's
        // children.
        for (path, right) in [
            (folder.0.join("Locked.lnk"), "*S-1-1-0:(D)"),
            (folder.0.clone(), "*S-1-1-0:(DC)"),
        ] {
            let status = std::process::Command::new("icacls")
                .arg(&path)
                .args(["/deny", right, "/q"])
                .status()
                .expect("icacls");
            assert!(status.success());
        }
        let result = remove_file(&folder.0, "Locked.lnk", true);
        assert!(
            matches!(result, Err(ActionError::AccessDenied)),
            "{result:?}"
        );
        assert!(folder.0.join("Locked.lnk").exists());
    }

    /// A file deleted goes to the Recycle Bin. On demand only, as it passes
    /// through the account's Recycle Bin: the entry it leaves there, found
    /// by the folder's unique name, is removed afterwards.
    #[test]
    #[ignore = "uses the account's Recycle Bin"]
    fn a_startup_file_goes_to_the_recycle_bin() {
        let folder = folder_with("Recycled.lnk");
        remove_file(&folder.0, "Recycled.lnk", true).expect("recycled");
        assert!(!folder.0.join("Recycled.lnk").exists());

        // `$I…` records the original path (UTF-16) of the `$R…` beside it.
        let mark = folder.0.file_name().unwrap().to_string_lossy().into_owned();
        let mark = mark
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let drive = folder.0.components().next().unwrap().as_os_str().to_owned();
        let bin = std::path::PathBuf::from(format!(r"{}\$Recycle.Bin", drive.to_string_lossy()));
        let mut found = 0;
        for account in std::fs::read_dir(&bin).unwrap().flatten() {
            let Ok(entries) = std::fs::read_dir(account.path()) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let Some(rest) = name.strip_prefix("$I") else {
                    continue;
                };
                let record = std::fs::read(entry.path()).unwrap_or_default();
                if record.windows(mark.len()).any(|window| window == mark) {
                    std::fs::remove_file(entry.path()).unwrap();
                    std::fs::remove_file(account.path().join(format!("$R{rest}"))).unwrap();
                    found += 1;
                }
            }
        }
        assert_eq!(found, 1, "the file is in the Recycle Bin, once");
    }
}
