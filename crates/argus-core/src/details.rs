//! On-demand details for a single process (too costly to collect for all).

use serde::{Deserialize, Serialize};

use crate::meta::VersionInfo;

/// The integrity level of a process's token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Integrity {
    Untrusted,
    Low,
    Medium,
    MediumPlus,
    High,
    System,
    Protected,
}

impl Integrity {
    /// The name the level is told by.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::MediumPlus => "mediumPlus",
            Self::High => "high",
            Self::System => "system",
            Self::Protected => "protected",
        }
    }
}

/// The machine a process's code runs as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Architecture {
    X64,
    X86,
    Arm64,
    Arm,
}

impl Architecture {
    /// The name the architecture is told by.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::X86 => "x86",
            Self::Arm64 => "arm64",
            Self::Arm => "arm",
        }
    }
}

/// A process's priority class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PriorityClass {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
    Realtime,
}

impl PriorityClass {
    /// The name the class is told by.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::BelowNormal => "belowNormal",
            Self::Normal => "normal",
            Self::AboveNormal => "aboveNormal",
            Self::High => "high",
            Self::Realtime => "realtime",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProcessDetails {
    pub pid: u32,
    /// False when the process could not be opened (usually needs admin).
    pub accessible: bool,
    pub command_line: Option<String>,
    pub user: Option<String>,
    pub integrity: Option<Integrity>,
    pub elevated: Option<bool>,
    pub architecture: Option<Architecture>,
    pub priority_class: Option<PriorityClass>,
    pub version: VersionInfo,
}

#[cfg(windows)]
mod native {
    use windows::Wdk::System::Threading::{
        NtQueryInformationProcess, ProcessCommandLineInformation,
    };
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, LookupAccountSidW, PSID,
        SID_NAME_USE, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
        TOKEN_USER, TokenElevation, TokenIntegrityLevel, TokenUser,
    };
    use windows::Win32::System::SystemInformation::{
        IMAGE_FILE_MACHINE, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
        IMAGE_FILE_MACHINE_ARMNT, IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_UNKNOWN,
    };
    use windows::Win32::System::Threading::{
        GetPriorityClass, IsWow64Process2, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    use windows::core::{PCWSTR, PWSTR};

    use super::{Architecture, Integrity, PriorityClass, ProcessDetails};
    use crate::meta::version_info;
    use crate::nt::{
        STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH, UnicodeString,
    };
    use crate::util::{AlignedBuf, OwnedHandle, from_wide};

    pub fn query(pid: u32, path: Option<&str>) -> ProcessDetails {
        let mut d = ProcessDetails {
            pid,
            version: path.map(version_info).unwrap_or_default(),
            ..Default::default()
        };
        let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
        else {
            return d;
        };
        let handle = OwnedHandle(handle);
        d.accessible = true;
        d.command_line = command_line(handle.0);
        d.architecture = architecture(handle.0);
        d.priority_class = priority_class(handle.0);

        let mut token = HANDLE::default();
        if unsafe { OpenProcessToken(handle.0, TOKEN_QUERY, &mut token) }.is_ok() {
            let token = OwnedHandle(token);
            d.user = token_user(token.0);
            d.integrity = token_integrity(token.0);
            d.elevated = token_elevated(token.0);
        }
        d
    }

    /// One process's executable path, on its own.
    pub fn image_path_of(pid: u32) -> Option<String> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let handle = OwnedHandle(handle);
        let mut image = vec![0u16; 32768];
        let mut len = image.len() as u32;
        unsafe {
            QueryFullProcessImageNameW(
                handle.0,
                PROCESS_NAME_WIN32,
                PWSTR(image.as_mut_ptr()),
                &mut len,
            )
        }
        .ok()?;
        Some(String::from_utf16_lossy(&image[..len as usize]))
    }

    pub(crate) fn command_line(process: HANDLE) -> Option<String> {
        let mut buf = AlignedBuf::with_capacity(1024);
        for _ in 0..3 {
            let mut needed = 0u32;
            let status = unsafe {
                NtQueryInformationProcess(
                    process,
                    ProcessCommandLineInformation,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut needed,
                )
            };
            match status.0 {
                STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL | STATUS_BUFFER_OVERFLOW => {
                    if needed > 128 * 1024 {
                        return None;
                    }
                    buf.grow_to(needed as usize + 16);
                }
                s if s < 0 => return None,
                _ => {
                    // The result is a UNICODE_STRING pointing into the same buffer.
                    let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
                    let s = unsafe { us.to_string_lossy() };
                    return (!s.is_empty()).then_some(s);
                }
            }
        }
        None
    }

    pub(crate) fn architecture(process: HANDLE) -> Option<Architecture> {
        let mut proc_machine = IMAGE_FILE_MACHINE::default();
        let mut native_machine = IMAGE_FILE_MACHINE::default();
        unsafe { IsWow64Process2(process, &mut proc_machine, Some(&mut native_machine)) }.ok()?;
        let machine = if proc_machine == IMAGE_FILE_MACHINE_UNKNOWN {
            native_machine
        } else {
            proc_machine
        };
        Some(match machine {
            IMAGE_FILE_MACHINE_AMD64 => Architecture::X64,
            IMAGE_FILE_MACHINE_I386 => Architecture::X86,
            IMAGE_FILE_MACHINE_ARM64 => Architecture::Arm64,
            IMAGE_FILE_MACHINE_ARMNT => Architecture::Arm,
            _ => return None,
        })
    }

    /// Whether the process token is elevated; None when the token can't be read.
    pub(crate) fn elevated(process: HANDLE) -> Option<bool> {
        let mut token = HANDLE::default();
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.ok()?;
        let token = OwnedHandle(token);
        token_elevated(token.0)
    }

    fn priority_class(process: HANDLE) -> Option<PriorityClass> {
        Some(match unsafe { GetPriorityClass(process) } {
            0x40 => PriorityClass::Idle,
            0x4000 => PriorityClass::BelowNormal,
            0x20 => PriorityClass::Normal,
            0x8000 => PriorityClass::AboveNormal,
            0x80 => PriorityClass::High,
            0x100 => PriorityClass::Realtime,
            _ => return None,
        })
    }

    fn token_info(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Option<AlignedBuf> {
        let mut len = 0u32;
        let _ = unsafe { GetTokenInformation(token, class, None, 0, &mut len) };
        if len == 0 {
            return None;
        }
        let mut buf = AlignedBuf::with_capacity(len as usize);
        unsafe { GetTokenInformation(token, class, Some(buf.as_mut_ptr()), len, &mut len) }.ok()?;
        Some(buf)
    }

    fn token_user(token: HANDLE) -> Option<String> {
        let buf = token_info(token, TokenUser)?;
        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        account_name(user.User.Sid)
    }

    fn account_name(sid: PSID) -> Option<String> {
        let mut name = [0u16; 256];
        let mut domain = [0u16; 256];
        let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
        let mut use_ = SID_NAME_USE::default();
        unsafe {
            LookupAccountSidW(
                PCWSTR::null(),
                sid,
                Some(PWSTR(name.as_mut_ptr())),
                &mut name_len,
                Some(PWSTR(domain.as_mut_ptr())),
                &mut domain_len,
                &mut use_,
            )
        }
        .ok()?;
        let (name, domain) = (from_wide(&name), from_wide(&domain));
        Some(if domain.is_empty() {
            name
        } else {
            format!(r"{domain}\{name}")
        })
    }

    fn token_integrity(token: HANDLE) -> Option<Integrity> {
        let buf = token_info(token, TokenIntegrityLevel)?;
        let label = unsafe { &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
        let sid = label.Label.Sid;
        let rid = unsafe {
            let count = *GetSidSubAuthorityCount(sid);
            if count == 0 {
                return None;
            }
            *GetSidSubAuthority(sid, count as u32 - 1)
        };
        Some(match rid {
            r if r < 0x1000 => Integrity::Untrusted,
            r if r < 0x2000 => Integrity::Low,
            r if r < 0x2100 => Integrity::Medium,
            r if r < 0x3000 => Integrity::MediumPlus,
            r if r < 0x4000 => Integrity::High,
            r if r < 0x5000 => Integrity::System,
            _ => Integrity::Protected,
        })
    }

    fn token_elevated(token: HANDLE) -> Option<bool> {
        let buf = token_info(token, TokenElevation)?;
        let e = unsafe { &*(buf.as_ptr() as *const TOKEN_ELEVATION) };
        Some(e.TokenIsElevated != 0)
    }
}

#[cfg(windows)]
pub use native::*;

#[cfg(target_os = "macos")]
mod native_macos {
    use std::ffi::CStr;

    use super::{PriorityClass, ProcessDetails};

    fn bsd_info(pid: u32) -> Option<libc::proc_bsdinfo> {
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
        (n == size_of::<libc::proc_bsdinfo>() as libc::c_int && info.pbi_pid == pid as u32)
            .then_some(info)
    }

    pub fn query(pid: u32, _path: Option<&str>) -> ProcessDetails {
        let mut d = ProcessDetails {
            pid,
            ..Default::default()
        };
        let Some(bsd) = bsd_info(pid) else {
            // TBSDINFO refused (another user's process): the uid is
            // still in the KERN_PROC roster, so the user can be named
            // even though the process stays inaccessible.
            d.user = roster_uid(pid).and_then(user_name);
            return d;
        };
        d.accessible = true;
        d.command_line = command_line(pid);
        d.user = user_name(bsd.pbi_uid);
        d.priority_class = nice_of(pid).map(priority_class);
        // ponytail: integrity, elevation and architecture have no macOS
        // source in this model (no token levels, no PE machine types), and
        // version_info reads Windows PE resources. They stay unknown rather
        // than simulated. Ceiling: fill architecture from `proc_pidinfo`
        // CPU type ever only if the model grows a use for it.
        d
    }

    /// One process's executable path, on its own (`proc_pidpath`).
    pub fn image_path_of(pid: u32) -> Option<String> {
        let pid = libc::pid_t::try_from(pid).ok()?;
        if pid <= 0 {
            return None;
        }
        let mut buf = vec![0u8; 4096];
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        let bytes = &buf[..(n as usize).min(buf.len())];
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }

    /// The full argument list via `KERN_PROCARGS2` (CTL_KERN=1, id 49):
    /// an `int` argc, the executable path as a C string, zero padding up to
    /// the first argument, then argc NUL-separated argument strings.
    fn command_line(pid: u32) -> Option<String> {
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
        // Skip argc, then the executable path string.
        let mut pos = cstring_end(size_of::<libc::c_int>())? + 1;
        // Arguments follow the padding zeros after the executable path.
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
        (!args.is_empty()).then(|| args.join(" "))
    }

    /// Real uid from `KERN_PROC_PID`: `kp_eproc.e_pcred.p_ruid` at
    /// byte 392 of the 648-byte kinfo (extern_proc 296 + eproc 16 +
    /// the 72-byte pcred lock + the 8-byte ucred pointer; verified
    /// against the SDK headers). The roster answers for every pid,
    /// unlike TBSDINFO.
    fn roster_uid(pid: u32) -> Option<libc::uid_t> {
        let mut mib: [libc::c_int; 4] = [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            libc::pid_t::try_from(pid).ok()?,
        ];
        let mut buf = vec![0u8; 648];
        let mut len = buf.len();
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                4,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || len < 396 {
            return None;
        }
        buf.get(392..396)
            .map(|bytes| u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
    }

    fn user_name(uid: libc::uid_t) -> Option<String> {
        let pw = unsafe { libc::getpwuid(uid) };
        if pw.is_null() {
            return None;
        }
        let name = unsafe { CStr::from_ptr((*pw).pw_name) }
            .to_string_lossy()
            .into_owned();
        (!name.is_empty()).then_some(name)
    }

    fn nice_of(pid: u32) -> Option<libc::c_int> {
        // SAFETY of the errno reset: -1 is a valid nice value, so clear
        // errno first and only treat -1 as failure when errno says so.
        unsafe { *libc::__error() = 0 };
        let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, pid as libc::id_t) };
        if nice == -1 && unsafe { *libc::__error() } != 0 {
            return None;
        }
        Some(nice)
    }

    /// The same bands `actions::Priority::from_nice` uses on macOS.
    ///
    /// ponytail: nice-to-class thresholds live in two places (actions and
    /// here) because the enums differ; unify if a third reader appears.
    fn priority_class(nice: libc::c_int) -> PriorityClass {
        if nice <= -16 {
            PriorityClass::Realtime
        } else if nice <= -8 {
            PriorityClass::High
        } else if nice < 0 {
            PriorityClass::AboveNormal
        } else if nice == 0 {
            PriorityClass::Normal
        } else if nice <= 14 {
            PriorityClass::BelowNormal
        } else {
            PriorityClass::Idle
        }
    }
}

#[cfg(target_os = "macos")]
pub use native_macos::*;

#[cfg(target_os = "linux")]
mod native_linux {
    use std::ffi::CStr;

    use super::{PriorityClass, ProcessDetails};

    pub fn query(pid: u32, _path: Option<&str>) -> ProcessDetails {
        let mut d = ProcessDetails {
            pid,
            ..Default::default()
        };
        // `/proc/<pid>/status` answers for every pid on a default
        // mount; a refused read (another user's process under
        // `hidepid`, or a pid that has exited) leaves the process
        // inaccessible, exactly as a refused TBSDINFO read does on
        // macOS.
        let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
            return d;
        };
        let mut uid: Option<libc::uid_t> = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                uid = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok());
                break;
            }
        }
        d.accessible = true;
        d.command_line = command_line(pid);
        d.user = uid.and_then(user_name);
        d.priority_class = nice_of(pid).map(priority_class);
        // ponytail: integrity, elevation and architecture have no
        // Linux source in this model (no token levels, no PE
        // machine types), and version_info reads Windows PE
        // resources. They stay unknown rather than simulated, as on
        // macOS.
        d
    }

    /// One process's executable path, on its own (the `exe` symlink).
    pub fn image_path_of(pid: u32) -> Option<String> {
        let target = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let text = target.to_string_lossy().into_owned();
        let text = text.strip_suffix(" (deleted)").unwrap_or(&text);
        (!text.is_empty()).then(|| text.to_owned())
    }

    /// The full argument list from the NUL-separated
    /// `/proc/<pid>/cmdline`, joined with spaces.
    fn command_line(pid: u32) -> Option<String> {
        let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        if bytes.is_empty() || bytes.len() > 512 * 1024 {
            return None;
        }
        let args: Vec<String> = bytes
            .split(|&b| b == 0)
            .filter(|part| !part.is_empty())
            .map(|part| String::from_utf8_lossy(part).into_owned())
            .collect();
        (!args.is_empty()).then(|| args.join(" "))
    }

    fn user_name(uid: libc::uid_t) -> Option<String> {
        let pw = unsafe { libc::getpwuid(uid) };
        if pw.is_null() {
            return None;
        }
        let name = unsafe { CStr::from_ptr((*pw).pw_name) }
            .to_string_lossy()
            .into_owned();
        (!name.is_empty()).then_some(name)
    }

    fn nice_of(pid: u32) -> Option<libc::c_int> {
        // SAFETY of the errno reset: -1 is a valid nice value, so
        // clear errno first and only treat -1 as failure when errno
        // says so (`__errno_location` is glibc's thread-local).
        unsafe { *libc::__errno_location() = 0 };
        let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, pid as libc::id_t) };
        if nice == -1 && unsafe { *libc::__errno_location() } != 0 {
            return None;
        }
        Some(nice)
    }

    /// The same bands `actions::Priority::from_nice` uses on Linux.
    ///
    /// ponytail: nice-to-class thresholds live in two places (actions
    /// and here) because the enums differ; unify if a third reader
    /// appears.
    fn priority_class(nice: libc::c_int) -> PriorityClass {
        if nice <= -16 {
            PriorityClass::Realtime
        } else if nice <= -8 {
            PriorityClass::High
        } else if nice < 0 {
            PriorityClass::AboveNormal
        } else if nice == 0 {
            PriorityClass::Normal
        } else if nice <= 14 {
            PriorityClass::BelowNormal
        } else {
            PriorityClass::Idle
        }
    }
}

#[cfg(target_os = "linux")]
pub use native_linux::*;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Architecture, Integrity, PriorityClass, ProcessDetails};

    #[test]
    fn a_level_is_told_by_the_name_it_goes_by() {
        for level in [
            Integrity::Untrusted,
            Integrity::Low,
            Integrity::Medium,
            Integrity::MediumPlus,
            Integrity::High,
            Integrity::System,
            Integrity::Protected,
        ] {
            assert_eq!(json!(level), level.as_str());
        }
        for architecture in [
            Architecture::X64,
            Architecture::X86,
            Architecture::Arm64,
            Architecture::Arm,
        ] {
            assert_eq!(json!(architecture), architecture.as_str());
        }
        for class in [
            PriorityClass::Idle,
            PriorityClass::BelowNormal,
            PriorityClass::Normal,
            PriorityClass::AboveNormal,
            PriorityClass::High,
            PriorityClass::Realtime,
        ] {
            assert_eq!(json!(class), class.as_str());
        }
    }

    #[test]
    fn details_are_read_back_as_they_were_told() {
        let details = ProcessDetails {
            pid: 7,
            accessible: true,
            integrity: Some(Integrity::MediumPlus),
            architecture: Some(Architecture::Arm64),
            priority_class: Some(PriorityClass::BelowNormal),
            ..ProcessDetails::default()
        };
        let told = json!(details);
        assert_eq!(told["integrity"], "mediumPlus");
        assert_eq!(told["architecture"], "arm64");
        assert_eq!(told["priorityClass"], "belowNormal");
        let read: ProcessDetails = serde_json::from_value(told.clone()).unwrap();
        assert_eq!(json!(read), told);
        // What is left out is unknown.
        let read: ProcessDetails = serde_json::from_value(json!({"pid": 7})).unwrap();
        assert_eq!(read.pid, 7);
        assert!(!read.accessible);
        assert!(read.integrity.is_none() && read.version.file_version.is_none());
        // A name no level goes by is not read as one.
        assert!(serde_json::from_value::<ProcessDetails>(json!({"integrity": "trusted"})).is_err());
    }
}
