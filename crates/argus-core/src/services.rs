//! Windows services through the Service Control Manager.
//!
//! Status for every service is one `EnumServicesStatusExW` call. Static
//! configuration (start type, binary path, description) costs three RPCs per
//! service, so it is cached and refreshed only occasionally.
//!
//! Some MSIX services deny startup changes through the SCM. For an
//! unprotected packaged service, a confirmed registry change can take effect
//! immediately or after a restart. The list shows any pending startup type.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceInfo {
    /// Key name, e.g. `Dnscache`.
    pub name: String,
    pub display_name: String,
    pub description: Option<Arc<str>>,
    /// `stopped` | `startPending` | `stopPending` | `running` | `continuePending` | `pausePending` | `paused`
    pub state: &'static str,
    /// `boot` | `system` | `auto` | `autoDelayed` | `manual` | `disabled`
    pub start_type: Option<&'static str>,
    /// Start type written to the registry that the SCM picks up at the next
    /// boot; None when it matches `start_type`.
    pub pending_start_type: Option<&'static str>,
    /// An MSIX service with no Windows launch protection.
    pub registry_start_type_allowed: bool,
    /// Hosting process; 0 when not running.
    pub pid: u32,
    /// Command line of the service binary.
    pub path: Option<Arc<str>>,
    pub account: Option<Arc<str>>,
    pub can_stop: bool,
    /// Shares its process with other services (svchost).
    pub shared: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ServiceInfoWire {
    name: String,
    display_name: String,
    description: Option<Arc<str>>,
    state: String,
    start_type: Option<String>,
    pending_start_type: Option<String>,
    registry_start_type_allowed: bool,
    pid: u32,
    path: Option<Arc<str>>,
    account: Option<Arc<str>>,
    can_stop: bool,
    shared: bool,
}

impl<'de> serde::Deserialize<'de> for ServiceInfo {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = <ServiceInfoWire as serde::Deserialize>::deserialize(deserializer)?;
        Ok(Self {
            name: w.name,
            display_name: w.display_name,
            description: w.description,
            state: if w.state.is_empty() {
                ""
            } else {
                crate::serde_intern::intern(&w.state, crate::serde_intern::SERVICE_STATES)
            },
            start_type: w
                .start_type
                .map(|s| crate::serde_intern::intern(&s, crate::serde_intern::SERVICE_START_TYPES)),
            pending_start_type: w
                .pending_start_type
                .map(|s| crate::serde_intern::intern(&s, crate::serde_intern::SERVICE_START_TYPES)),
            registry_start_type_allowed: w.registry_start_type_allowed,
            pid: w.pid,
            path: w.path,
            account: w.account,
            can_stop: w.can_stop,
            shared: w.shared,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StartType {
    Auto,
    AutoDelayed,
    Manual,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
}

#[cfg(windows)]
mod native {
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, Mutex, Weak};
    use std::time::{Duration, Instant};

    use windows::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
        ERROR_SUCCESS,
    };
    use windows::Win32::Storage::FileSystem::{CommitTransaction, CreateTransaction};
    use windows::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_LINK,
        REG_OPTION_OPEN_LINK, REG_SAM_FLAGS, RegCloseKey, RegLoadMUIStringW, RegOpenKeyExW,
        RegOpenKeyTransactedW, RegQueryValueExW, RegSetValueExW,
    };
    use windows::Win32::System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
        DeleteService, ENUM_SERVICE_STATUS_PROCESSW, ENUM_SERVICE_TYPE, EnumServicesStatusExW,
        OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfig2W,
        QueryServiceConfigW, QueryServiceStatusEx, SC_ENUM_PROCESS_INFO, SC_HANDLE,
        SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO,
        SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_CONFIG_DESCRIPTION,
        SERVICE_CONFIG_LAUNCH_PROTECTED, SERVICE_CONTROL_STOP, SERVICE_DELAYED_AUTO_START_INFO,
        SERVICE_DESCRIPTIONW, SERVICE_ERROR, SERVICE_LAUNCH_PROTECTED_INFO,
        SERVICE_LAUNCH_PROTECTED_NONE, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG,
        SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_START_TYPE, SERVICE_STATE_ALL, SERVICE_STATUS,
        SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_WIN32, StartServiceW,
    };
    use windows::Win32::System::SystemServices::SERVICE_PKG_SERVICE;
    use windows::core::{PCWSTR, PWSTR};

    use super::{ServiceAction, ServiceInfo, StartType};
    use crate::actions::ActionError;
    use crate::util::{AlignedBuf, OwnedHandle, from_wide, wide};
    pub(super) use windows::Win32::System::Registry::KEY_READ;

    const CONFIG_TTL: Duration = Duration::from_secs(60);
    const SERVICE_ACCEPT_STOP: u32 = 0x1;
    const SERVICE_WIN32_SHARE_PROCESS: u32 = 0x20;
    const SERVICE_STOPPED: u32 = 1;

    #[derive(Debug, Default)]
    struct Config {
        /// Display name in the user's UI language (the SCM resolves it in the system one).
        display_name: Option<String>,
        start_type: Option<&'static str>,
        pending_start_type: Option<&'static str>,
        registry_start_type_allowed: bool,
        path: Option<Arc<str>>,
        account: Option<Arc<str>>,
        description: Option<Arc<str>>,
    }

    #[derive(Default)]
    struct ConfigCache {
        entries: HashMap<String, Arc<Config>>,
        loaded_at: Option<Instant>,
    }

    static CONFIG_CACHES: LazyLock<Mutex<Vec<Weak<Mutex<ConfigCache>>>>> =
        LazyLock::new(Default::default);

    /// Service list with a cache for the per-service configuration.
    pub struct ServiceCatalog {
        configs: Arc<Mutex<ConfigCache>>,
    }

    impl Default for ServiceCatalog {
        fn default() -> Self {
            let configs = Arc::new(Mutex::new(ConfigCache::default()));
            if let Ok(mut list) = CONFIG_CACHES.lock() {
                list.retain(|weak| weak.strong_count() > 0);
                list.push(Arc::downgrade(&configs));
            }
            Self { configs }
        }
    }

    /// Drops expired service configuration caches so a one-off or startup
    /// prefetch does not pin hundreds of service descriptions indefinitely.
    pub fn sweep_caches() {
        sweep_caches_at(Instant::now());
    }

    pub(super) fn sweep_caches_at(now: Instant) {
        let Ok(mut list) = CONFIG_CACHES.try_lock() else {
            return;
        };
        list.retain(|weak| {
            let Some(cache) = weak.upgrade() else {
                return false;
            };
            if let Ok(mut guard) = cache.try_lock()
                && guard
                    .loaded_at
                    .is_some_and(|at| now.saturating_duration_since(at) > CONFIG_TTL)
            {
                guard.entries.clear();
                guard.entries.shrink_to_fit();
                guard.loaded_at = None;
            }
            true
        });
    }

    /// Closes a service or SCM handle on drop.
    pub(super) struct Handle(pub(super) SC_HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }

    fn open_scm() -> Result<Handle, ActionError> {
        let h = unsafe {
            OpenSCManagerW(
                PCWSTR::null(),
                PCWSTR::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
            )
        }?;
        Ok(Handle(h))
    }

    fn open_service(scm: &Handle, name: &str, access: u32) -> Result<Handle, ActionError> {
        let w = wide(name);
        unsafe { OpenServiceW(scm.0, PCWSTR(w.as_ptr()), access) }
            .map(Handle)
            .map_err(|e| {
                if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() {
                    ActionError::NotFound
                } else {
                    e.into()
                }
            })
    }

    unsafe fn pwstr(p: PWSTR) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let s = unsafe { p.to_string() }.ok()?;
        let s = s.trim();
        (!s.is_empty()).then(|| s.to_owned())
    }

    impl ServiceCatalog {
        pub fn list(&self) -> Result<Vec<ServiceInfo>, ActionError> {
            let scm = open_scm()?;
            let mut buf = AlignedBuf::with_capacity(256 * 1024);
            let mut out = Vec::new();
            let mut resume = 0u32;
            loop {
                let (mut needed, mut count) = (0u32, 0u32);
                let bytes = unsafe {
                    std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), buf.len())
                };
                let r = unsafe {
                    EnumServicesStatusExW(
                        scm.0,
                        SC_ENUM_PROCESS_INFO,
                        SERVICE_WIN32,
                        SERVICE_STATE_ALL,
                        Some(bytes),
                        &mut needed,
                        &mut count,
                        Some(&mut resume),
                        PCWSTR::null(),
                    )
                };
                let entries = unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                        count as usize,
                    )
                };
                for e in entries {
                    out.push(self.describe(&scm, e));
                }
                match r {
                    Ok(()) => break,
                    // ERROR_MORE_DATA: the next call continues from `resume`.
                    Err(err)
                        if err.code()
                            == windows::Win32::Foundation::ERROR_MORE_DATA.to_hresult() =>
                    {
                        buf.grow_to(needed as usize + 4096);
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            out.sort_by_cached_key(|s| s.display_name.to_lowercase());
            Ok(out)
        }

        fn describe(&self, scm: &Handle, e: &ENUM_SERVICE_STATUS_PROCESSW) -> ServiceInfo {
            let name = unsafe { pwstr(e.lpServiceName) }.unwrap_or_default();
            let st = &e.ServiceStatusProcess;
            let config = self.config(scm, &name);
            ServiceInfo {
                display_name: config
                    .display_name
                    .clone()
                    .or_else(|| unsafe { pwstr(e.lpDisplayName) })
                    .unwrap_or_else(|| name.clone()),
                description: config.description.clone(),
                state: state_name(st.dwCurrentState.0),
                start_type: config.start_type,
                pending_start_type: config.pending_start_type,
                registry_start_type_allowed: config.registry_start_type_allowed,
                pid: st.dwProcessId,
                path: config.path.clone(),
                account: config.account.clone(),
                can_stop: st.dwControlsAccepted & SERVICE_ACCEPT_STOP != 0,
                shared: st.dwServiceType.0 & SERVICE_WIN32_SHARE_PROCESS != 0,
                name,
            }
        }

        fn config(&self, scm: &Handle, name: &str) -> Arc<Config> {
            {
                let mut guard = self.configs.lock().unwrap();
                if guard.loaded_at.is_none_or(|t| t.elapsed() > CONFIG_TTL) {
                    let prev_len = guard.entries.len();
                    guard.entries.clear();
                    let reserve = prev_len + 32;
                    if prev_len > 0 && guard.entries.capacity() > reserve * 2 {
                        guard.entries.shrink_to(reserve);
                    }
                    guard.loaded_at = Some(Instant::now());
                }
                if let Some(c) = guard.entries.get(name) {
                    return c.clone();
                }
            }
            let c = Arc::new(query_config(scm, name).unwrap_or_default());
            self.configs
                .lock()
                .unwrap()
                .entries
                .insert(name.to_owned(), c.clone());
            c
        }

        /// Forgets cached configuration, e.g. after changing a start type.
        pub fn invalidate(&self, name: &str) {
            self.configs.lock().unwrap().entries.remove(name);
        }

        #[cfg(test)]
        pub(super) fn cached_stats(&self) -> (usize, usize, bool) {
            let guard = self.configs.lock().unwrap();
            (
                guard.entries.len(),
                guard.entries.capacity(),
                guard.loaded_at.is_some(),
            )
        }

        pub fn control(&self, name: &str, action: ServiceAction) -> Result<(), ActionError> {
            let scm = open_scm()?;
            match action {
                ServiceAction::Start => start(&scm, name),
                ServiceAction::Stop => stop(&scm, name, false),
                ServiceAction::Restart => {
                    stop(&scm, name, true)?;
                    start(&scm, name)
                }
            }
        }

        pub fn set_start_type(&self, name: &str, start: StartType) -> Result<(), ActionError> {
            let scm = open_scm()?;
            let svc = open_service(&scm, name, SERVICE_CHANGE_CONFIG)?;
            let code = match start {
                StartType::Auto | StartType::AutoDelayed => 2,
                StartType::Manual => 3,
                StartType::Disabled => 4,
            };
            unsafe {
                ChangeServiceConfigW(
                    svc.0,
                    ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                    SERVICE_START_TYPE(code),
                    SERVICE_ERROR(SERVICE_NO_CHANGE),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                )
            }?;
            if matches!(start, StartType::Auto | StartType::AutoDelayed) {
                let info = SERVICE_DELAYED_AUTO_START_INFO {
                    fDelayedAutostart: (start == StartType::AutoDelayed).into(),
                };
                unsafe {
                    ChangeServiceConfig2W(
                        svc.0,
                        SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                        Some((&info as *const SERVICE_DELAYED_AUTO_START_INFO).cast()),
                    )
                }?;
            }
            self.invalidate(name);
            Ok(())
        }

        /// Removes a service from the Service Control Manager. Windows takes it
        /// away once it has stopped and every handle to it is closed: a running
        /// one stays until then (`remains`). One marked for deletion already
        /// counts as deleted.
        pub fn delete(&self, name: &str) -> Result<(), ActionError> {
            let scm = open_scm().inspect_err(|error| {
                crate::diagnostics::warn("service delete OpenSCManagerW", error.diagnostic())
            })?;
            let w = wide(name);
            let svc = unsafe { OpenServiceW(scm.0, PCWSTR(w.as_ptr()), DELETE_ACCESS) }
                .map(Handle)
                .map_err(|error| {
                    if error.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() {
                        ActionError::NotFound
                    } else {
                        crate::diagnostics::windows_failure("service delete OpenServiceW", &error);
                        error.into()
                    }
                })?;
            match unsafe { DeleteService(svc.0) } {
                Err(error) if error.code() != ERROR_SERVICE_MARKED_FOR_DELETE.to_hresult() => {
                    crate::diagnostics::windows_failure("service DeleteService", &error);
                    return Err(error.into());
                }
                _ => {}
            }
            self.invalidate(name);
            Ok(())
        }

        /// Rechecks eligibility after confirmation. Keeping the service handle open
        /// prevents the SCM from deleting and recreating that name during the write.
        pub fn set_start_type_in_registry(
            &self,
            name: &str,
            start: StartType,
        ) -> Result<(), ActionError> {
            let scm = open_scm()?;
            let svc = open_service(&scm, name, SERVICE_QUERY_CONFIG)?;
            let buf = basic_config(&svc)?;
            let config = unsafe { &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
            if !registry_start_type_allowed(&svc, config.dwServiceType) {
                return Err(ActionError::Refused);
            }
            write_registry_start_type(name, start)?;
            self.invalidate(name);
            Ok(())
        }
    }

    /// The standard right to delete an object, which `DeleteService` needs.
    const DELETE_ACCESS: u32 = 0x0001_0000;

    /// Whether the Service Control Manager still has `name`: after deleting it,
    /// until it has stopped and every handle to it is closed. Unsure counts as
    /// still there.
    pub fn remains(name: &str) -> bool {
        let Ok(scm) = open_scm() else {
            return true;
        };
        let w = wide(name);
        match unsafe { OpenServiceW(scm.0, PCWSTR(w.as_ptr()), SERVICE_QUERY_STATUS) } {
            Ok(svc) => {
                drop(Handle(svc));
                true
            }
            Err(error) => error.code() != ERROR_SERVICE_DOES_NOT_EXIST.to_hresult(),
        }
    }

    /// `Start` and, for automatic starts, `DelayedAutostart` registry values.
    pub(super) fn start_values(start: StartType) -> (u32, Option<bool>) {
        match start {
            StartType::Auto => (2, Some(false)),
            StartType::AutoDelayed => (2, Some(true)),
            StartType::Manual => (3, None),
            StartType::Disabled => (4, None),
        }
    }

    /// The start type the registry values describe, named like `start_type`.
    pub(super) fn registry_start_name(start: u32, delayed: bool) -> Option<&'static str> {
        match (start, delayed) {
            (0, _) => Some("boot"),
            (1, _) => Some("system"),
            (2, true) => Some("autoDelayed"),
            (2, false) => Some("auto"),
            (3, _) => Some("manual"),
            (4, _) => Some("disabled"),
            _ => None,
        }
    }

    /// Updates the two parts of an automatic startup type in a single transaction.
    pub(super) fn write_registry_start_type(
        name: &str,
        start: StartType,
    ) -> Result<(), ActionError> {
        let key = open_registry_key(
            name,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            Some(REG_OPTION_OPEN_LINK.0),
        )?;
        let mut kind = REG_DWORD;
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                windows::core::w!("SymbolicLinkValue"),
                None,
                Some(&mut kind),
                None,
                None,
            )
        };
        if status != ERROR_FILE_NOT_FOUND {
            status.ok()?;
            if kind == REG_LINK {
                return Err(ActionError::Refused);
            }
        }

        let txn = OwnedHandle(unsafe {
            CreateTransaction(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                PCWSTR::null(),
            )
        }?);
        let mut transacted = HKEY::default();
        // Reopen the checked key itself, without resolving its service name again.
        unsafe {
            RegOpenKeyTransactedW(
                key.0,
                PCWSTR::null(),
                None,
                KEY_SET_VALUE,
                &mut transacted,
                txn.0,
                None,
            )
        }
        .ok()?;
        let transacted = RegKey(transacted);
        let (code, delayed) = start_values(start);
        set_dword(&transacted, "Start", code)?;
        if let Some(delayed) = delayed {
            set_dword(&transacted, "DelayedAutostart", delayed.into())?;
        }
        unsafe { CommitTransaction(txn.0) }?;
        Ok(())
    }

    fn set_dword(key: &RegKey, value: &str, data: u32) -> Result<(), ActionError> {
        let v = wide(value);
        unsafe {
            RegSetValueExW(
                key.0,
                PCWSTR(v.as_ptr()),
                None,
                REG_DWORD,
                Some(&data.to_le_bytes()),
            )
        }
        .ok()?;
        Ok(())
    }

    pub(super) fn read_dword(key: &RegKey, value: &str) -> Option<u32> {
        let v = wide(value);
        let mut data = [0u8; 4];
        let mut len = data.len() as u32;
        let mut kind = REG_DWORD;
        let r = unsafe {
            RegQueryValueExW(
                key.0,
                PCWSTR(v.as_ptr()),
                None,
                Some(&mut kind),
                Some(data.as_mut_ptr()),
                Some(&mut len),
            )
        };
        (r == ERROR_SUCCESS && kind == REG_DWORD && len == 4).then(|| u32::from_le_bytes(data))
    }

    fn start(scm: &Handle, name: &str) -> Result<(), ActionError> {
        let svc = open_service(scm, name, SERVICE_START)?;
        unsafe { StartServiceW(svc.0, None) }?;
        Ok(())
    }

    /// Sends a stop request; with `wait`, blocks until the service has stopped
    /// (needed before starting it again on restart).
    fn stop(scm: &Handle, name: &str, wait: bool) -> Result<(), ActionError> {
        let svc = open_service(scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
        let mut status = SERVICE_STATUS::default();
        unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status) }?;
        if !wait {
            return Ok(());
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            let mut buf = vec![0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>()];
            let mut needed = 0u32;
            unsafe {
                QueryServiceStatusEx(svc.0, SC_STATUS_PROCESS_INFO, Some(&mut buf), &mut needed)
            }?;
            let st =
                unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const SERVICE_STATUS_PROCESS) };
            if st.dwCurrentState.0 == SERVICE_STOPPED {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(ActionError::ServiceStopTimeout)
    }

    fn basic_config(svc: &Handle) -> windows::core::Result<AlignedBuf> {
        // QueryServiceConfigW documents an 8 KiB maximum including its strings.
        let mut buf = AlignedBuf::with_capacity(8192);
        let mut needed = 0;
        unsafe {
            QueryServiceConfigW(
                svc.0,
                Some(buf.as_mut_ptr().cast()),
                buf.len() as u32,
                &mut needed,
            )
        }?;
        Ok(buf)
    }

    fn registry_start_type_allowed(svc: &Handle, service_type: ENUM_SERVICE_TYPE) -> bool {
        service_type.0 & SERVICE_PKG_SERVICE != 0
            && query_config2(svc, SERVICE_CONFIG_LAUNCH_PROTECTED).is_some_and(|buf| {
                let info = unsafe { &*buf.as_ptr().cast::<SERVICE_LAUNCH_PROTECTED_INFO>() };
                info.dwLaunchProtected == SERVICE_LAUNCH_PROTECTED_NONE
            })
    }

    fn query_config(scm: &Handle, name: &str) -> Option<Config> {
        let svc = open_service(scm, name, SERVICE_QUERY_CONFIG).ok()?;
        let mut config = Config::default();

        if let Ok(buf) = basic_config(&svc) {
            let c = unsafe { &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
            config.start_type = registry_start_name(c.dwStartType.0, false);
            config.registry_start_type_allowed = registry_start_type_allowed(&svc, c.dwServiceType);
            config.path = unsafe { pwstr(c.lpBinaryPathName) }.map(Into::into);
            config.account = unsafe { pwstr(c.lpServiceStartName) }.map(Into::into);
        }

        if let Some(buf) = query_config2(&svc, SERVICE_CONFIG_DESCRIPTION) {
            let d = unsafe { &*(buf.as_ptr() as *const SERVICE_DESCRIPTIONW) };
            config.description = unsafe { pwstr(d.lpDescription) }.map(Into::into);
        }
        let key = open_registry_key(name, KEY_READ, None).ok();
        if let Some(key) = &key {
            config.display_name = mui_string(key, "DisplayName");
            if let Some(d) = mui_string(key, "Description") {
                config.description = Some(d.into());
            }
        }
        if config.start_type == Some("auto")
            && let Some(buf) = query_config2(&svc, SERVICE_CONFIG_DELAYED_AUTO_START_INFO)
        {
            let info = unsafe { &*(buf.as_ptr() as *const SERVICE_DELAYED_AUTO_START_INFO) };
            if info.fDelayedAutostart.as_bool() {
                config.start_type = Some("autoDelayed");
            }
        }
        // A registry value the SCM has not taken up (written by Argus or by hand)
        // shows as pending; the SCM reads it at the next boot at the latest.
        if let Some(key) = &key
            && let Some(start) = read_dword(key, "Start")
        {
            let delayed = read_dword(key, "DelayedAutostart").is_some_and(|d| d != 0);
            config.pending_start_type = registry_start_name(start, delayed)
                .filter(|registry| config.start_type.is_some_and(|scm| scm != *registry));
        }
        Some(config)
    }

    /// Closes a registry key on drop.
    pub(super) struct RegKey(HKEY);

    impl Drop for RegKey {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    pub(super) fn open_registry_key(
        name: &str,
        access: REG_SAM_FLAGS,
        options: Option<u32>,
    ) -> windows::core::Result<RegKey> {
        let path = wide(&format!(r"SYSTEM\CurrentControlSet\Services\{name}"));
        let mut key = HKEY::default();
        unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(path.as_ptr()),
                options,
                access,
                &mut key,
            )
        }
        .ok()?;
        Ok(RegKey(key))
    }

    /// Reads a registry string, resolving `@file.dll,-id` references in the
    /// caller's UI language.
    fn mui_string(key: &RegKey, value: &str) -> Option<String> {
        let v = wide(value);
        let mut buf = vec![0u16; 2048];
        let mut len = 0u32;
        let r = unsafe {
            RegLoadMUIStringW(
                key.0,
                PCWSTR(v.as_ptr()),
                Some(PWSTR(buf.as_mut_ptr())),
                (buf.len() * 2) as u32,
                Some(&mut len),
                0,
                PCWSTR::null(),
            )
        };
        let s = from_wide(&buf);
        (r == ERROR_SUCCESS && !s.trim().is_empty()).then(|| s.trim().to_owned())
    }

    fn query_config2(
        svc: &Handle,
        level: windows::Win32::System::Services::SERVICE_CONFIG,
    ) -> Option<AlignedBuf> {
        let mut needed = 0u32;
        let _ = unsafe { QueryServiceConfig2W(svc.0, level, None, &mut needed) };
        if needed == 0 {
            return None;
        }
        let mut buf = AlignedBuf::with_capacity(needed as usize);
        let bytes =
            unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), buf.len()) };
        unsafe { QueryServiceConfig2W(svc.0, level, Some(bytes), &mut needed) }.ok()?;
        Some(buf)
    }

    fn state_name(state: u32) -> &'static str {
        match state {
            1 => "stopped",
            2 => "startPending",
            3 => "stopPending",
            4 => "running",
            5 => "continuePending",
            6 => "pausePending",
            7 => "paused",
            _ => "stopped",
        }
    }
}

#[cfg(windows)]
pub use native::{ServiceCatalog, remains, sweep_caches};

#[cfg(target_os = "macos")]
mod macos_native {
    use std::process::Command;

    use serde_json::Value;

    use super::{ServiceAction, ServiceInfo, StartType};
    use crate::actions::ActionError;

    unsafe extern "C" {
        fn getuid() -> u32;
    }

    fn uid() -> u32 {
        unsafe { getuid() }
    }

    fn io_error(error: &std::io::Error) -> ActionError {
        match error.kind() {
            std::io::ErrorKind::PermissionDenied => ActionError::AccessDenied,
            std::io::ErrorKind::NotFound => ActionError::NotFound,
            _ => ActionError::Failed,
        }
    }

    fn run(args: &[&str]) -> Result<std::process::Output, ActionError> {
        Command::new("/bin/launchctl")
            .args(args)
            .output()
            .map_err(|error| io_error(&error))
    }

    /// A failed launchctl call by what launchd said: a service it cannot find
    /// is gone, a permission refusal needs administrator rights.
    fn launchctl_error(output: &std::process::Output) -> ActionError {
        let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
        if stderr.contains("could not find service") {
            ActionError::NotFound
        } else if stderr.contains("not permitted") || stderr.contains("permission") {
            ActionError::AccessDenied
        } else {
            ActionError::Failed
        }
    }

    fn run_checked(args: &[&str], event: &'static str) -> Result<(), ActionError> {
        let output = run(args)?;
        if output.status.success() {
            return Ok(());
        }
        crate::diagnostics::warn(
            event,
            format!("exit={}", output.status.code().unwrap_or(-1)),
        );
        Err(launchctl_error(&output))
    }

    /// Labels `launchctl print-disabled gui/<uid>` reports as disabled.
    /// Lines look like `"label" => disabled`; anything else is skipped.
    fn disabled_labels() -> std::collections::HashSet<String> {
        let target = format!("gui/{}", uid());
        let Ok(output) = run(&["print-disabled", &target]) else {
            return std::collections::HashSet::new();
        };
        if !output.status.success() {
            return std::collections::HashSet::new();
        }
        let mut out = std::collections::HashSet::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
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

    /// Whether `label` is loaded in this user's gui domain. System-domain
    /// jobs are not, and changing them needs root.
    fn in_gui_domain(label: &str) -> bool {
        let target = format!("gui/{}/{label}", uid());
        run(&["print", &target])
            .map(|output| output.status.success())
            .unwrap_or(false)
    }

    struct Row {
        label: String,
        pid: u32,
        path: Option<String>,
    }

    fn json_str(object: &Value, keys: &[&str]) -> Option<String> {
        keys.iter()
            .find_map(|key| object.get(*key).and_then(Value::as_str).map(str::to_owned))
    }

    fn json_u32(object: &Value, keys: &[&str]) -> u32 {
        for key in keys {
            match object.get(*key) {
                Some(Value::Number(number)) => {
                    if let Some(pid) = number.as_u64() {
                        return u32::try_from(pid).unwrap_or(u32::MAX);
                    }
                }
                Some(Value::String(text)) => {
                    if let Ok(pid) = text.trim().parse() {
                        return pid;
                    }
                }
                _ => {}
            }
        }
        0
    }

    fn row_from_json(label_hint: Option<&str>, object: &Value) -> Option<Row> {
        let label = json_str(object, &["label", "Label", "name", "Name"])
            .or_else(|| label_hint.map(str::to_owned))?;
        if label.is_empty() {
            return None;
        }
        let path = json_str(object, &["path", "Path", "program", "Program"]).or_else(|| {
            object
                .get("ProgramArguments")
                .and_then(Value::as_array)
                .and_then(|args| args.first())
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
        // ponytail: the JSON shape is not observable on macOS versions whose
        // launchctl rejects `-j` (it is treated as a service name there), so
        // key spellings are matched tolerantly and the exit status, which
        // ServiceInfo has no field for, is dropped.
        Some(Row {
            label,
            pid: json_u32(object, &["pid", "PID", "processId", "ProcessId"]),
            path,
        })
    }

    fn parse_json_rows(bytes: &[u8]) -> Result<Vec<Row>, ActionError> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| ActionError::Failed)?;
        let mut rows = Vec::new();
        match &value {
            Value::Array(items) => {
                rows.extend(items.iter().filter_map(|item| row_from_json(None, item)));
            }
            Value::Object(map) => {
                if let Some(items) = map.get("services").and_then(Value::as_array) {
                    rows.extend(items.iter().filter_map(|item| row_from_json(None, item)));
                } else if let Some(row) = row_from_json(None, &value) {
                    rows.push(row);
                } else {
                    for (label, item) in map {
                        if let Some(row) = row_from_json(Some(label), item) {
                            rows.push(row);
                        }
                    }
                }
            }
            _ => {}
        }
        if rows.is_empty() {
            // An unrecognized shape counts as unsupported, so the caller
            // falls back to the text listing.
            return Err(ActionError::Failed);
        }
        Ok(rows)
    }

    fn parse_text_rows(text: &str) -> Vec<Row> {
        let mut rows = Vec::new();
        for line in text.lines() {
            // Columns are PID, Status, Label, separated by tabs. The Status
            // column holds the last exit status, which ServiceInfo has no
            // field for, so only the PID and the label are kept.
            let Some((pid_text, rest)) = line.split_once('\t') else {
                continue;
            };
            let Some((_status, label)) = rest.split_once('\t') else {
                continue;
            };
            if pid_text == "PID" {
                continue;
            }
            let label = label.trim();
            if label.is_empty() {
                continue;
            }
            rows.push(Row {
                label: label.to_owned(),
                pid: pid_text.trim().parse().unwrap_or(0),
                path: None,
            });
        }
        rows
    }

    fn list_text_rows() -> Result<Vec<Row>, ActionError> {
        let output = run(&["list"])?;
        if !output.status.success() {
            crate::diagnostics::warn(
                "service list launchctl",
                format!("exit={}", output.status.code().unwrap_or(-1)),
            );
            return Err(launchctl_error(&output));
        }
        Ok(parse_text_rows(&String::from_utf8_lossy(&output.stdout)))
    }

    /// The `launchctl list -j` listing where this launchctl supports it,
    /// otherwise the text listing.
    fn list_rows() -> Result<Vec<Row>, ActionError> {
        if let Ok(output) = run(&["list", "-j"])
            && output.status.success()
            && let Ok(rows) = parse_json_rows(&output.stdout)
        {
            return Ok(rows);
        }
        // ponytail: `launchctl list` has one text format; that is the
        // fallback for versions without `-j` (the observed case here).
        list_text_rows()
    }

    /// Jobs in this user's domain, with display name equal to the label:
    /// launchd has no localized display name, start type or account.
    #[derive(Default)]
    pub struct ServiceCatalog;

    impl ServiceCatalog {
        pub fn new() -> Self {
            Self
        }

        pub fn invalidate(&self, _name: &str) {}

        pub fn list(&self) -> Result<Vec<ServiceInfo>, ActionError> {
            // One `print-disabled` read per list: a disabled label is
            // the only start type launchd reports here; everything
            // else stays unknown (None), never a guessed Manual/Auto.
            let disabled = disabled_labels();
            let mut out: Vec<ServiceInfo> = list_rows()?
                .into_iter()
                .map(|row| ServiceInfo {
                    display_name: row.label.clone(),
                    // A listed job that is not running has exited (or never
                    // started); launchd reports no other states here.
                    state: if row.pid > 0 { "running" } else { "stopped" },
                    start_type: disabled.contains(&row.label).then_some("disabled"),
                    pending_start_type: None,
                    registry_start_type_allowed: false,
                    // ponytail: a running job in the user's domain can be
                    // stopped with bootout; system-domain jobs report the
                    // same until a control call refuses them.
                    can_stop: row.pid > 0,
                    shared: false,
                    name: row.label,
                    pid: row.pid,
                    path: row.path.map(Into::into),
                    description: None,
                    account: None,
                })
                .collect();
            out.sort_by_cached_key(|s| s.display_name.to_lowercase());
            Ok(out)
        }

        pub fn control(&self, name: &str, action: ServiceAction) -> Result<(), ActionError> {
            // ponytail: one extra `launchctl print` per control call decides
            // the domain. A system-domain (daemon) job needs root; refuse it
            // here instead of addressing it in the gui domain.
            if !in_gui_domain(name) {
                return Err(ActionError::AccessDenied);
            }
            let target = format!("gui/{}/{name}", uid());
            match action {
                // `kickstart -k` starts a stopped job and restarts a running
                // one. Booting out first would unload the job, and a
                // following kickstart could not find it.
                ServiceAction::Start | ServiceAction::Restart => {
                    run_checked(&["kickstart", "-k", &target], "service kickstart launchctl")
                }
                // bootout unloads the job from the gui domain, it does not
                // merely stop-and-keep-loaded like the legacy `stop`.
                ServiceAction::Stop => {
                    run_checked(&["bootout", &target], "service bootout launchctl")
                }
            }
        }

        pub fn set_start_type(&self, name: &str, start: StartType) -> Result<(), ActionError> {
            if !in_gui_domain(name) {
                return Err(ActionError::AccessDenied);
            }
            let target = format!("gui/{}/{name}", uid());
            match start {
                StartType::Disabled => {
                    run_checked(&["disable", &target], "service disable launchctl")
                }
                // ponytail: launchd has no delayed-autostart or demand-only
                // counterpart; only the disabled override differs.
                StartType::Auto | StartType::AutoDelayed | StartType::Manual => {
                    run_checked(&["enable", &target], "service enable launchctl")
                }
            }
        }

        /// There is no registry on macOS, so the Windows registry path of a
        /// start-type change has no equivalent here.
        pub fn set_start_type_in_registry(
            &self,
            _name: &str,
            _start: StartType,
        ) -> Result<(), ActionError> {
            Err(ActionError::UnsupportedPlatform)
        }

        /// launchd has no SCM-style delete; a user job's plist is removed
        /// from the Startup page instead.
        pub fn delete(&self, _name: &str) -> Result<(), ActionError> {
            Err(ActionError::UnsupportedPlatform)
        }
    }

    /// Whether launchd still has `name` in the gui or the system domain.
    pub fn remains(name: &str) -> bool {
        if in_gui_domain(name) {
            return true;
        }
        let target = format!("system/{name}");
        run(&["print", &target])
            .map(|output| output.status.success())
            .unwrap_or(false)
    }

    /// The macOS backend keeps no cache to sweep.
    pub fn sweep_caches() {}
}

#[cfg(target_os = "macos")]
pub use macos_native::{ServiceCatalog, remains, sweep_caches};

#[cfg(target_os = "linux")]
mod linux_native {
    use std::process::Command;

    use super::{ServiceAction, ServiceInfo, StartType};
    use crate::actions::ActionError;

    fn io_error(error: &std::io::Error) -> ActionError {
        match error.kind() {
            std::io::ErrorKind::PermissionDenied => ActionError::AccessDenied,
            std::io::ErrorKind::NotFound => ActionError::NotFound,
            _ => ActionError::Failed,
        }
    }

    /// Runs `systemctl` (with `--user` inserted for user units) and
    /// returns its output. The tool is found on `PATH`; there is no
    /// absolute-path source worth trusting on every distro.
    fn run(user: bool, args: &[&str]) -> Result<std::process::Output, ActionError> {
        let mut command = Command::new("systemctl");
        if user {
            command.arg("--user");
        }
        command.args(args).stdin(std::process::Stdio::null());
        command.output().map_err(|error| io_error(&error))
    }

    /// A failed systemctl call by what it said: a unit it cannot find
    /// is gone, a permission refusal needs administrator rights.
    fn systemctl_error(output: &std::process::Output) -> ActionError {
        let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
        if stderr.contains("not loaded")
            || stderr.contains("could not be found")
            || stderr.contains("does not exist")
            || stderr.contains("no such")
        {
            ActionError::NotFound
        } else if stderr.contains("not permitted")
            || stderr.contains("permission")
            || stderr.contains("access denied")
        {
            ActionError::AccessDenied
        } else {
            ActionError::Failed
        }
    }

    fn run_checked(user: bool, args: &[&str], event: &'static str) -> Result<(), ActionError> {
        let output = run(user, args)?;
        if output.status.success() {
            return Ok(());
        }
        crate::diagnostics::warn(
            event,
            format!("exit={}", output.status.code().unwrap_or(-1)),
        );
        Err(systemctl_error(&output))
    }

    /// Whether `name` loads in this user's systemd instance. Asked
    /// once per control call (`systemctl show` per unit only on
    /// control actions, never during the list).
    fn is_user_unit(name: &str) -> bool {
        run(true, &["show", "--property=LoadState", "--value", name])
            .map(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).trim() == "loaded"
            })
            .unwrap_or(false)
    }

    fn is_root() -> bool {
        let euid = unsafe { libc::geteuid() };
        euid == 0
    }

    /// The scope prefix a control call needs, or the refusal a
    /// system unit gets from an unprivileged caller.
    fn control_scope(name: &str) -> Result<bool, ActionError> {
        if is_user_unit(name) {
            Ok(true)
        } else if is_root() {
            Ok(false)
        } else {
            Err(ActionError::AccessDenied)
        }
    }

    /// systemd's `SUB` word mapped onto the model's state names.
    /// The detail beyond running/stopped is best-effort: the list
    /// shows the transitional words systemd reports.
    fn service_state(active: &str, sub: &str) -> &'static str {
        match sub {
            "running" => "running",
            "auto-restart" | "start" | "start-pre" => "startPending",
            "stop" | "stop-sigterm" | "stop-post" | "stopping" => "stopPending",
            "paused" => "paused",
            "reloading" => "continuePending",
            _ if active == "active" => "running",
            _ if active == "activating" => "startPending",
            _ if active == "deactivating" => "stopPending",
            _ => "stopped",
        }
    }

    struct Row {
        unit: String,
        state: &'static str,
        description: Option<String>,
    }

    /// One `list-units --plain --no-legend` read: `UNIT LOAD ACTIVE
    /// SUB DESCRIPTION...` per line. The description is the rest of
    /// the line after the fourth column.
    fn list_units(user: bool) -> Result<Vec<Row>, ActionError> {
        let output = run(
            user,
            &[
                "list-units",
                "--type=service",
                "--all",
                "--no-legend",
                "--plain",
            ],
        )?;
        if !output.status.success() {
            crate::diagnostics::warn(
                if user {
                    "service list systemctl --user"
                } else {
                    "service list systemctl"
                },
                format!("exit={}", output.status.code().unwrap_or(-1)),
            );
            return Err(systemctl_error(&output));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut out = Vec::new();
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let (Some(unit), Some(_load), Some(active), Some(sub)) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                continue;
            };
            if !unit.ends_with(".service") {
                continue;
            }
            let description: String = fields.collect::<Vec<_>>().join(" ");
            out.push(Row {
                unit: unit.to_owned(),
                state: service_state(active, sub),
                description: (!description.is_empty()).then_some(description),
            });
        }
        Ok(out)
    }

    /// System and user units in one list, display name equal to the
    /// unit name: systemd has no localized display name here, and
    /// the start type is only known from a per-unit `show`, which
    /// this phase keeps to control actions (start type stays
    /// unknown, as on macOS).
    ///
    /// ponytail: a user unit and a system unit with the same name
    /// both appear; a control call prefers the user scope (the only
    /// one an unprivileged caller may act on). Ceiling: a scope
    /// field on the model if the UI ever needs to tell them apart.
    #[derive(Default)]
    pub struct ServiceCatalog;

    impl ServiceCatalog {
        pub fn new() -> Self {
            Self
        }

        pub fn invalidate(&self, _name: &str) {}

        pub fn list(&self) -> Result<Vec<ServiceInfo>, ActionError> {
            let mut rows = list_units(false)?;
            // A host without a user instance (no session bus) still
            // lists its system units; the user read degrades to
            // empty instead of failing the whole list.
            if let Ok(user_rows) = list_units(true) {
                rows.extend(user_rows);
            }
            let mut out: Vec<ServiceInfo> = rows
                .into_iter()
                .map(|row| ServiceInfo {
                    display_name: row.unit.clone(),
                    state: row.state,
                    // ponytail: only a running unit can be stopped
                    // without a start first; systemd reports no
                    // ACCEPT_STOP equivalent in this listing.
                    can_stop: row.state == "running",
                    shared: false,
                    name: row.unit,
                    description: row.description.map(Into::into),
                    ..Default::default()
                })
                .collect();
            out.sort_by_cached_key(|s| s.display_name.to_lowercase());
            Ok(out)
        }

        pub fn control(&self, name: &str, action: ServiceAction) -> Result<(), ActionError> {
            // One extra `systemctl --user show` per control call
            // decides the scope; a system unit needs root.
            let user = control_scope(name)?;
            let verb = match action {
                ServiceAction::Start => "start",
                ServiceAction::Stop => "stop",
                ServiceAction::Restart => "restart",
            };
            run_checked(user, &[verb, name], "service control systemctl")
        }

        pub fn set_start_type(&self, name: &str, start: StartType) -> Result<(), ActionError> {
            let user = control_scope(name)?;
            let verb = match start {
                StartType::Disabled => "mask",
                // ponytail: systemd has no delayed-autostart or
                // demand-only counterparts to `enable`/`disable`;
                // Manual is `disable` (startable on demand).
                StartType::Auto | StartType::AutoDelayed => "enable",
                StartType::Manual => "disable",
            };
            run_checked(user, &[verb, name], "service start-type systemctl")
        }

        /// There is no registry on Linux, so the Windows registry
        /// path of a start-type change has no equivalent here.
        pub fn set_start_type_in_registry(
            &self,
            _name: &str,
            _start: StartType,
        ) -> Result<(), ActionError> {
            Err(ActionError::UnsupportedPlatform)
        }

        /// systemd unit files are owned by root or the user who
        /// wrote them; deleting one is the Startup page's job for
        /// user units, and there is no SCM-style delete here.
        pub fn delete(&self, _name: &str) -> Result<(), ActionError> {
            Err(ActionError::UnsupportedPlatform)
        }
    }

    /// Whether systemd still knows `name` (user or system scope).
    pub fn remains(name: &str) -> bool {
        if is_user_unit(name) {
            return true;
        }
        run(false, &["show", "--property=LoadState", "--value", name])
            .map(|output| {
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).trim() == "loaded"
            })
            .unwrap_or(false)
    }

    /// The Linux backend keeps no cache to sweep.
    pub fn sweep_caches() {}

    #[cfg(test)]
    mod tests {
        use super::service_state;

        #[test]
        fn systemd_sub_words_map_to_model_states() {
            assert_eq!(service_state("active", "running"), "running");
            assert_eq!(service_state("inactive", "dead"), "stopped");
            assert_eq!(service_state("failed", "failed"), "stopped");
            assert_eq!(service_state("activating", "start"), "startPending");
            assert_eq!(service_state("deactivating", "stop"), "stopPending");
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_native::{ServiceCatalog, remains, sweep_caches};

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
#[derive(Default)]
pub struct ServiceCatalog;
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
impl ServiceCatalog {
    pub fn new() -> Self {
        Self
    }
    pub fn invalidate(&self, _name: &str) {}
}
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn sweep_caches() {}
#[cfg(all(test, windows))]
use native::{
    Handle, KEY_READ, open_registry_key, read_dword, registry_start_name, start_values,
    sweep_caches_at, write_registry_start_type,
};

#[cfg(all(test, windows))]
mod tests {
    use super::{
        Handle, ServiceCatalog, StartType, registry_start_name, remains, start_values,
        sweep_caches_at,
    };
    use crate::actions::ActionError;
    use crate::util::wide;
    use windows::Win32::System::Services::{
        CreateServiceW, OpenSCManagerW, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
        SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE, SERVICE_QUERY_STATUS,
        SERVICE_WIN32_OWN_PROCESS,
    };
    use windows::core::PCWSTR;

    /// A name no service has, and none of another test run.
    fn unique(prefix: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |time| time.subsec_nanos());
        format!("{prefix}{}x{nanos}", std::process::id())
    }

    #[test]
    fn deleting_a_service_that_is_not_there_says_so() {
        let name = unique("ArgusMissing");
        assert!(matches!(
            ServiceCatalog::default().delete(&name),
            Err(ActionError::NotFound)
        ));
        assert!(!remains(&name));
        // Every Windows has the RPC service.
        assert!(remains("RpcSs"));
    }

    /// With administrator rights (as on CI), a service of the test's own
    /// goes: held open, it stays marked until the last handle closes, and
    /// deleting it again counts as done.
    #[test]
    fn a_service_of_its_own_is_deleted() {
        if !crate::privilege::is_elevated() {
            return;
        }
        let name = unique("ArgusDeleteTest");
        let scm = Handle(
            unsafe {
                OpenSCManagerW(
                    PCWSTR::null(),
                    PCWSTR::null(),
                    SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
                )
            }
            .expect("service manager"),
        );
        let (service, binary) = (
            wide(&name),
            wide(r"C:\Windows\System32\svchost.exe -k ArgusNone"),
        );
        // Never started; deleted below, or by the catalog when a check fails.
        let held = Handle(
            unsafe {
                CreateServiceW(
                    scm.0,
                    PCWSTR(service.as_ptr()),
                    PCWSTR(service.as_ptr()),
                    SERVICE_QUERY_STATUS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_DEMAND_START,
                    SERVICE_ERROR_IGNORE,
                    PCWSTR(binary.as_ptr()),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                )
            }
            .expect("test service"),
        );
        struct Gone<'a>(&'a str);
        impl Drop for Gone<'_> {
            fn drop(&mut self) {
                let _ = ServiceCatalog::default().delete(self.0);
            }
        }
        let _gone = Gone(&name);
        let catalog = ServiceCatalog::default();
        assert!(matches!(
            catalog.set_start_type_in_registry(&name, StartType::Disabled),
            Err(ActionError::Refused)
        ));
        // Exercise the underlying transaction on this disposable service only.
        super::write_registry_start_type(&name, StartType::AutoDelayed).unwrap();
        let key = super::open_registry_key(&name, super::KEY_READ, None).unwrap();
        assert_eq!(super::read_dword(&key, "Start"), Some(2));
        assert_eq!(super::read_dword(&key, "DelayedAutostart"), Some(1));
        drop(key);
        assert!(catalog.delete(&name).is_ok());
        assert!(remains(&name), "held open, it stays until closed");
        assert!(catalog.delete(&name).is_ok(), "marked already counts");
        drop(held);
        // The manager removes it once every handle is closed, and another
        // process (a scanner on a CI runner) may hold one a moment longer.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while remains(&name) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(!remains(&name));
        assert!(matches!(catalog.delete(&name), Err(ActionError::NotFound)));
    }

    #[test]
    fn registry_values_read_back_as_the_chosen_start_type() {
        for (start, name) in [
            (StartType::Auto, "auto"),
            (StartType::AutoDelayed, "autoDelayed"),
            (StartType::Manual, "manual"),
            (StartType::Disabled, "disabled"),
        ] {
            let (code, delayed) = start_values(start);
            assert_eq!(
                registry_start_name(code, delayed.unwrap_or(false)),
                Some(name)
            );
        }
    }

    #[test]
    fn delayed_flag_only_matters_for_automatic_starts() {
        assert_eq!(registry_start_name(3, true), Some("manual"));
        assert_eq!(registry_start_name(4, true), Some("disabled"));
        assert_eq!(registry_start_name(7, false), None);
    }

    #[test]
    fn thirty_days_idle_sweep_reclaims_service_config_cache() {
        let catalog = ServiceCatalog::default();
        let listed = catalog.list().unwrap();
        assert!(!listed.is_empty());
        assert!(catalog.cached_stats().0 > 0);

        sweep_caches_at(std::time::Instant::now() + std::time::Duration::from_secs(61));
        assert_eq!(catalog.cached_stats(), (0, 0, false));
    }
}
