//! macOS stand-in for the Windows-only `argus-service` crate.
//!
//! The privileged Windows service does not exist on macOS. This module keeps
//! the type and function surface the host and interface name, and reports the
//! service as absent (`NotInstalled`) or an operation as unavailable. It never
//! reports a sensor or a privileged action as done.
//!
//! ponytail: only the surface the non-Windows build names is present, and the
//! operations return defaults or errors. The Phase A native macOS helper
//! (`crate::helper_macos`) backs only `admin` below; there is still no
//! privileged service behind the status/manage surface.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use argus_core::handles::HandleReport;
use argus_core::rules::{ProcessRule, RuleStats};
use serde::{Deserialize, Serialize};

pub const SERVICE_NAME: &str = "ArgusPrivileged";

fn unavailable() -> String {
    argus_core::tr!("service.incompatible")
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ServiceState {
    #[default]
    NotInstalled,
    Running,
    Stopped,
    StartPending,
    StopPending,
    Broken,
    DeletePending,
    Unavailable,
}

impl ServiceState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "notInstalled",
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::StartPending => "startPending",
            Self::StopPending => "stopPending",
            Self::Broken => "broken",
            Self::DeletePending => "deletePending",
            Self::Unavailable => "unavailable",
        }
    }
}

impl std::fmt::Display for ServiceState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RepairAction {
    Update,
    Repair,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Damage {
    Directory,
    Owner,
    Image,
    OwnerAndImage,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ServiceIssue {
    Incompatible,
    Text { message: String },
}

impl ServiceIssue {
    pub fn diagnostic(&self) -> std::borrow::Cow<'static, str> {
        "privileged service unavailable on macOS".into()
    }
}

fn deserialize_optional_issue<'de, D>(
    deserializer: D,
) -> Result<Option<ServiceIssue>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum WireIssue {
        Text(String),
        Structured(ServiceIssue),
    }
    Ok(
        Option::<WireIssue>::deserialize(deserializer)?.map(|wire| match wire {
            WireIssue::Text(message) => ServiceIssue::Text { message },
            WireIssue::Structured(issue) => issue,
        }),
    )
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceStatus {
    pub state: ServiceState,
    pub authorized: bool,
    pub version: Option<String>,
    #[serde(deserialize_with = "deserialize_optional_issue")]
    pub error: Option<ServiceIssue>,
    pub incompatible: bool,
    pub damage: Option<Damage>,
    pub repair: Option<RepairAction>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ManageServiceAction {
    Install,
    Update,
    Start,
    Uninstall,
    Repair,
}

impl ManageServiceAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Update => "update",
            Self::Start => "start",
            Self::Uninstall => "uninstall",
            Self::Repair => "repair",
        }
    }

    pub fn parse(action: &str) -> Option<Self> {
        match action {
            "install" => Some(Self::Install),
            "update" => Some(Self::Update),
            "start" => Some(Self::Start),
            "uninstall" => Some(Self::Uninstall),
            "repair" => Some(Self::Repair),
            _ => None,
        }
    }
}

/// No privileged service exists: the state is `NotInstalled`.
pub fn status() -> Result<ServiceStatus, ServiceIssue> {
    Ok(ServiceStatus::default())
}

pub fn manage(_action: ManageServiceAction) -> Result<ServiceStatus, ServiceIssue> {
    Err(ServiceIssue::Text {
        message: unavailable(),
    })
}

pub fn is_own_service(_name: &str) -> bool {
    false
}

pub fn find_handle_lockers(_paths: Vec<String>) -> HandleReport {
    HandleReport::default()
}

pub fn run_mode() -> Option<i32> {
    None
}

#[derive(Clone, Copy, Debug)]
pub enum Unsupported {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AdminError {
    Development,
    Fallback,
    Text { message: String },
}

#[derive(Debug, Clone)]
pub enum DriverError {
    Unsupported,
}

impl DriverError {
    pub fn replaceable(&self) -> bool {
        false
    }
}

pub mod driver {
    pub const SUPPORTED: bool = false;
    pub const MANAGE_ARG: &str = "--argus-driver-manage";
    pub const REPLACE_ARG: &str = "--argus-driver-replace";
    pub const CLEANUP_ARG: &str = "--argus-driver-cleanup";

    pub fn ensure_ready(_replace: bool) -> Result<(), super::DriverError> {
        Err(super::DriverError::Unsupported)
    }

    pub fn diagnostic_status() -> String {
        "kernel sensors are unavailable on macOS".into()
    }
}

pub mod admin {
    use serde::{Deserialize, Serialize};

    use super::AdminError;

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase", default)]
    pub struct Status {
        pub supported: bool,
        pub enabled: bool,
        pub ready: bool,
        pub elevated: bool,
        pub eligible: bool,
        pub error: Option<AdminError>,
    }

    pub const FALLBACK: &str = "--argus-admin-fallback";
    pub const STANDARD_ONCE: &str = "--argus-admin-standard-once";

    pub fn supported() -> bool {
        // The Phase A helper daemon: supported when its bundled plist is
        // found (any SMAppService status but NotFound/Unknown).
        #[cfg(target_os = "macos")]
        {
            let status = crate::helper_macos::sm_status();
            return status != crate::helper_macos::STATUS_NOT_FOUND
                && status != crate::helper_macos::STATUS_UNKNOWN;
        }
        #[allow(unreachable_code)]
        false
    }

    pub fn enabled(_id: &str) -> bool {
        #[cfg(target_os = "macos")]
        {
            return crate::helper_macos::sm_status() == crate::helper_macos::STATUS_ENABLED;
        }
        #[allow(unreachable_code)]
        false
    }

    pub fn status(_id: &str) -> Status {
        #[cfg(target_os = "macos")]
        {
            // Field meanings follow the Windows grant, mapped to the
            // helper: enabled = the daemon is SMAppService-enabled,
            // ready = enabled and answering XPC, elevated = this process
            // itself runs as root (false in normal use; the daemon is
            // the privileged side), eligible = the account may register
            // the daemon (approval happens in System Settings).
            let snap = crate::helper_macos::admin_snapshot();
            let supported = snap.sm_status != crate::helper_macos::STATUS_NOT_FOUND
                && snap.sm_status != crate::helper_macos::STATUS_UNKNOWN;
            let enabled = snap.sm_status == crate::helper_macos::STATUS_ENABLED;
            return Status {
                supported,
                enabled,
                ready: enabled && snap.connected,
                elevated: snap.process_root,
                eligible: supported,
                error: None,
            };
        }
        #[allow(unreachable_code)]
        Status::default()
    }

    pub fn source(_id: &str) -> Option<std::path::PathBuf> {
        None
    }

    pub fn launcher(_id: &str) -> Option<std::path::PathBuf> {
        None
    }

    pub fn launcher_arguments(_id: &str) -> Vec<String> {
        Vec::new()
    }

    pub fn handoff_args() -> Vec<String> {
        Vec::new()
    }

    pub fn can_drop_elevation() -> bool {
        false
    }

    pub fn is_copy(_path: &std::path::Path, _id: &str) -> bool {
        false
    }

    pub fn configure_support(_enable: bool) {}
    pub fn acknowledge(_args: &[String]) {}
    pub fn follow_layout(_id: &str) {}
    pub fn window_relaunch(_id: &str, _window: isize) {}
    pub fn trusted_handoff(_id: &str, _args: &[String]) -> bool {
        false
    }

    pub fn run_mode(_id: &str) -> Option<i32> {
        None
    }

    pub fn prepare(
        _id: &str,
        _args: &[String],
        _enable: bool,
    ) -> Result<Prepared, AdminError> {
        Err(AdminError::Development)
    }

    pub fn manage(_id: &str, _enable: bool) -> Result<Status, AdminError> {
        Err(AdminError::Development)
    }

    pub struct Prepared;

    impl Prepared {
        pub fn commit(self) -> Result<(), AdminError> {
            Err(AdminError::Development)
        }
    }
}

pub mod taskmgr {
    use serde::{Deserialize, Serialize};

    use super::ServiceIssue;

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum TaskmgrState {
        #[default]
        Disabled,
        Enabled,
        RecoveryNeeded,
        Conflict,
        Revoked,
    }

    impl TaskmgrState {
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Disabled => "disabled",
                Self::Enabled => "enabled",
                Self::RecoveryNeeded => "recoveryNeeded",
                Self::Conflict => "conflict",
                Self::Revoked => "revoked",
            }
        }
    }

    impl std::fmt::Display for TaskmgrState {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.as_str())
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum ManageTaskmgrAction {
        Enable,
        Restore,
    }

    impl ManageTaskmgrAction {
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Enable => "enable",
                Self::Restore => "restore",
            }
        }

        pub fn parse(action: &str) -> Option<Self> {
            match action {
                "enable" => Some(Self::Enable),
                "restore" => Some(Self::Restore),
                _ => None,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum ConflictKind {
        Conflict,
        Modified,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "camelCase")]
    pub enum ConflictDebugger {
        Empty,
        Value { value: String },
        NonText,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ConflictFound {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub debugger: Option<ConflictDebugger>,
        pub use_filter: bool,
        pub subkey_count: u32,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub subkeys: Vec<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "camelCase")]
    pub enum TaskmgrDetail {
        Native,
        Revoked,
        NeedsService,
        ServiceDamaged,
        ServiceRemoved,
        Enabled,
        EnabledOlder { version: String },
        Interrupted,
        RecordMissing,
        UnsafeRecovery,
        DevBuild,
        OtherAccount,
        Conflict {
            reason: ConflictKind,
            found: Option<ConflictFound>,
        },
        Service { issue: ServiceIssue },
        Text { message: String },
    }

    impl Default for TaskmgrDetail {
        fn default() -> Self {
            Self::Native
        }
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum Cause {
        #[default]
        Blocked,
        Permissions,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "camelCase")]
    pub enum Error {
        NotAllowed,
        NotActive,
        Text { message: String },
    }

    impl std::fmt::Display for Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("the Windows task manager replacement is unavailable on macOS")
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase", default)]
    pub struct Status {
        pub state: TaskmgrState,
        pub can_enable: bool,
        pub can_restore: bool,
        pub recovery_path: String,
        #[serde(deserialize_with = "deserialize_taskmgr_detail")]
        pub detail: TaskmgrDetail,
    }

    fn deserialize_taskmgr_detail<'de, D>(
        deserializer: D,
    ) -> Result<TaskmgrDetail, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum WireDetail {
            Text(String),
            Structured(TaskmgrDetail),
        }
        Ok(match WireDetail::deserialize(deserializer)? {
            WireDetail::Text(message) => TaskmgrDetail::Text { message },
            WireDetail::Structured(detail) => detail,
        })
    }

    impl Status {
        pub fn summary(&self) -> String {
            self.state.to_string()
        }
    }

    pub struct Failure {
        pub error: Error,
    }

    impl Failure {
        pub fn log(&self) -> String {
            "task manager replacement unavailable on macOS".into()
        }
    }

    pub type Assets = (&'static [u8], &'static [u8]);

    pub fn status() -> Result<Status, Error> {
        Ok(Status::default())
    }

    pub fn open_native() -> Result<(), Error> {
        Err(Error::NotAllowed)
    }

    pub fn manage(action: ManageTaskmgrAction) -> Result<Status, Box<Failure>> {
        let _ = action;
        Err(Box::new(Failure {
            error: Error::NotAllowed,
        }))
    }

    pub fn run_mode(_assets: Option<Assets>) -> Option<i32> {
        None
    }

    pub fn is_interface_copy(_path: &std::path::Path) -> bool {
        false
    }

    pub fn is_interface_name(_name: &str) -> bool {
        false
    }

    pub mod ready {
        pub fn complete() -> Vec<super::Completion> {
            Vec::new()
        }

        pub fn queue(_args: &[String]) -> bool {
            false
        }

        pub fn handover_failed(_args: &[String], _code: u32) {}
    }

    pub struct Completion;

    impl Completion {
        pub fn should_show(&self) -> bool {
            false
        }

        pub fn acknowledge(self) {}
    }
}

/// The process-rule runner does nothing without the privileged service: the
/// rules are kept by the interface and applied by a Windows executor only.
#[derive(Default)]
pub struct RuleRunner;

impl RuleRunner {
    pub fn inactive() -> Self {
        Self
    }

    pub fn spawn(_elevated: bool) -> Self {
        Self
    }

    pub fn set_rules(&self, _rules: Vec<ProcessRule>) {}

    pub fn stats(&self) -> HashMap<String, RuleStats> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        return argus_app::sampler::rule_stats_snapshot();
        #[allow(unreachable_code)]
        HashMap::new()
    }
}

/// A disk's details are read from its storage driver on Windows only; without
/// one, the fields stay unknown.
pub fn disk_details(_index: u32) -> argus_core::hardware::disk_details::DiskDetails {
    argus_core::hardware::disk_details::DiskDetails::default()
}

/// Kept for callers that take a path; there is no service installation to
/// describe.
pub fn issue_for_path(_code: u32, _path: PathBuf) -> ServiceIssue {
    ServiceIssue::Incompatible
}

pub fn is_unsafe_path(_code: u32) -> bool {
    false
}

/// Always absent.
pub fn is_installed(_id: &str) -> bool {
    let _ = Path::new("");
    false
}
