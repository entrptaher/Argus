//! Error text for the non-Windows host.
//!
//! The Windows modules translate structured service and task-manager errors.
//! Without those services, the interface only needs a localized sentence for
//! the codes it can receive; the details of a Windows service error cannot
//! reach it here.
//!
//! ponytail: every service, driver and task-manager failure reads as the same
//! "unavailable" sentence. The upgrade path is to translate the macOS helper's
//! structured errors here.

use argus_core::actions::ActionError;
use argus_core::filelock::RestartManagerError;
use argus_core::handles::{HandleFailure, HandleScanIssue};
use argus_core::tr;
use crate::service::{AdminError, DriverError, ServiceIssue};
use crate::service::taskmgr::{Error as TaskmgrError, TaskmgrDetail};

fn unavailable() -> String {
    tr!("service.incompatible")
}

fn format_handle_scan_issue(issue: &HandleScanIssue) -> String {
    match issue {
        HandleScanIssue::TooManyPaths => tr!("core.handles.tooMany"),
        HandleScanIssue::LocalPathsOnly => tr!("core.handles.localPathsOnly"),
        HandleScanIssue::ReparsePoint => tr!("core.handles.reparsePoint"),
        HandleScanIssue::NtStatus(status) => {
            tr!("core.handles.ntStatus", status = format!("0x{status:08X}"))
        }
        HandleScanIssue::LocalDisksOnly => tr!("core.handles.localDisksOnly"),
        HandleScanIssue::UnresolvedName => tr!("core.handles.unresolvedName"),
        HandleScanIssue::UnknownTable => tr!("core.handles.unknownTable"),
        HandleScanIssue::UnknownFileType => tr!("core.handles.unknownFileType"),
    }
}

/// Mirrors the Windows `format_action_error`: `None` for the kinds the
/// frontend localizes itself (including `UnsupportedPlatform`), `Some`
/// text only where the Windows host produces a sentence -- with OS
/// codes as a localized code line (`hresult_text` has no Windows
/// message to add on this platform) instead of any Debug text.
pub(crate) fn format_action_error(error: &ActionError) -> Option<String> {
    match error {
        ActionError::Ipv4Only => Some(tr!("core.connections.ipv4Only")),
        ActionError::DebuggerUnregistered => Some(tr!("core.debugger.unregistered")),
        ActionError::ServiceStopTimeout => Some(tr!("core.services.stopTimeout")),
        ActionError::StartupManaged => Some(tr!("startup.managed")),
        ActionError::StartupUnavailable => Some(tr!("startup.unavailable")),
        ActionError::StartupChanged => Some(tr!("startup.changed")),
        ActionError::HandleScan(issue) => Some(format_handle_scan_issue(issue)),
        ActionError::Os { code } => Some(argus_core::os_message::hresult_text(*code)),
        ActionError::Shell { code } => Some(format!("SHFileOperation 0x{code:X}")),
        ActionError::DesktopShell => Some(tr!("host.desktopShellTerminate")),
        ActionError::UnexpectedReply => Some(tr!("host.serviceReply")),
        ActionError::AccessDenied
        | ActionError::NotFound
        | ActionError::Critical
        | ActionError::CriticalityUnknown
        | ActionError::Refused
        | ActionError::StillSuspended
        | ActionError::UnsupportedPlatform
        | ActionError::WindowRejected
        | ActionError::Failed => None,
    }
}

pub(crate) fn format_handle_failure(_failure: &HandleFailure) -> String {
    unavailable()
}

pub(crate) fn format_restart_manager_error(_error: &RestartManagerError) -> String {
    unavailable()
}

pub(crate) fn format_service_issue(_issue: &ServiceIssue) -> String {
    unavailable()
}

pub(crate) fn format_admin_error(_error: &AdminError) -> String {
    unavailable()
}

pub(crate) fn format_driver_error(_error: &DriverError) -> String {
    unavailable()
}

pub(crate) fn format_taskmgr_error(_error: &TaskmgrError) -> String {
    unavailable()
}

pub(crate) fn format_taskmgr_detail(_detail: &TaskmgrDetail) -> String {
    unavailable()
}
