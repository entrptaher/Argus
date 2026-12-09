use argus_app::commands as app_commands;
use argus_core::actions::{IoPriority, MemoryPriority, Priority, TreeKillReport};
use argus_core::app_windows::WindowAction;
use argus_core::details::ProcessDetails;

use super::{HostShellPort, ServicePrivilegeRouter};
use crate::AppState;
use crate::native_runtime::Host;
use crate::shell;
use crate::updater;
#[cfg(not(windows))]
use crate::service as argus_service;

pub fn desktop_shell() -> Option<crate::explorer::Identity> {
    app_commands::desktop_shell()
}

pub fn restart_explorer(pid: u32, create_time: i64) -> Result<(), crate::explorer::RestartError> {
    app_commands::restart_explorer(pid, create_time)
}

pub fn run_task(
    app: &Host,
    options: crate::tasks::TaskOptions,
) -> Result<(), crate::tasks::TaskError> {
    let owner = app
        .get_window("main")
        .and_then(|w| w.owner_handle())
        .unwrap_or(0);
    crate::tasks::launch_with(owner, options)
}

/// Opens Control Panel's User Accounts, as Task Manager's "Manage user
/// accounts" does. Started with the desktop's rights also when Argus is
/// elevated: Control Panel asks for elevation where a change needs it.
/// macOS opens the Users pane of System Settings instead.
pub fn open_user_accounts(app: &Host) -> Result<(), crate::tasks::TaskError> {
    #[cfg(target_os = "macos")]
    {
        let _ = app;
        std::process::Command::new("/usr/bin/open")
            .arg("x-apple.systempreferences:com.apple.preference.users")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|error| {
                let mut failure = crate::tasks::TaskError::default();
                failure.code = error.raw_os_error().unwrap_or(50).max(0) as u32;
                failure
            })
    }
    #[cfg(target_os = "linux")]
    {
        let _ = app;
        // Users & Groups settings: GNOME first, then KDE's module.
        let mut failure = crate::tasks::TaskError::default();
        for (program, args) in [
            ("gnome-control-center", &["user-accounts"][..]),
            ("kcmshell6", &["kcm_users"][..]),
            ("kcmshell5", &["kcm_users"][..]),
        ] {
            match std::process::Command::new(program)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Ok(_) => return Ok(()),
                Err(error) => {
                    failure.code = error.raw_os_error().unwrap_or(50).max(0) as u32;
                }
            }
        }
        Err(failure)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let owner = app
            .get_window("main")
            .and_then(|w| w.owner_handle())
            .unwrap_or(0);
        crate::tasks::launch(
            owner,
            "control.exe /name Microsoft.UserAccounts".into(),
            false,
        )
    }
}

/// Signs a user out of the sessions the process list showed for them. Acts
/// with Argus's own rights: another user's session needs an elevated Argus.
pub fn sign_out_user(
    state: &AppState,
    user: String,
    domain: String,
    sessions: Vec<u32>,
) -> Result<(), crate::app_command::HostActionError> {
    app_commands::sign_out_user(&state.sampler, user, domain, sessions).map_err(Into::into)
}

pub fn task_manager_status() -> Result<argus_service::taskmgr::Status, String> {
    argus_service::taskmgr::status().map_err(|error| crate::errors::format_taskmgr_error(&error))
}

pub fn open_native_task_manager() -> Result<(), String> {
    argus_service::taskmgr::open_native()
        .map_err(|error| crate::errors::format_taskmgr_error(&error))
}

pub fn manage_task_manager(
    action: argus_service::taskmgr::ManageTaskmgrAction,
) -> Result<argus_service::taskmgr::Status, String> {
    argus_service::taskmgr::manage(action).map_err(|failure| {
        log::warn!(
            "task manager {} failed {}",
            argus_core::diagnostics::action(action.as_str()),
            failure.log()
        );
        crate::errors::format_taskmgr_error(&failure.error)
    })
}

pub fn task_manager_ready(app: &Host) {
    for completion in argus_service::taskmgr::ready::complete() {
        if completion.should_show() {
            shell::show_main(app);
            crate::TASKMGR_COMPLETED.store(true, std::sync::atomic::Ordering::Release);
        }
        completion.acknowledge();
    }
}

pub fn set_interval(state: &AppState, ms: u64) {
    app_commands::set_interval(&state.sampler, ms);
}

pub fn set_paused(state: &AppState, paused: bool) {
    app_commands::set_paused(&state.sampler, paused);
}

/// Which process rows carry the counters only some optional columns and the
/// details pane show (`argus_core::ProcessExtra`); with `fill`, rows that
/// join are sampled at once. Only the interface calls it.
pub(crate) fn set_extra_counters(state: &AppState, rows: argus_core::ExtraCounters, fill: bool) {
    app_commands::set_extra_counters(&state.sampler, rows, fill);
}

pub fn process_details(pid: u32, path: Option<String>) -> ProcessDetails {
    app_commands::process_details(pid, path)
}

/// Reads a disk's details, on the caller's worker thread. The read reaches the
/// disk's storage driver: it is made with the marker on disk (`disk_reads`),
/// so that a read which brings the system down is not made again by itself at
/// the next start.
pub fn disk_details(index: u32) -> argus_core::hardware::disk_details::DiskDetails {
    crate::disk_reads::read(index, || argus_service::disk_details(index))
}

pub fn kill_process(
    state: &AppState,
    pid: u32,
    create_time: i64,
    force: bool,
) -> Result<(), crate::app_command::HostActionError> {
    app_commands::kill_process(
        state.elevated,
        &state.sampler,
        &ServicePrivilegeRouter,
        pid,
        create_time,
        force,
    )
    .map_err(Into::into)
}

pub fn kill_process_tree(
    state: &AppState,
    pid: u32,
    create_time: i64,
) -> Result<TreeKillReport, crate::app_command::HostActionError> {
    app_commands::kill_process_tree(
        state.elevated,
        &state.sampler,
        &ServicePrivilegeRouter,
        pid,
        create_time,
    )
    .map_err(Into::into)
}

pub fn set_priority(
    state: &AppState,
    pid: u32,
    create_time: i64,
    priority: Priority,
) -> Result<Priority, crate::app_command::HostActionError> {
    app_commands::set_priority(
        state.elevated,
        &state.sampler,
        &ServicePrivilegeRouter,
        pid,
        create_time,
        priority,
    )
    .map_err(Into::into)
}

pub fn set_efficiency_mode(
    state: &AppState,
    pid: u32,
    create_time: i64,
    on: bool,
) -> Result<(), crate::app_command::HostActionError> {
    app_commands::set_efficiency_mode(
        state.elevated,
        &state.sampler,
        &ServicePrivilegeRouter,
        pid,
        create_time,
        on,
    )
    .map_err(Into::into)
}

pub fn set_io_priority(
    state: &AppState,
    pid: u32,
    create_time: i64,
    priority: IoPriority,
) -> Result<(), crate::app_command::HostActionError> {
    app_commands::set_io_priority(
        state.elevated,
        &state.sampler,
        &ServicePrivilegeRouter,
        pid,
        create_time,
        priority,
    )
    .map_err(Into::into)
}

pub fn set_memory_priority(
    state: &AppState,
    pid: u32,
    create_time: i64,
    priority: MemoryPriority,
) -> Result<(), crate::app_command::HostActionError> {
    app_commands::set_memory_priority(
        state.elevated,
        &state.sampler,
        &ServicePrivilegeRouter,
        pid,
        create_time,
        priority,
    )
    .map_err(Into::into)
}

pub fn set_suspended(
    state: &AppState,
    pid: u32,
    create_time: i64,
    suspend: bool,
) -> Result<(), crate::app_command::HostActionError> {
    app_commands::set_suspended(
        state.elevated,
        &state.sampler,
        &ServicePrivilegeRouter,
        pid,
        create_time,
        suspend,
    )
    .map_err(Into::into)
}

/// Acts with Argus's own rights: the privileged service writes no dumps.
pub fn create_dump(
    state: &AppState,
    pid: u32,
    create_time: i64,
) -> Result<String, crate::app_command::HostActionError> {
    app_commands::create_dump(state.elevated, pid, create_time).map_err(Into::into)
}

pub fn registered_debugger() -> Option<String> {
    app_commands::registered_debugger()
}

pub fn debug_process(
    state: &AppState,
    pid: u32,
    create_time: i64,
) -> Result<(), crate::app_command::HostActionError> {
    app_commands::debug_process(state.elevated, pid, create_time).map_err(Into::into)
}

pub fn control_process_window(
    state: &AppState,
    pid: u32,
    create_time: i64,
    window: Option<isize>,
    action: WindowAction,
) -> Result<(), crate::app_command::HostActionError> {
    app_commands::control_process_window(
        state.elevated,
        &state.sampler,
        &HostShellPort(None),
        pid,
        create_time,
        window,
        action,
    )
    .map_err(Into::into)
}

/// Opens Explorer with the file selected.
pub fn reveal_in_explorer(path: String) -> Result<(), String> {
    app_commands::reveal_in_explorer(&HostShellPort(None), path)
}

pub fn app_info(app: &Host) -> argus_app::commands::AppInfo {
    let state = app.app();
    argus_app::commands::AppInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        build: env!("ARGUS_VERSION").into(),
        build_kind: argus_app::config::build_kind(env!("ARGUS_VERSION"), cfg!(debug_assertions)),
        windows: crate::diagnostics::windows_version().map(str::to_owned),
        elevated: state.elevated,
        updated: std::env::args().any(|a| a == updater::UPDATED_ARG),
        task_manager: state.task_manager_start,
        portable: !cfg!(debug_assertions) && updater::status(app).portable,
        kernel_sensors_supported: crate::platform::KERNEL_SENSORS_SUPPORTED,
    }
}
