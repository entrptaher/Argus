//! The per-account administrator startup grant does not exist on macOS.
//! In its place the settings page reads the Phase A helper daemon's
//! `SMAppService` state, and the switch registers or unregisters that
//! daemon (approval, when required, happens in System Settings; this
//! host never reports an unapproved daemon as enabled).
//!
//! ponytail: the Windows grant relaunches Argus elevated. The macOS
//! helper never relaunches the app; turning the switch on only registers
//! the daemon, and the state it reports may stay "needs approval" until
//! an administrator acts in System Settings.

use crate::native_runtime::Host;
use crate::service::admin::Status;

pub fn painted() {}

pub fn status(app: &Host) -> Status {
    crate::service::admin::status(&app.config().identifier)
}

#[allow(unused_variables)]
pub fn set_mode(
    app: &Host,
    enabled: bool,
    _defer: bool,
    _repair: Option<bool>,
) -> Result<Status, String> {
    // The helper daemon exists only on macOS (`helper_macos` is gated to
    // it in `lib.rs`); elsewhere the grant switch is honestly refused
    // with the same incompatible sentence the failure path reports.
    #[cfg(target_os = "macos")]
    {
        let result = if enabled {
            crate::helper_macos::register_helper()
        } else {
            crate::helper_macos::unregister_helper()
        };
        if let Err((domain, code)) = result {
            log::warn!(
                "privileged helper registration change failed: domain={domain} code={code}"
            );
            return Err(argus_core::tr!("service.incompatible"));
        }
        return Ok(crate::service::admin::status(&app.config().identifier));
    }
    #[allow(unreachable_code)]
    Err(argus_core::tr!("service.incompatible"))
}

pub fn apply_mode(_app: &Host) -> Result<(), String> {
    Ok(())
}
