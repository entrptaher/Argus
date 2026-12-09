//! In-app updates are a Windows installer feature.
//!
//! The interface still names the update types and the settings page names the
//! proxy presets. This module keeps those names, reports the updater as
//! disabled, and refuses to install: it never says an update was checked or
//! installed.
//!
//! ponytail: no feed is fetched and no installer runs. The upgrade path is a
//! signed macOS update channel behind this module.

use std::sync::Mutex;

use crate::native_runtime::Host;
use crate::update_state::Inner;

pub use crate::update_state::{InstallError, ReleaseEntry, UpdatePhase, UpdateStatus, Updates};
pub use argus_app::config::PROXY_PRESETS;

pub(crate) const REPO: &str = "https://github.com/Ray-lea/Argus";
pub(crate) const UPDATED_ARG: &str = "--updated";

pub fn init_updates(_identifier: &str, _settings_unread: bool) -> (Updates, bool) {
    let status = UpdateStatus {
        state: UpdatePhase::Disabled,
        ..Default::default()
    };
    let (restored, _) = tokio::sync::watch::channel(true);
    (Updates(Mutex::new(Inner::new(status)), restored), false)
}

pub fn start(_app: &Host) {}

pub fn status(app: &Host) -> UpdateStatus {
    app.updates().0.lock().unwrap().status.clone()
}

pub async fn check(_app: &Host) {}

pub fn reset(_app: &Host) {}

pub fn install(_app: &Host) -> Result<(), InstallError> {
    Err(InstallError {
        cancelled: false,
        message: "the update installer is unavailable on macOS".into(),
    })
}

pub fn normalize_proxy(proxy: &str) -> Result<String, String> {
    let proxy = proxy.trim();
    if proxy.is_empty() {
        return Ok(String::new());
    }
    let url = url::Url::parse(proxy).map_err(|_| argus_core::tr!("updater.proxyInvalid"))?;
    match url.scheme() {
        "http" | "https" => Ok(proxy.to_owned()),
        _ => Err(argus_core::tr!("updater.proxyInvalid")),
    }
}

pub fn open_release_page(version: &str) -> Result<(), String> {
    crate::shell::open_url(&format!("{REPO}/releases/tag/v{version}"))
}

pub fn run_mode() -> Option<i32> {
    None
}

pub fn take_relaunch_hidden(_app: &Host) -> bool {
    false
}
