//! Linux integration stays outside the GPUI view model.
//!
//! The surface mirrors `macos.rs`: `attach_window` records that the main
//! window exists (the interface addresses it through the placeholder
//! handle in `native_runtime`), starts the `--stop-after` timer, and
//! installs the (currently no-op) window-state persistence and the
//! shell hotkey/tray entry points. Appearance and motion are read once
//! through `gsettings` and cached; on KDE (no `gsettings` schema match)
//! they fall back to light / motion allowed.

use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};

use gpui_kit::{App, Window};

use crate::{
    Options,
    native_runtime::{Host, HostEvent, WindowPickOutcome},
};

static STOP_AFTER_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Starts the `--stop-after` timer, if asked for one (as on macOS, whose
/// host path has no such thread in `lib.rs`).
pub(crate) fn install_stop_after(host: &Host, options: &Options) {
    let Some(seconds) = options.stop_after else {
        return;
    };
    if STOP_AFTER_INSTALLED.swap(true, Ordering::Relaxed) {
        return;
    }
    let host = host.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
        crate::exit_now(&host);
    });
}

pub(crate) fn attach_window(host: &Host, options: &Options, window: &mut Window, _cx: &mut App) {
    let _ = window;
    host.bind_window();
    crate::instance::note_host(host.clone());
    install_stop_after(host, options);
    if let Some(native) = host.get_window("main") {
        if !options.test && let Ok(dir) = host.path().app_config_dir() {
            // `window_state_linux::install` is a no-op (placement
            // persistence is not wired on Linux yet); the call keeps
            // the attach sequence identical to the other platforms.
            crate::window_state::install(
                native.hwnd().unwrap_or(0),
                dir.join("preferences.json"),
            );
        }
        if !options.test {
            crate::shell::hotkey::init(host, &native);
            let _ = crate::shell::build_tray(host);
        }
    }
}

pub(crate) fn keep_on_top(_host: &Host, _on: bool) {
    // ponytail: GPUI's `Window` exposes activate/minimize but no
    // always-on-top level setter on Linux (checked the vendored
    // `window.rs`: `activate_window`, `minimize_window`, no level).
    // Upgrade: send the EWMH `_NET_WM_STATE_ABOVE` client message
    // through X11/Wayland once a display connection is owned here.
}

pub(crate) fn supports_backdrop() -> bool {
    false
}

pub(crate) fn is_dark(theme: crate::settings::Theme) -> bool {
    match theme {
        crate::settings::Theme::Dark => true,
        crate::settings::Theme::Light => false,
        crate::settings::Theme::System => system_dark_now(),
    }
}

/// Runs `gsettings get <schema> <key>` and returns the trimmed value.
fn gsettings(schema: &str, key: &str) -> Option<String> {
    let output = std::process::Command::new("gsettings")
        .args(["get", schema, key])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Some(text.trim().trim_matches('\'').to_owned())
}

/// The system appearance, read once and cached. GNOME's
/// `color-scheme` wins; a `-dark` GTK theme is the fallback; anything
/// else (including no `gsettings` at all, as on KDE) reads as light.
///
/// ponytail: cached for the run, so a live appearance change is not
/// seen until restart. Upgrade: watch the setting or re-read on a
/// timer like the macOS CFPreferences read in the sampler callback.
pub(crate) fn system_dark_now() -> bool {
    static DARK: OnceLock<bool> = OnceLock::new();
    *DARK.get_or_init(|| {
        if let Some(scheme) = gsettings("org.gnome.desktop.interface", "color-scheme")
            && scheme.contains("prefer-dark")
        {
            return true;
        }
        gsettings("org.gnome.desktop.interface", "gtk-theme")
            .is_some_and(|theme| theme.to_ascii_lowercase().contains("-dark"))
    })
}

pub(crate) fn system_motion() -> bool {
    static MOTION: OnceLock<bool> = OnceLock::new();
    *MOTION.get_or_init(|| {
        match gsettings("org.gnome.desktop.interface", "enable-animations").as_deref() {
            Some("false") => false,
            _ => true,
        }
    })
}

pub(crate) fn process_window(_pid: u32) -> Option<argus_core::app_windows::ProcessWindow> {
    None
}

/// The crosshair window picker does not exist here: end the request without
/// a pick rather than leave the interface waiting (as on macOS).
pub(crate) fn start_window_picker(host: &Host) {
    host.emit(HostEvent::WindowPicked(WindowPickOutcome::Cancelled));
}

pub(crate) fn cancel_window_picker(host: &Host) {
    host.emit(HostEvent::WindowPicked(WindowPickOutcome::Cancelled));
}

pub(crate) fn double_click_time() -> std::time::Duration {
    // ponytail: 400 ms is the KDE default-ish interval. Upgrade: read
    // the desktop's double-click setting (KDE `kdeglobals` /
    // `KGlobalSettings`) instead of fixing one value.
    std::time::Duration::from_millis(400)
}

pub(crate) const KERNEL_SENSORS_SUPPORTED: bool = false;
pub(crate) const INSTALLER_ARCH: &str = if cfg!(target_arch = "aarch64") {
    "arm64"
} else {
    "x64"
};

pub(crate) fn update_targets() -> [String; 2] {
    let platform = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    [platform.clone(), platform]
}

/// A non-interactive session has no meaning here: a window can be opened
/// (mirrors the macOS type; the Linux check is `DISPLAY`/`WAYLAND_DISPLAY`
/// presence in the compositor, not gated per session).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NonInteractiveSession;

impl NonInteractiveSession {
    pub(crate) fn session_label(&self) -> String {
        "unknown".into()
    }

    pub(crate) fn station_flags_label(&self) -> String {
        "unavailable".into()
    }
}

impl std::fmt::Display for NonInteractiveSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cannot start Argus in a non-interactive session")
    }
}

pub(crate) fn require_interactive_desktop() -> Result<(), NonInteractiveSession> {
    Ok(())
}
