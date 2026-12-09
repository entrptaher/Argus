//! Window placement persistence on Linux, through the shared
//! preferences file (`preferences.json`, same `window` object as on
//! Windows/macOS: a frame rect in screen pixels plus the maximized
//! flag).
//!
//! The frame is read and restored through X11 (see `platform::x11`):
//! `install` remembers the window id and the file and moves the window
//! to the saved rect, `flush` reads the current frame back at quit.
//! Coordinates are X11 physical pixels with a top-left origin, like
//! the other platforms' files.
//!
//! ponytail: X11 only. On Wayland there is no window id here and no
//! frame read-back without a GPUI `App`/`Context` (the bounds observer
//! lives on `Context`, which `attach_window` does not have), so
//! nothing is saved; `platform::linux::attach_window` still restores
//! the saved size through `Window::resize` there. A window minimized
//! at quit keeps its previous saved rect (an iconified window's
//! geometry is not trusted). Upgrade: keep the GPUI window handle and
//! observe its bounds for the Wayland save.

use std::path::PathBuf;
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use argus_app::preferences::WindowPlacement;

static WINDOW: AtomicU64 = AtomicU64::new(0);
static FILE: OnceLock<PathBuf> = OnceLock::new();
static LOGGED_SKIP: AtomicBool = AtomicBool::new(false);

fn log_skip_once(what: &str) {
    if !LOGGED_SKIP.swap(true, Ordering::Relaxed) {
        log::warn!("window placement {what}");
    }
}

fn store(handle: isize) {
    if handle > 0 {
        WINDOW.store(handle as u64, Ordering::Relaxed);
    }
}

/// Restores the saved placement and remembers the preferences file.
/// `handle` is the X11 window id (0 on Wayland, where only the file
/// is remembered and the saved size was already restored at attach).
pub fn install(handle: isize, file: PathBuf) {
    store(handle);
    let _ = FILE.set(file.clone());
    let xid = WINDOW.load(Ordering::Relaxed);
    if xid == 0 {
        return;
    }
    if let Some(saved) = argus_app::preferences::window(&file) {
        crate::platform::x11::move_resize(xid, saved.rect, saved.maximized);
    }
}

pub fn prepare_show(handle: isize) {
    store(handle);
}

/// Saves the current placement. Called on quit; the X11 queries are
/// thread-safe, so the stop-after thread's flush reads the same frame
/// as the main thread's.
pub fn flush() {
    let Some(file) = FILE.get() else {
        return;
    };
    let xid = WINDOW.load(Ordering::Relaxed);
    if xid == 0 {
        log_skip_once("save skipped: no X11 window (Wayland)");
        return;
    }
    let Some((rect, mapped, maximized)) = crate::platform::x11::frame_geometry(xid) else {
        log_skip_once("save skipped: window geometry unavailable");
        return;
    };
    if !mapped {
        log_skip_once("save skipped: window minimized at quit");
        return;
    }
    let saved = WindowPlacement { rect, maximized };
    if let Err(error) = argus_app::preferences::save_window(file, saved) {
        log::warn!(
            "save window placement: {}",
            argus_core::diagnostics::io(&error)
        );
    }
}
