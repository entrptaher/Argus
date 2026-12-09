//! Window placement persistence through the shared preferences file.
//!
//! The frame is read and written through AppKit on the main thread and
//! stored with `argus_app::preferences`, as on Windows. Coordinates are
//! AppKit's (origin at the bottom left of the screen); the file is only
//! read back here, so the convention stays consistent within macOS.
//!
//! ponytail: the saved rect is the frame rect (as read). Builds that
//! write the extra `frameH`/`contentH` keys restore it with
//! `setFrame:display:` and do not re-apply the zoom for a maximized
//! window -- its saved frame already is the zoomed size, but the window
//! comes back unzoomed. Older files without the extra keys restore
//! through the content-size path. `flush` synchronizes onto the main
//! queue when called off the main thread.

use std::ffi::c_void;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use argus_app::preferences::WindowPlacement;

static WINDOW: AtomicUsize = AtomicUsize::new(0);
static FILE: OnceLock<PathBuf> = OnceLock::new();
static LOGGED_SKIP: AtomicBool = AtomicBool::new(false);

fn log_skip_once(what: &str) {
    if !LOGGED_SKIP.swap(true, Ordering::Relaxed) {
        log::warn!("window placement {what}");
    }
}

fn window_ptr(handle: isize) -> usize {
    if handle > 1 {
        handle as usize
    } else {
        crate::platform::ns_window_ptr()
    }
}

// `dispatch_get_main_queue()` is `&_dispatch_main_q`: the symbol is the
// queue struct itself, so its ADDRESS is the queue handle (as in
// `shell_macos`).
unsafe extern "C" {
    static _dispatch_main_q: c_void;
    fn dispatch_sync_f(
        queue: *mut c_void,
        context: *mut c_void,
        work: unsafe extern "C" fn(*mut c_void),
    );
}

/// The `frameH`/`contentH` this build adds beside the shared placement
/// rect, when a saved file carries them and they agree with the rect.
fn extra_sizes(file: &Path, frame_h: i32) -> Option<(i32, i32)> {
    let bytes = std::fs::read(file).ok()?;
    let root: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let window = root.get("window")?;
    let saved_frame_h = i32::try_from(window.get("frameH")?.as_i64()?).ok()?;
    let content_h = i32::try_from(window.get("contentH")?.as_i64()?).ok()?;
    (saved_frame_h == frame_h && content_h > 0).then_some((saved_frame_h, content_h))
}

/// Adds `frameH`/`contentH` to the file's saved window object. The
/// shared `WindowPlacement` carries only the rect, so the keys ride
/// beside it inside the same object: readers that do not know them
/// ignore them, and older files simply lack them. Written through a
/// temp file + rename like `preferences::save`, on the flush thread.
fn store_extra_sizes(file: &Path, frame_h: i32, content_h: i32) {
    let result = (|| -> std::io::Result<()> {
        let mut root: serde_json::Value =
            serde_json::from_slice(&std::fs::read(file)?).map_err(std::io::Error::other)?;
        let window = root
            .get_mut("window")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or_else(|| std::io::Error::other("no saved window object"))?;
        window.insert("frameH".into(), serde_json::Value::from(frame_h));
        window.insert("contentH".into(), serde_json::Value::from(content_h));
        let temp = file.with_extension("window.tmp");
        {
            let mut out = std::fs::File::create(&temp)?;
            out.write_all(&serde_json::to_vec_pretty(&root).map_err(std::io::Error::other)?)?;
            out.sync_all()?;
        }
        std::fs::rename(temp, file)
    })();
    if let Err(error) = result {
        log::warn!(
            "save window frame sizes: {}",
            argus_core::diagnostics::io(&error)
        );
    }
}

/// Restores the saved placement and remembers the preferences file.
pub fn install(handle: isize, file: PathBuf) {
    let ptr = window_ptr(handle);
    if ptr != 0 {
        WINDOW.store(ptr, Ordering::Relaxed);
    }
    let _ = FILE.set(file.clone());
    if ptr == 0 {
        return;
    }
    if !crate::platform::objc::is_main_thread() {
        log_skip_once("restore skipped off the main thread");
        return;
    }
    let Some(saved) = argus_app::preferences::window(&file) else {
        return;
    };
    let [left, top, right, bottom] = saved.rect;
    let (width, height) = (right - left, bottom - top);
    if width <= 0 || height <= 0 {
        return;
    }
    let window = ptr as *mut c_void;
    unsafe {
        use crate::platform::objc::{
            Point, Rect, Size, call_bool, call_void_obj, call_void_point, call_void_rect_bool,
            call_void_size,
        };
        if extra_sizes(&file, height).is_some() {
            // The rect is the frame rect as saved: restore it whole, so
            // the title bar height comes back with it. No zoom call: a
            // maximized window's saved frame already is its zoomed
            // size, and `zoom:` on a fresh window would toggle against
            // that. Ceiling: it returns unzoomed at that size.
            call_void_rect_bool(
                window,
                "setFrame:display:",
                Rect {
                    origin: Point {
                        x: f64::from(left),
                        y: f64::from(top),
                    },
                    size: Size {
                        width: f64::from(width),
                        height: f64::from(height),
                    },
                },
                true,
            );
        } else {
            call_void_size(
                window,
                "setContentSize:",
                Size {
                    width: f64::from(width),
                    height: f64::from(height),
                },
            );
            // `bottom` is the AppKit top edge here (origin plus height).
            call_void_point(window, "setFrameTopLeftPoint:", Point { x: f64::from(left), y: f64::from(bottom) });
            if saved.maximized && !call_bool(window, "isZoomed") {
                call_void_obj(window, "zoom:", std::ptr::null_mut());
            }
        }
    }
}

pub fn prepare_show(handle: isize) {
    let ptr = window_ptr(handle);
    if ptr != 0 {
        WINDOW.store(ptr, Ordering::Relaxed);
    }
}

/// The window's frame rect: the direct `frame` method where its
/// struct-return ABI is the arm64 one, else the KVC `frame` NSValue's
/// point/size pair (the path every architecture agrees on).
fn frame_rect(window: *mut c_void) -> Option<crate::platform::objc::Rect> {
    use crate::platform::objc::{Rect, call_id_obj, call_point, call_size, string_utf8};
    #[cfg(target_arch = "aarch64")]
    {
        let rect = unsafe { crate::platform::objc::call_rect(window, "frame") };
        if rect.size.width > 0. && rect.size.height > 0. {
            return Some(rect);
        }
    }
    unsafe {
        let frame_key = string_utf8("frame");
        if frame_key.is_null() {
            return None;
        }
        let value = call_id_obj(window, "valueForKey:", frame_key);
        if value.is_null() {
            return None;
        }
        let origin = call_point(value, "pointValue");
        let size = call_size(value, "sizeValue");
        (size.width > 0. && size.height > 0.).then_some(Rect { origin, size })
    }
}

extern "C" fn flush_work(_context: *mut c_void) {
    flush_on_main();
}

/// Saves the current placement. Called on quit; off the main thread it
/// synchronizes onto the main queue instead of touching AppKit objects
/// from a background thread (dispatching from the main thread itself
/// would deadlock, hence the check first).
pub fn flush() {
    if crate::platform::objc::is_main_thread() {
        flush_on_main();
    } else {
        unsafe {
            dispatch_sync_f(
                &raw const _dispatch_main_q as *mut c_void,
                std::ptr::null_mut(),
                flush_work,
            );
        }
    }
}

fn flush_on_main() {
    let Some(file) = FILE.get() else {
        return;
    };
    let ptr = WINDOW.load(Ordering::Relaxed);
    if ptr == 0 {
        return;
    }
    if !crate::platform::objc::is_main_thread() {
        log_skip_once("save skipped off the main thread");
        return;
    }
    let window = ptr as *mut c_void;
    let Some(frame) = frame_rect(window) else {
        return;
    };
    // Content height beside the frame height: their difference is the
    // title bar. Stored for the restore path's frame/content pair.
    #[cfg(target_arch = "aarch64")]
    let content_h = {
        let content = unsafe { crate::platform::objc::call_rect(window, "contentLayoutRect") };
        if content.size.height > 0. {
            content.size.height
        } else {
            frame.size.height
        }
    };
    #[cfg(not(target_arch = "aarch64"))]
    let content_h = frame.size.height;
    let saved = WindowPlacement {
        rect: [
            frame.origin.x.round() as i32,
            frame.origin.y.round() as i32,
            (frame.origin.x + frame.size.width).round() as i32,
            (frame.origin.y + frame.size.height).round() as i32,
        ],
        maximized: unsafe { crate::platform::objc::call_bool(window, "isZoomed") },
    };
    if let Err(error) = argus_app::preferences::save_window(file, saved) {
        log::warn!(
            "save window placement: {}",
            argus_core::diagnostics::io(&error)
        );
        return;
    }
    // Only tag the file we just confirmed as holding this placement
    // (an unchanged placement is not rewritten by `save_window`).
    if argus_app::preferences::window(file) == Some(saved) {
        // The rect's own height, so the restore check compares equal
        // even where origin and size rounded in opposite directions.
        store_extra_sizes(
            file,
            saved.rect[3] - saved.rect[1],
            content_h.round() as i32,
        );
    }
}
