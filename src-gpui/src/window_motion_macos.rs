//! In-place window fades are a Windows layered-window feature.
//!
//! The interface names the switch; here it always reads enabled and setting
//! it does nothing.
//!
//! ponytail: animate `NSWindow.alphaValue` here if the window is controlled
//! through AppKit.

use std::sync::atomic::{AtomicBool, Ordering};

static ENABLED: AtomicBool = AtomicBool::new(true);

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

pub fn set_enabled(_handle: Option<isize>, enabled: bool) {
    ENABLED.store(enabled, Ordering::Relaxed);
}
