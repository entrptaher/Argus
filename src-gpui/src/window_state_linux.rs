//! Window placement persistence on Linux: not wired yet.
//!
//! The interface names the same three calls as on Windows/macOS
//! (`install` at attach, `prepare_show` before showing, `flush` on
//! quit). GPUI places the window; there is no frame read-back here yet,
//! so nothing is saved or restored.
//!
//! ponytail: noop install/flush/prepare_show. Upgrade: read the frame
//! through the GPUI window bounds in `attach_window` and save/restore
//! with `argus_app::preferences` as the macOS module does.

use std::path::PathBuf;

/// Restores the saved placement and remembers the preferences file.
pub fn install(_handle: isize, _file: PathBuf) {}

pub fn prepare_show(_handle: isize) {}

/// Saves the current placement. Called on quit.
pub fn flush() {}
