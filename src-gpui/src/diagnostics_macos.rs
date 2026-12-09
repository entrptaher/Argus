//! Diagnostics that the interface asks for on macOS.
//!
//! The Windows environment reader (registry version, token kind) has no
//! meaning here. The interface only names `windows_version`; it answers
//! "unknown" rather than invent a value.

pub(crate) fn windows_version() -> Option<&'static str> {
    None
}
