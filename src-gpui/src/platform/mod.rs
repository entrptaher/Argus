//! Platform adapters own native window, activation and shell integration.
#[cfg(target_os = "windows")]
mod collation;
#[cfg(target_os = "windows")]
mod regional;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub(crate) use windows::*;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub(crate) use macos::*;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::*;

/// Registers platform-specific collation and regional format providers with
/// `argus_view_logic`.
pub(crate) fn register_view_providers() {
    #[cfg(target_os = "windows")]
    {
        argus_view_logic::collation::set_provider(collation::Win32CollationProvider::default());
        argus_view_logic::regional::set_provider(regional::Win32RegionalProvider);
    }
    // macOS and Linux use the default providers of `argus_view_logic`:
    // case-insensitive, numeric-aware UTF-8 sort keys and the invariant
    // regional number format. They are sane byte-wise for the process
    // lists, so no `strcoll` provider is registered on either.
    #[cfg(not(target_os = "windows"))]
    {}
}
