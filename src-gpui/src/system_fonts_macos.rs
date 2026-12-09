//! Installed font families for the font choice.
//!
//! DirectWrite is Windows-only. The family list is empty and a family is
//! "not listed" rather than reported usable, so the interface falls back to
//! its configured family instead of naming one it did not check.
//!
//! ponytail: read `CTFontManagerCopyAvailablePostScriptNames` or CoreText's
//! collection here to fill the picker.

use argus_core::i18n::Locale;
use argus_view_logic::fonts::Family;

pub(crate) fn installed_families(_locale: Locale) -> Vec<Family> {
    Vec::new()
}

pub(crate) fn family_usable(_name: &str) -> Option<bool> {
    None
}
