//! Start at sign-in is a per-user autostart entry: a `.desktop` file in
//! `~/.config/autostart` (or `$XDG_CONFIG_HOME/autostart`), honored by
//! KDE/GNOME session autostart.
//!
//! Mirrors `autostart_macos`'s API. Enabling writes the entry naming the
//! executable with `--hidden`; disabling removes the file (the entry
//! also honors `Hidden=true`, but removal is the state `enabled` reads).
//!
//! ponytail: the entry is written but never started live (unlike the
//! macOS LaunchAgent bootstrap, which starts at once). The upgrade path
//! is none needed: session autostart reads the file at next sign-in.

use std::path::{Path, PathBuf};

use crate::native_runtime::Host;

/// The entry starts Argus hidden, as on the other platforms.
const ARGS: &str = "--hidden";

/// The entry name for a package name. The package name is the product
/// name for the default identifier and `<product> <identifier>`
/// otherwise (see `Host::new`), so the identifier is recovered from it;
/// anything else is used as it is. Mirrors the macOS label recovery.
fn entry_name(product: &str) -> String {
    let identifier = if product == argus_app::config::product_name() {
        argus_app::config::identifier().to_owned()
    } else if let Some(rest) = product
        .strip_prefix(argus_app::config::product_name())
        .and_then(|rest| rest.strip_prefix(' '))
        .filter(|rest| !rest.is_empty())
    {
        rest.to_owned()
    } else {
        product.to_owned()
    };
    identifier.replace(['/', '\\', '\0'], "_")
}

fn autostart_path(entry: &str) -> Result<PathBuf, String> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|home| !home.is_empty())
                .map(|home| PathBuf::from(home).join(".config"))
        })
        .ok_or_else(|| argus_core::os_message::io_error(&std::io::Error::other("HOME unset")))?;
    Ok(config.join("autostart").join(format!("{entry}.desktop")))
}

fn exec_line(exe: &Path) -> String {
    let text = exe.to_string_lossy();
    // Quote only when the path needs it (a space, quote or backslash):
    // a bare absolute path is the form other autostart entries use.
    if text.contains([' ', '"', '\\']) {
        let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\" {ARGS}")
    } else {
        format!("{text} {ARGS}")
    }
}

fn desktop_entry(exe: &Path, name: &str) -> String {
    // The display name is the product name; keep newlines out of the file.
    let name = name.replace(['\n', '\r', '\0'], " ");
    format!(
        "[Desktop Entry]\nType=Application\nName={name}\nExec={}\nHidden=false\nTerminal=false\n",
        exec_line(exe)
    )
}

fn enable_with_name(entry: &str, display_name: &str, exe: &Path) -> Result<(), String> {
    let path = autostart_path(entry)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| argus_core::os_message::io_error(&error))?;
    }
    std::fs::write(&path, desktop_entry(exe, display_name))
        .map_err(|error| argus_core::os_message::io_error(&error))
}

/// The installed executable, if a usual install location holds it. There
/// is no uninstall registry here: a fixed lookup plus this process's own
/// executable when it is not a build-tree binary.
pub(crate) fn installed(product: &str) -> Option<PathBuf> {
    let binary = product
        .split(' ')
        .next()
        .unwrap_or("argus")
        .to_ascii_lowercase();
    let mut candidates = vec![
        PathBuf::from("/usr/local/bin").join(&binary),
        PathBuf::from("/usr/bin").join(&binary),
        PathBuf::from("/opt/Argus").join(&binary),
    ];
    if let Ok(exe) = std::env::current_exe()
        && !exe.to_string_lossy().contains("/target/")
    {
        candidates.push(exe);
    }
    candidates.into_iter().find(|path| path.is_file())
}

pub fn running_as_copy() -> bool {
    // There is no privileged-service interface copy on Linux.
    false
}

pub fn is_interface_copy(_path: &Path) -> bool {
    false
}

pub fn enabled(product: &str) -> bool {
    let Ok(path) = autostart_path(&entry_name(product)) else {
        return false;
    };
    if !path.is_file() {
        return false;
    }
    // Enabled is the file present without `Hidden=true`.
    let Ok(text) = std::fs::read_to_string(&path) else {
        return false;
    };
    !text
        .lines()
        .any(|line| line.trim() == "Hidden=true")
}

pub fn enable_installed(product: &str) -> Result<(), String> {
    let exe = installed(product)
        .ok_or_else(|| argus_core::tr!("host.autostartNotInstalled").to_string())?;
    enable_path(product, &exe)
}

pub fn enable_current(product: &str) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|error| argus_core::os_message::io_error(&error))?;
    // A build-tree executable is rebuilt and moved; a sign-in entry
    // naming it would start a stale or missing program (as on macOS).
    if exe.to_string_lossy().contains("/target/") {
        return Err(argus_core::os_message::io_error(&std::io::Error::other(
            "starting at sign-in cannot be enabled for a build-tree executable; install the app first",
        )));
    }
    enable_path(product, &exe)
}

pub fn enable_path(product: &str, exe: &Path) -> Result<(), String> {
    enable_with_name(&entry_name(product), product, exe)
}

pub fn enable_admin(app: &Host, path: &Path) -> Result<(), String> {
    // No administrator launcher exists here; the entry names `path` itself.
    enable_with_name(
        &app.config().identifier.replace(['/', '\\', '\0'], "_"),
        &app.package_info().name,
        path,
    )
}

pub fn disable(product: &str) -> Result<(), String> {
    let path = autostart_path(&entry_name(product))?;
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(argus_core::os_message::io_error(&error)),
    }
}

pub fn follow_admin(app: &Host, previous_source: Option<&Path>) {
    let product = app.package_info().name.clone();
    if !enabled(&product) {
        return;
    }
    // ponytail: only the previous source is retraced; an administrator
    // launcher does not exist here to prefer (as on macOS).
    if let Some(path) = previous_source
        && let Err(error) = enable_path(&product, path)
    {
        log::warn!("startup autostart entry retarget: {error}");
    }
}
