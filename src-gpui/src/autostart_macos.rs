//! Start at sign-in is a per-user LaunchAgent: a plist in
//! `~/Library/LaunchAgents`, loaded with `launchctl bootstrap`.
//!
//! ponytail: enabling loads the agent at once, which starts Argus now
//! rather than only at the next sign-in if the agent was not loaded.
//! The upgrade path is to write the plist and load it with no live start,
//! or to use `SMAppService` for a bundled app.

use std::path::{Path, PathBuf};

use crate::native_runtime::Host;

/// The entry starts Argus hidden, as on Windows.
const ARGS: &str = "--hidden";

unsafe extern "C" {
    fn getuid() -> u32;
}

fn uid() -> u32 {
    unsafe { getuid() }
}

/// The LaunchAgent label for a package name. The package name is the
/// product name for the default identifier and `<product> <identifier>`
/// otherwise (see `Host::new`), so the identifier is recovered from it;
/// anything else is used as it is.
fn label(product: &str) -> String {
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

fn plist_path(label: &str) -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .ok_or_else(|| argus_core::os_message::io_error(&std::io::Error::other("HOME unset")))?;
    Ok(PathBuf::from(home)
        .join("Library/LaunchAgents")
        .join(format!("{label}.plist")))
}

fn xml_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            ch => escaped.push(ch),
        }
    }
    escaped
}

fn plist(exe: &Path, label: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \t<key>Label</key>\n\
         \t<string>{}</string>\n\
         \t<key>ProgramArguments</key>\n\
         \t<array>\n\
         \t\t<string>{}</string>\n\
         \t\t<string>{}</string>\n\
         \t</array>\n\
         \t<key>RunAtLoad</key>\n\
         \t<true/>\n\
         </dict>\n\
         </plist>\n",
        xml_escape(label),
        xml_escape(&exe.to_string_lossy()),
        xml_escape(ARGS),
    )
}

fn launchctl(args: &[String]) -> Result<(), String> {
    let output = std::process::Command::new("launchctl")
        .args(args)
        .output()
        .map_err(|error| argus_core::os_message::io_error(&error))?;
    if output.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        Err(argus_core::os_message::io_error(&std::io::Error::other(
            if detail.is_empty() {
                format!("launchctl exited with {}", output.status)
            } else {
                // `launchctl` names the domain and label, never a secret.
                format!("launchctl: {detail}")
            },
        )))
    }
}

fn domain() -> String {
    format!("gui/{}", uid())
}

/// Whether launchd has the agent loaded (its plist alone is not proof:
/// a stale plist after a failed bootstrap would read as enabled).
fn loaded(label: &str) -> bool {
    std::process::Command::new("launchctl")
        .args(["print", &format!("{}/{}", domain(), label)])
        .output()
        .is_ok_and(|output| output.status.success())
}

fn enable_with_label(label: &str, exe: &Path) -> Result<(), String> {
    let path = plist_path(label)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| argus_core::os_message::io_error(&error))?;
    }
    std::fs::write(&path, plist(exe, label))
        .map_err(|error| argus_core::os_message::io_error(&error))?;
    // Re-enabling replaces the loaded agent. A bootout that finds
    // nothing loaded is not an error (the first enable), but a bootout
    // that fails while the agent stays loaded is: bootstrapping over it
    // would only report it as already loaded.
    let bootout = launchctl(&[
        "bootout".into(),
        domain(),
        format!("{}/{}", domain(), label),
    ]);
    if let Err(error) = bootout
        && loaded(label)
    {
        return Err(error);
    }
    match launchctl(&[
        "bootstrap".into(),
        domain(),
        path.to_string_lossy().into_owned(),
    ]) {
        Ok(()) => Ok(()),
        // Loaded between the bootout check and the bootstrap: the agent
        // is in place under this label, which is the enabled state.
        Err(error)
            if error.to_ascii_lowercase().contains("already") && loaded(label) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// The installed app's executable, if the usual bundle is in place. There
/// is no uninstall registry here, so this is a fixed lookup.
pub(crate) fn installed(product: &str) -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from("/Applications/Argus.app/Contents/MacOS/Argus"),
        PathBuf::from(format!(
            "/Applications/{product}.app/Contents/MacOS/{product}"
        )),
    ];
    if let Ok(exe) = std::env::current_exe()
        && let Some(bundle) = exe
            .ancestors()
            .find(|path| path.extension().is_some_and(|ext| ext == "app"))
    {
        candidates.push(bundle.join("Contents/MacOS").join(
            exe.file_name().unwrap_or_default(),
        ));
    }
    candidates.into_iter().find(|path| path.is_file())
}

pub fn running_as_copy() -> bool {
    // There is no privileged-service interface copy on macOS.
    false
}

pub fn is_interface_copy(_path: &Path) -> bool {
    false
}

pub fn enabled(product: &str) -> bool {
    let label = label(product);
    plist_path(&label).is_ok_and(|path| path.is_file()) && loaded(&label)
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
    // naming it would start a stale or missing program. Refuse instead
    // of writing an entry that cannot be trusted.
    if exe.to_string_lossy().contains("/target/") {
        return Err(argus_core::os_message::io_error(&std::io::Error::other(
            "starting at sign-in cannot be enabled for a build-tree executable; install the app first",
        )));
    }
    enable_path(product, &exe)
}

pub fn enable_path(product: &str, exe: &Path) -> Result<(), String> {
    enable_with_label(&label(product), exe)
}

pub fn enable_admin(app: &Host, path: &Path) -> Result<(), String> {
    // No administrator launcher exists here; the entry names `path` itself.
    // ponytail: `--hidden` only; the Windows launcher arguments have no
    // macOS counterpart. Upgrade: carry them if an admin route appears.
    enable_with_label(&app.config().identifier.replace(['/', '\\', '\0'], "_"), path)
}

pub fn disable(product: &str) -> Result<(), String> {
    let label = label(product);
    // Not loaded is fine; the plist removal below is the real disable.
    let _ = launchctl(&[
        "bootout".into(),
        domain(),
        format!("{}/{}", domain(), label),
    ]);
    let path = plist_path(&label)?;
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
    // launcher does not exist here to prefer. Upgrade: prefer the
    // installed bundle when one is present.
    if let Some(path) = previous_source
        && let Err(error) = enable_path(&product, path)
    {
        log::warn!("startup LaunchAgent retarget: {error}");
    }
}
