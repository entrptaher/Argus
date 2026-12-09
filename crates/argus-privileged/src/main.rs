//! `argus-helper`: the macOS privileged helper daemon.
//!
//! Run by launchd (as a LaunchDaemon through `SMAppService`, or in the
//! per-user domain for local probes). It sits in `dispatch_main` serving
//! the Mach service `dev.argus.taskmanager.helper` until launchd stops it.

fn main() {
    std::process::exit(argus_privileged::xpc::run_server());
}
