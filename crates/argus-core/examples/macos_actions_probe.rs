//! macOS process-action probe: exercises the new
//! `/Users/developer/lab/argus-mac/crates/argus-core/src/actions.rs` macOS
//! implementations against ONE child process this probe spawns itself
//! (`sleep 120`). No other pid is ever signalled or reprioritised.
//!
//! `forge run -p argus-core --example macos_actions_probe`

#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use argus_core::ProcessBirthMs;
    use argus_core::actions::{self, ActionError, Priority};

    /// Ends the child however this probe ends: `Child` does not kill on
    /// drop, and a suspended child would never finish on its own.
    struct KillOnDrop(std::process::Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn report(failures: &mut u32, name: &str, ok: bool, detail: String) {
        if ok {
            println!("PASS {name} ({detail})");
        } else {
            println!("FAIL {name} ({detail})");
            *failures += 1;
        }
    }

    fn alive(pid: u32) -> bool {
        (unsafe { libc::kill(pid as libc::pid_t, 0) }) == 0
    }

    fn ps_state(pid: u32) -> Option<String> {
        let out = Command::new("ps")
            .args(["-o", "state=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        let state = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        (!state.is_empty()).then_some(state)
    }

    fn wait_for_ps_state(pid: u32, want: impl Fn(&str) -> bool) -> Option<String> {
        for _ in 0..40 {
            if let Some(state) = ps_state(pid) {
                if want(&state) {
                    return Some(state);
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        ps_state(pid)
    }

    let mut failures = 0u32;
    let mut child = KillOnDrop(
        Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep"),
    );
    let pid = child.0.id();
    println!("child pid={pid} (the only pid this probe acts on)");

    // (a) Birth-time verification: the real birth is accepted, a bogus one
    // is rejected with NotFound and the child is untouched.
    let birth = match actions::process_birth_ms(pid) {
        Ok(birth) => {
            println!("birth_ms={} pid={pid}", birth.raw());
            birth
        }
        Err(error) => {
            report(&mut failures, "birth-resolve", false, format!("{error:?}"));
            drop(child);
            return std::process::ExitCode::FAILURE;
        }
    };
    let positive = birth.raw() > 0;
    let accepted = actions::set_priority(pid, birth, Priority::Normal);
    let bogus = ProcessBirthMs::from_raw(birth.raw() + 60_000);
    let rejected = actions::set_priority(pid, bogus, Priority::Normal);
    report(
        &mut failures,
        "a birth-check",
        positive
            && matches!(accepted, Ok(Priority::Normal))
            && matches!(rejected, Err(ActionError::NotFound))
            && alive(pid),
        format!("accepted={accepted:?} bogus={rejected:?} alive={}", alive(pid)),
    );

    // (b) Priority: BelowNormal maps to nice 10; read it back raw.
    let below = actions::set_priority(pid, birth, Priority::BelowNormal);
    let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, pid as libc::id_t) };
    report(
        &mut failures,
        "b priority nice=10",
        matches!(below, Ok(Priority::BelowNormal)) && nice == 10,
        format!("set={below:?} getpriority={nice}"),
    );

    // (c) Suspend/resume: SIGSTOP shows as ps state T, SIGCONT clears it.
    let suspended = actions::set_suspended(pid, birth, true);
    let stopped = suspended.is_ok() && wait_for_ps_state(pid, |s| s.starts_with('T')).is_some();
    let resumed = actions::set_suspended(pid, birth, false);
    let running = resumed.is_ok()
        && wait_for_ps_state(pid, |s| !s.starts_with('T')).is_some()
        && alive(pid);
    report(
        &mut failures,
        "c suspend/resume",
        stopped && running,
        format!(
            "suspend={suspended:?} stopped_ps={:?} resume={resumed:?} running_ps={:?}",
            ps_state(pid).unwrap_or_default(),
            ps_state(pid).unwrap_or_default()
        ),
    );

    // (f) On-demand details for the live child.
    let details = argus_core::details::query(pid, None);
    let image = argus_core::details::image_path_of(pid);
    report(
        &mut failures,
        "f details",
        details.accessible
            && details
                .command_line
                .as_deref()
                .is_some_and(|line| line.contains("sleep"))
            && image.as_deref().is_some_and(|p| p.ends_with("/sleep"))
            && details.user.is_some(),
        format!(
            "command_line={:?} image={image:?} user={:?} priority_class={:?}",
            details.command_line, details.user, details.priority_class
        ),
    );

    // (e) Efficiency mode: structured unsupported error, never success.
    let efficiency = actions::set_efficiency_mode(pid, birth, true);
    report(
        &mut failures,
        "e efficiency-mode-unsupported",
        matches!(efficiency, Err(ActionError::UnsupportedPlatform)),
        format!("{efficiency:?}"),
    );

    // (d) Kill through the API and confirm termination by signal 9.
    let killed = actions::terminate(pid, birth, false);
    let status = child.0.wait();
    let signaled = matches!(status, Ok(s) if s.signal() == Some(libc::SIGKILL));
    report(
        &mut failures,
        "d kill",
        killed.is_ok() && signaled && !alive(pid),
        format!("terminate={killed:?} wait={status:?}"),
    );

    drop(child); // KillOnDrop is a no-op kill on the already-reaped child.
    if failures == 0 {
        println!("ALL PASS");
        std::process::ExitCode::SUCCESS
    } else {
        println!("{failures} FAILURE(S)");
        std::process::ExitCode::FAILURE
    }
}

#[cfg(not(target_os = "macos"))]
fn main() {}
