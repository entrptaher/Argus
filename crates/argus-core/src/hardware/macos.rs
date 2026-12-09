//! Shared macOS helpers for the hardware collectors: sysctl reads and
//! built-in tool execution. The sysctl helpers mirror the private ones in
//! `collector::macos` (that module is not visible from here).

use std::ffi::CString;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) fn sysctl_raw(name: &str, out: &mut [u8]) -> Option<usize> {
    let cname = CString::new(name).ok()?;
    let mut len = out.len();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            out.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len <= out.len()).then_some(len)
}

pub(crate) fn sysctl_u32(name: &str) -> Option<u32> {
    let mut buf = [0u8; 4];
    let len = sysctl_raw(name, &mut buf)?;
    (len == 4).then(|| u32::from_ne_bytes(buf))
}

pub(crate) fn sysctl_u64(name: &str) -> Option<u64> {
    let mut buf = [0u8; 8];
    let len = sysctl_raw(name, &mut buf)?;
    (len == 8).then(|| u64::from_ne_bytes(buf))
}

pub(crate) fn sysctl_string(name: &str) -> Option<String> {
    let cname = CString::new(name).ok()?;
    let mut len = 0usize;
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let got = sysctl_raw(name, &mut buf)?;
    buf.truncate(got);
    while buf.last() == Some(&0) {
        buf.pop();
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Runs a tool with an optional stdin payload and a deadline: stdout is
/// drained on its own thread (so a large listing cannot deadlock the
/// pipe), the child is polled, and on expiry it is killed and reaped
/// instead of orphaned. Returns `(success, stdout)`; `None` means the
/// tool did not finish inside `timeout` (or could not be spawned).
pub(crate) fn output_with_timeout(
    path: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Option<(bool, Vec<u8>)> {
    let mut child = Command::new(path)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::Builder::new()
        .name("argus-tool-out".into())
        .spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let _ = tx.send(buf);
        })
        .ok()?;
    if let Some(data) = input {
        let mut stdin = child.stdin.take()?;
        let (wtx, wrx) = std::sync::mpsc::channel::<()>();
        let owned = data.to_vec();
        std::thread::Builder::new()
            .name("argus-tool-in".into())
            .spawn(move || {
                use std::io::Write;
                let _ = stdin.write_all(&owned);
                drop(stdin);
                let _ = wtx.send(());
            })
            .ok()?;
        // The writer finishes when the pipe closes or the child dies;
        // the deadline poll below bounds the whole call regardless.
        let _ = wrx;
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    // The child has exited, so its stdout pipe is closed and the reader
    // thread is finishing; a short grace covers the scheduling gap.
    let stdout = rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    Some((status.success(), stdout))
}

/// Runs a built-in tool by absolute path and returns its stdout on success.
/// ponytail: tool-exec is the v1 fallback for facts with no user-space FFI
/// (diskutil, pmset, system_profiler, networksetup). Ceiling: replace with
/// IOKit/framework calls behind a privileged helper if one is approved.
pub(crate) fn run_tool(path: &str, args: &[&str]) -> Option<Vec<u8>> {
    let (success, stdout) =
        output_with_timeout(path, args, None, Duration::from_secs(8))?;
    success.then_some(stdout)
}

pub(crate) fn run_tool_text(path: &str, args: &[&str]) -> Option<String> {
    run_tool(path, args).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// Converts plist bytes from a tool (for example `diskutil -plist`) to JSON
/// by piping them through `/usr/bin/plutil`.
/// ponytail: plutil pipe is the v1 plist parser; no plist dependency is
/// added for this. Ceiling: a plist crate or IOKit dictionary if approved.
pub(crate) fn plist_to_json(plist: &[u8]) -> Option<serde_json::Value> {
    let (success, stdout) = output_with_timeout(
        "/usr/bin/plutil",
        &["-convert", "json", "-o", "-", "-"],
        Some(plist),
        Duration::from_secs(8),
    )?;
    if !success {
        return None;
    }
    serde_json::from_slice(&stdout).ok()
}
