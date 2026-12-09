//! Single-instance ownership is an `flock` on a lock file in the local
//! data directory, held for the whole run.
//!
//! `acquire` mirrors the Windows module: the caller holds the returned
//! guard, `None` means another instance owns the identifier, and dropping
//! the guard releases the lock.
//!
//! A second start forwards a `show` line to the owner over a
//! Unix-domain socket in the same directory (0600, beside the lock
//! file) and exits; the owner shows its window. The listener thread
//! lives for the process; dropping the guard unlinks the socket.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::OnceLock;

use crate::native_runtime::{Host, Paths};

static HOST: OnceLock<Host> = OnceLock::new();

/// Notes the host a forwarded `show` should address; first call wins.
pub(crate) fn note_host(host: Host) {
    let _ = HOST.set(host);
}

/// Ownership of the identifier, released when dropped (closing the file
/// releases the `flock`, and the socket file is removed).
#[allow(dead_code)]
pub(crate) struct Owner {
    file: File,
    socket: PathBuf,
}

impl Drop for Owner {
    fn drop(&mut self) {
        let _ = self.file.unlock();
        if !self.socket.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.socket);
        }
    }
}

#[derive(Debug)]
#[allow(dead_code)]
pub(crate) struct Failure {
    operation: &'static str,
    error: io::Error,
}

/// The lock error's code, in the `.0` shape the Windows failure exposes.
#[allow(dead_code)]
pub(crate) struct FailureCode(pub u32);

impl Failure {
    pub(crate) fn code(&self) -> FailureCode {
        FailureCode(self.error.raw_os_error().unwrap_or(0).max(0) as u32)
    }

    pub(crate) fn report(&self) {
        log::warn!(
            "single-instance lock failed: operation={} code={}",
            self.operation,
            self.code().0
        );
    }
}

fn lock_path(id: &str) -> io::Result<PathBuf> {
    let dir = Paths::new(id.to_owned())
        .app_local_data_dir()
        .map_err(io::Error::other)?;
    std::fs::create_dir_all(&dir)?;
    // The identifier names the file; keep separators out of it.
    let name = id.replace(['/', '\\', '\0'], "_");
    Ok(dir.join(format!("{name}.lock")))
}

fn socket_path(id: &str) -> io::Result<PathBuf> {
    Ok(lock_path(id)?.with_extension("sock"))
}

/// Starts the forwarding listener for an instance that just took the
/// lock: clears any stale socket from a crashed owner (safe under the
/// held flock), binds beside the lock file at mode 0600 and serves for
/// the rest of the process. A bind failure only loses forwarding.
fn start_listener(socket: PathBuf) {
    let _ = std::fs::remove_file(&socket);
    let listener = match UnixListener::bind(&socket) {
        Ok(listener) => listener,
        Err(error) => {
            log::warn!(
                "instance socket bind failed: {}",
                argus_core::diagnostics::io(&error)
            );
            return;
        }
    };
    if let Err(error) = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
    {
        log::warn!(
            "instance socket permissions failed: {}",
            argus_core::diagnostics::io(&error)
        );
    }
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                continue;
            };
            let mut line = String::new();
            if BufReader::new(stream).read_line(&mut line).is_err() {
                continue;
            }
            if line.trim() == "show"
                && let Some(host) = HOST.get()
            {
                crate::shell::show_main(host);
            }
        }
    });
}

/// Takes ownership of `id`, or reports that another instance owns it.
#[allow(dead_code)]
pub(crate) fn acquire(id: &str, _args: &[String]) -> Result<Option<Owner>, Failure> {
    let failed = |operation, error| Failure { operation, error };
    let path = lock_path(id).map_err(|error| failed("lock file path", error))?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&path)
        .map_err(|error| failed("open lock file", error))?;
    match file.try_lock() {
        Ok(()) => {
            let socket = socket_path(id).unwrap_or_default();
            if !socket.as_os_str().is_empty() {
                start_listener(socket.clone());
            }
            Ok(Some(Owner { file, socket }))
        }
        Err(TryLockError::WouldBlock) => {
            // Ask the owner to show its window, then exit as before.
            if let Ok(socket) = socket_path(id)
                && let Ok(mut stream) = UnixStream::connect(&socket)
            {
                let _ = stream.write_all(b"show\n");
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
            Ok(None)
        }
        Err(TryLockError::Error(error)) => Err(failed("lock file", error)),
    }
}

/// Whether an instance with this identifier already owns its lock file.
pub fn running(id: &str) -> bool {
    let Ok(path) = lock_path(id) else {
        return false;
    };
    if !path.is_file() {
        return false;
    }
    let Ok(file) = OpenOptions::new().read(true).write(true).open(&path) else {
        return false;
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(TryLockError::WouldBlock) => true,
        Err(TryLockError::Error(_)) => false,
    }
}

pub(crate) fn shutdown(_app: &Host) {}
