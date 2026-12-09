//! AI access on macOS: the Unix-domain socket this instance answers AI
//! clients on while the setting is on, what it answers from, the state the
//! settings page shows, and the bridge an AI client starts (`argus --mcp`).
//! The questions, answers and MCP itself are `argus_app::automation`'s; the
//! wire framing is the Windows pipe's (`argus_service::user_pipe`): a 32-bit
//! little-endian length, then the bytes, one request and one reply per
//! connection.
//!
//! The socket exists only while AI access is on: `automation.sock` in the
//! local data directory, mode 0600, beside the settings. Answering reads the
//! latest sample and the history files: it never samples again, wakes the
//! interface or touches a disk's details.

use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use argus_app::automation::answers::{self, Sources};
use argus_app::automation::format::{local_offset, now_ms};
use argus_app::automation::protocol::{self, PROTOCOL, Query, Request};
use argus_app::automation::{LastAccess, Refusal, Reply, mcp};
use argus_core::services::ServiceInfo;
use argus_core::startup::StartupItem;
use argus_core::Snapshot;
use serde_json::Value;

use crate::native_runtime::{Host, Paths};

pub use argus_app::automation::AccessStatus;

/// How long a bridge waits while the instance answers another client.
const BUSY_WAIT: Duration = Duration::from_secs(10);
/// How long a bridge waits for an answer: a year of history takes seconds.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the socket end waits for a request and for the client to read
/// the reply, as the Windows pipe's exchange does.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);
/// The socket's file name in the local data directory.
const SOCKET_NAME: &str = "automation.sock";

struct Server {
    stop: Arc<AtomicBool>,
    socket: PathBuf,
    thread: JoinHandle<()>,
}

impl Server {
    /// Ends the accept loop: the flag stops it, a connection to itself wakes
    /// the blocking accept.
    fn wake(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.socket);
    }
}

struct State {
    server: Option<Server>,
    /// Why the socket could not be opened or stopped answering: the
    /// system's error code, as the settings page shows it.
    failure: Option<u32>,
    last: Option<LastAccess>,
}

static STATE: Mutex<State> = Mutex::new(State {
    server: None,
    failure: None,
    last: None,
});

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Opens the socket or closes it, as the setting says. Opening again after a
/// failure tries again.
pub fn apply(host: &Host, on: bool) {
    let mut state = state();
    if on {
        if state
            .server
            .as_ref()
            .is_some_and(|server| !server.thread.is_finished())
        {
            return;
        }
        // A finished thread dropped its socket file; take its handle before
        // binding the same path again.
        if let Some(old) = state.server.take() {
            let _ = old.thread.join();
        }
        match start(host) {
            Ok(server) => {
                state.server = Some(server);
                state.failure = None;
                log::info!("AI access: listening");
            }
            Err(code) => {
                state.server = None;
                state.failure = Some(code);
                log::warn!("AI access: the socket could not be opened; error={code}");
            }
        }
    } else {
        state.failure = None;
        let Some(server) = state.server.take() else {
            return;
        };
        server.wake();
        // Connections still answering note their last answer under the same
        // lock; the accept thread has stopped by the time it is joined.
        drop(state);
        let _ = server.thread.join();
        log::info!("AI access: stopped");
    }
}

/// Stops answering at exit, without waiting for an answer in progress.
pub fn shutdown() {
    if let Some(server) = state().server.as_ref() {
        server.wake();
    }
}

/// What the settings page shows.
pub fn status(host: &Host) -> AccessStatus {
    let state = state();
    let (program, args) = command(&host.config().identifier);
    AccessStatus {
        listening: state
            .server
            .as_ref()
            .is_some_and(|server| !server.thread.is_finished()),
        failure: state.failure,
        program: program.to_string_lossy().into_owned(),
        args,
        last: state.last.clone(),
    }
}

/// What an AI client is to start: the running program itself with `--mcp`,
/// and the identifier where it is not the program's own. macOS has no
/// administrator or interface copies to name the original for.
fn command(identifier: &str) -> (PathBuf, Vec<String>) {
    let exe = std::env::current_exe().unwrap_or_default();
    let mut args = vec!["--mcp".to_owned()];
    if identifier != crate::default_identifier() {
        args.extend(["--identifier".to_owned(), identifier.to_owned()]);
    }
    (exe, args)
}

/// The socket for an identifier: `automation.sock` in its local data
/// directory, the same derivation whichever process computes it.
fn socket_path(identifier: &str) -> Result<PathBuf, String> {
    Paths::new(identifier.to_owned())
        .app_local_data_dir()
        .map(|dir| dir.join(SOCKET_NAME))
        .map_err(|e| e.to_string())
}

fn code(error: &io::Error) -> u32 {
    error.raw_os_error().unwrap_or(0).max(0) as u32
}

fn start(host: &Host) -> Result<Server, u32> {
    let dir = host.path().app_local_data_dir().map_err(|_| 0u32)?;
    std::fs::create_dir_all(&dir).map_err(|e| code(&e))?;
    let socket = dir.join(SOCKET_NAME);
    // A socket file left by a crashed instance of this identifier (the
    // single instance holds the identifier meanwhile), as the instance
    // socket beside the lock file is cleared.
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).map_err(|e| code(&e))?;
    if let Err(error) = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
    {
        log::warn!(
            "AI access: socket permissions failed: {}",
            argus_core::diagnostics::io(&error)
        );
    }
    let stop = Arc::new(AtomicBool::new(false));
    let sources = Arc::new(HostSources {
        host: host.clone(),
        folders: user_folders(),
    });
    let thread_stop = stop.clone();
    let thread_socket = socket.clone();
    let thread = std::thread::Builder::new()
        .name("argus-ai-access".into())
        .spawn(move || serve(listener, thread_stop, sources, &thread_socket))
        .map_err(|_| 12u32)?;
    Ok(Server {
        stop,
        socket,
        thread,
    })
}

/// Accepts until stopped, one thread per connection (the Windows pipe
/// answers one at a time; the answers only read shared state).
fn serve(
    listener: UnixListener,
    stop: Arc<AtomicBool>,
    sources: Arc<HostSources>,
    socket: &Path,
) {
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let sources = Arc::clone(&sources);
                let _ = std::thread::Builder::new()
                    .name("argus-ai-access-client".into())
                    .spawn(move || handle(stream, &sources));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                log::warn!(
                    "AI access: accepting failed: {}",
                    argus_core::diagnostics::io(&error)
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    let _ = std::fs::remove_file(socket);
}

/// One request and one reply, then the connection closes, as on the pipe.
fn handle(mut stream: UnixStream, sources: &HostSources) {
    let _ = stream.set_read_timeout(Some(EXCHANGE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(EXCHANGE_TIMEOUT));
    let Ok(request) = read_frame(&mut stream, protocol::MAX_REQUEST) else {
        return;
    };
    let reply = respond(sources, &request);
    let _ = write_frame(&mut stream, &reply);
}

fn respond(sources: &HostSources, request: &[u8]) -> Vec<u8> {
    let reply = match protocol::read_request(request) {
        Err(reply) => reply,
        Ok(request) => {
            let reply = match answers::answer(&request.query, sources) {
                Ok(answer) => Reply::Answer(answer),
                Err((reason, message)) => Reply::refused(reason, message),
            };
            // No peer identity is read: the settings page names such a
            // client in general terms.
            state().last = Some(LastAccess {
                at: now_ms(),
                client: None,
            });
            reply
        }
    };
    match serde_json::to_vec(&reply) {
        Ok(bytes) if bytes.len() <= protocol::MAX_REPLY => bytes,
        _ => serde_json::to_vec(&Reply::refused(
            Refusal::Invalid,
            "The answer is too long. Ask for fewer rows or a shorter range.",
        ))
        .unwrap_or_default(),
    }
}

/// A 32-bit little-endian length, then that many bytes: the pipe's frame
/// (`user_pipe::read_frame`), refusing an empty or over-long frame.
fn read_frame(stream: &mut UnixStream, limit: usize) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame length out of range",
        ));
    }
    let mut data = vec![0u8; len];
    stream.read_exact(&mut data)?;
    Ok(data)
}

fn write_frame(stream: &mut UnixStream, data: &[u8]) -> io::Result<()> {
    let len = u32::try_from(data.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too long"))?;
    let mut frame = len.to_le_bytes().to_vec();
    frame.extend_from_slice(data);
    stream.write_all(&frame)?;
    stream.flush()
}

/// The folder whose name gives the user's account away.
fn user_folders() -> Vec<(String, &'static str)> {
    match std::env::var("HOME") {
        Ok(folder) if !folder.trim().is_empty() => vec![(folder, "HOME")],
        _ => Vec::new(),
    }
}

struct HostSources {
    host: Host,
    folders: Vec<(String, &'static str)>,
}

impl Sources for HostSources {
    fn snapshot(&self) -> Option<Arc<Snapshot>> {
        self.host
            .latest()
            .0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn history(&self, read: &mut dyn FnMut(&Path)) {
        // Held while reading: the folder is not moved meanwhile.
        let dir = self.host.history_dir().read();
        if dir.is_dir() {
            read(&dir);
        }
    }

    fn recording(&self) -> bool {
        self.host.history_dir().recording_allowed && self.host.settings().get().history
    }

    fn services(&self) -> Result<Vec<ServiceInfo>, String> {
        argus_app::commands::list_services(&self.host.app().services)
            .map_err(|_| "The list of services could not be read.".to_owned())
    }

    fn startup(&self) -> Vec<StartupItem> {
        argus_app::commands::list_startup(&self.host.app().meta)
    }

    fn now(&self) -> i64 {
        now_ms()
    }

    fn offset_at(&self, ms: i64) -> i32 {
        local_offset(ms)
    }

    fn folders(&self) -> &[(String, &'static str)] {
        &self.folders
    }
}

/// `argus --mcp`: the bridge an AI client starts, speaking MCP on standard
/// input and output and asking the running Argus. It writes nothing but MCP
/// to standard output.
pub fn run_mode(identifier: &str) -> Option<i32> {
    if !std::env::args().skip(1).any(|arg| arg == "--mcp") {
        return None;
    }
    let socket = match socket_path(identifier) {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("argus --mcp: the socket could not be named ({error})");
            return Some(1);
        }
    };
    let mut bridge = Bridge {
        identifier: identifier.to_owned(),
        socket,
    };
    let input = std::io::stdin().lock();
    let output = std::io::stdout().lock();
    Some(match mcp::serve(input, output, &mut bridge) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{}", bridge_failure(&error));
            1
        }
    })
}

fn bridge_failure(error: &io::Error) -> String {
    format!("argus --mcp: stdio: {}", argus_core::diagnostics::io(error))
}

struct Bridge {
    identifier: String,
    socket: PathBuf,
}

impl mcp::Backend for Bridge {
    fn ask(&mut self, query: &Query) -> Result<Value, String> {
        let request = serde_json::to_vec(&Request {
            protocol: PROTOCOL,
            query: query.clone(),
        })
        .map_err(|e| e.to_string())?;
        let reply = ask_socket(&self.socket, &request)
            .map_err(|error| unreachable_reason(&self.identifier, &error))?;
        match serde_json::from_slice(&reply) {
            Ok(Reply::Answer(answer)) => Ok(answer),
            Ok(Reply::Refused { message, .. }) => Err(message),
            Err(_) => Err(
                "Argus answered in a form this program cannot read: the two are different versions. Restart Argus."
                    .to_owned(),
            ),
        }
    }

    fn now(&self) -> i64 {
        now_ms()
    }

    fn offset_at(&self, ms: i64) -> i32 {
        local_offset(ms)
    }
}

/// Asks the Argus listening on `socket`, waiting up to `BUSY_WAIT` while a
/// connection is refused as busy and up to `ANSWER_TIMEOUT` for the reply.
fn ask_socket(socket: &Path, request: &[u8]) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + BUSY_WAIT;
    let mut stream = loop {
        match UnixStream::connect(socket) {
            Ok(stream) => break stream,
            Err(error)
                if error.kind() == io::ErrorKind::ConnectionRefused
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    };
    let _ = stream.set_read_timeout(Some(ANSWER_TIMEOUT));
    let _ = stream.set_write_timeout(Some(ANSWER_TIMEOUT));
    write_frame(&mut stream, request)?;
    read_frame(&mut stream, protocol::MAX_REPLY)
}

/// Why the instance could not be asked, for the model to tell the user.
/// Error codes are the system's (ENOENT is 2 on macOS too; ECONNREFUSED,
/// a stale socket file, answers like a missing one).
fn unreachable_reason(identifier: &str, error: &io::Error) -> String {
    let code = error.raw_os_error().unwrap_or(0);
    if matches!(code, 2 | 61) {
        if crate::instance::running(identifier) {
            "AI access is turned off in Argus. Turn it on in Argus under Settings > AI access, then try again.".to_owned()
        } else {
            "Argus is not running. Start Argus, then try again.".to_owned()
        }
    } else if matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        "Argus is busy answering another request. Try again.".to_owned()
    } else if matches!(code, 1 | 13) {
        "Argus did not answer: it answers only programs of the same user that are not sandboxed. Start the AI client as that user, outside any sandbox.".to_owned()
    } else if code > 0 {
        format!("Argus could not be reached (system error {code}).")
    } else {
        "Argus could not be reached.".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::{command, read_frame, write_frame};
    use std::io;
    use std::os::unix::net::UnixStream;

    #[test]
    fn a_frame_round_trips_and_an_over_long_one_is_refused() {
        use std::io::Write as _;
        let (mut left, mut right) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || write_frame(&mut left, b"hello").unwrap());
        assert_eq!(read_frame(&mut right, 64).unwrap(), b"hello");
        writer.join().unwrap();
        let (mut left, mut right) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            let _ = left.write_all(&65u32.to_le_bytes());
        });
        let _ = writer;
        assert_eq!(
            read_frame(&mut right, 64).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a_non_default_identifier_is_named_for_the_client() {
        let identifier = "dev.argus.taskmanager.test.example";
        let (_program, args) = command(identifier);
        assert_eq!(args, ["--mcp", "--identifier", identifier]);
    }
}
