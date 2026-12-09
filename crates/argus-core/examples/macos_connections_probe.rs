//! macOS validation probe for the connections list and the file-locker
//! scan: open a localhost listener (and a file) in this process, then ask
//! the core APIs who owns them. Prints PASS/FAIL per check and exits
//! nonzero when any check fails.
//! `forge run -p argus-core --example macos_connections_probe`

#[cfg(target_os = "macos")]
fn main() {
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};

    let own_pid = std::process::id();
    let mut failures = 0u32;
    let mut check = |name: &str, ok: bool, detail: String| {
        println!("{} {name}: {detail}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            failures += 1;
        }
    };

    // (a) Connections: bind a listener, connect to it, and accept so both
    // ends belong to this probe under its own pid.
    // The listener stays bound in this process (no accept needed: the
    // kernel completes the handshake into the listen backlog), so its
    // listening row carries this probe's pid.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let port = listener.local_addr().expect("listener addr").port();
    let _stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to listener");

    let connections = argus_core::connections::list();
    let with_pid = connections.iter().filter(|c| c.pid > 0).count();
    println!(
        "connections: {} rows, {} with pid > 0, own pid {own_pid}, listener port {port}",
        connections.len(),
        with_pid
    );
    for row in connections.iter().filter(|c| c.pid == own_pid) {
        println!(
            "  own: {} {}:{} -> {:?}:{:?} state={:?} pid={}",
            row.protocol,
            row.local_address,
            row.local_port,
            row.remote_address,
            row.remote_port,
            row.state,
            row.pid
        );
    }
    for row in connections.iter().take(8) {
        println!(
            "  {} {}:{} -> {:?}:{:?} state={:?} pid={}",
            row.protocol,
            row.local_address,
            row.local_port,
            row.remote_address,
            row.remote_port,
            row.state,
            row.pid
        );
    }
    check(
        "connections non-empty",
        !connections.is_empty(),
        format!("{} rows", connections.len()),
    );
    check(
        "connections carry pids",
        with_pid > 0,
        format!("{with_pid} rows with pid > 0"),
    );
    let own_listener = connections
        .iter()
        .find(|c| c.pid == own_pid && c.local_port == port && c.state == Some("listen"));
    check(
        "own listening row found by port",
        own_listener.is_some(),
        match own_listener {
            Some(row) => format!(
                "{} {}:{} state={:?} pid={}",
                row.protocol, row.local_address, row.local_port, row.state, row.pid
            ),
            None => format!("no listen row for port {port} owned by pid {own_pid}"),
        },
    );

    // (b) File lockers: hold a temp file open in this process, then scan
    // for its holder. The probe's own pid must be reported.
    let path = std::env::temp_dir().join(format!("argus-connections-probe-{own_pid}.txt"));
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)
        .expect("create temp file");
    writeln!(file, "probe").expect("write temp file");
    file.flush().expect("flush temp file");

    match argus_core::filelock::find_lockers(&[path.to_string_lossy().into_owned()]) {
        Ok(report) => {
            println!(
                "lockers: {} locker(s), {} file(s) checked, truncated={}",
                report.lockers.len(),
                report.files_checked,
                report.truncated
            );
            for locker in report.lockers.iter().take(8) {
                println!(
                    "  pid={} birth={} name={:?} kind={}",
                    locker.pid, locker.create_time, locker.app_name, locker.kind
                );
            }
            let own = report.lockers.iter().find(|l| l.pid == own_pid);
            check(
                "own pid reported as locker",
                own.is_some(),
                match own {
                    Some(locker) => format!(
                        "pid={} birth={} name={:?}",
                        locker.pid, locker.create_time, locker.app_name
                    ),
                    None => format!("pid {own_pid} not among {} lockers", report.lockers.len()),
                },
            );
        }
        Err(error) => check("own pid reported as locker", false, format!("scan failed: {error:?}")),
    }

    drop(file);
    let _ = std::fs::remove_file(&path);

    if failures > 0 {
        println!("RESULT: FAIL ({failures} check(s) failed)");
        std::process::exit(1);
    }
    println!("RESULT: PASS");
}

#[cfg(not(target_os = "macos"))]
fn main() {}
