//! XPC client probe: connects to the helper Mach service, pings it, and
//! enriches pid 1 plus this process. Run the helper first (directly, or
//! bootstrapped in the per-user launchd domain); see
//! `scripts/macos/README-helper.md`.

use argus_privileged::xpc::Client;

fn main() {
    let Some(client) = Client::connect() else {
        println!("connect: failed");
        std::process::exit(1);
    };
    match client.ping() {
        Some(version) => println!("ping: ok=1 version={version}"),
        None => {
            println!("ping: no reply");
            std::process::exit(1);
        }
    }
    let me = std::process::id();
    let rows = client.enrich(&[1, me]);
    if rows.is_empty() {
        println!("enrich: no rows");
    }
    for row in &rows {
        println!(
            "enrich: pid={} user_ns={} sys_ns={} resident={} threads={}",
            row.pid, row.user_ns, row.sys_ns, row.resident, row.threads
        );
    }
}
