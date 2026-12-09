//! SMAppService probe: prints the daemon status for the bundled helper
//! plist and, with `register` / `unregister` as the first argument, calls
//! the matching registration API. Registration only has a real effect
//! from inside the signed app bundle; run outside a bundle it reports
//! `NotFound` or a registration error, which is itself the finding.

use argus_privileged::smapp;

fn show(label: &str) {
    let status = smapp::sm_status();
    println!("{label}: status={} ({})", status, smapp::status_name(status));
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    show("before");
    match arg.as_str() {
        "register" => match smapp::register() {
            Ok(()) => println!("register: ok"),
            Err((domain, code, description)) => {
                println!("register: error domain={domain} code={code} description={description}")
            }
        },
        "unregister" => match smapp::unregister() {
            Ok(()) => println!("unregister: ok"),
            Err((domain, code, description)) => {
                println!("unregister: error domain={domain} code={code} description={description}")
            }
        },
        _ => {}
    }
    show("after");
}
