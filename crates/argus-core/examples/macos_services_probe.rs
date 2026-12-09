//! Read-only probe for the macOS services and startup backends: enumerate
//! launchd jobs and LaunchAgent/Daemon plists and print what the shared
//! models carry. Nothing is started, stopped, enabled, disabled or deleted.
//! `cargo run -p argus-core --example macos_services_probe`

#[cfg(target_os = "macos")]
fn main() {
    use argus_core::{MetaStore, services::ServiceCatalog, startup};

    let mut failures = 0u32;

    let catalog = ServiceCatalog::default();
    match catalog.list() {
        Ok(rows) => {
            println!("services: {} jobs", rows.len());
            for s in rows.iter().take(6) {
                println!("  {} pid={} state={}", s.name, s.pid, s.state);
            }
            if rows.len() > 20 {
                println!("PASS services count > 20");
            } else {
                println!("FAIL services count {} <= 20", rows.len());
                failures += 1;
            }
        }
        Err(error) => {
            println!("FAIL services list failed: {error:?}");
            failures += 1;
        }
    }

    let items = startup::list(&MetaStore::inactive());
    println!("startup: {} items", items.len());
    for item in items.iter().take(6) {
        println!(
            "  {} location={} machine={} enabled={}",
            item.name, item.location, item.machine, item.enabled
        );
    }
    // A clean machine may have no third-party plists at all; only that the
    // scan completes (reaching this line without a panic) is asserted.
    println!("PASS startup scan completed");

    if failures > 0 {
        println!("FAIL overall ({failures} failure(s))");
        std::process::exit(1);
    }
    println!("PASS overall");
}

#[cfg(not(target_os = "macos"))]
fn main() {}
