//! macOS hardware collection probe: constructs the hardware tracker the
//! way the collector's hardware source would, samples it, and prints what
//! the shared `Hardware` model carries on macOS.
//! `forge run -p argus-core --example macos_hardware_probe`

#[cfg(target_os = "macos")]
fn main() {
    use argus_core::HardwareSource;
    use argus_core::hardware::HardwareTracker;

    let mut tracker = HardwareTracker::new();
    // The fully-qualified call is the collector's HardwareSource path; the
    // inherent `sample()` would shadow it.
    let hw = <HardwareTracker as HardwareSource>::sample(&mut tracker, &[]);

    let mut failures = 0;
    let check = |label: &str, ok: bool, failures: &mut i32| {
        println!("{}: {label}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            *failures += 1;
        }
    };

    println!(
        "cpu: brand={:?} cores={} logical={} sockets={}",
        hw.cpu.name, hw.cpu.cores, hw.cpu.logical, hw.cpu.sockets
    );
    println!("memory: installed={} bytes", hw.memory.installed);
    check("cpu brand non-empty", !hw.cpu.name.is_empty(), &mut failures);
    check(
        "cpu logical cores >= 1",
        hw.cpu.logical >= 1,
        &mut failures,
    );
    check("installed memory > 0", hw.memory.installed > 0, &mut failures);

    println!("disks: {}", hw.disks.len());
    for d in &hw.disks {
        println!(
            "  disk{} model={:?} size={} bus={} ssd={:?} removable={} temp={:?}",
            d.info.index, d.info.model, d.info.size, d.info.bus, d.info.ssd, d.info.removable,
            d.temperature
        );
    }
    check("at least 1 disk", !hw.disks.is_empty(), &mut failures);
    check(
        "first disk has a model name",
        hw.disks.first().is_some_and(|d| !d.info.model.is_empty()),
        &mut failures,
    );

    println!("interfaces: {}", hw.nics.len());
    for n in &hw.nics {
        println!(
            "  {:?} kind={} mac={:?} ipv4={:?} ipv6={:?} link={:?} rx={} tx={}",
            n.info.name, n.info.kind, n.info.mac, n.info.ipv4, n.info.ipv6,
            n.info.link_speed, n.rx, n.tx
        );
    }
    check("at least 1 interface", !hw.nics.is_empty(), &mut failures);

    match hw.batteries.first() {
        Some(b) => println!(
            "battery: {:.0}% state={} plugged={} id={:?} name={:?}",
            b.percent, b.state, b.plugged_in, b.info.id, b.info.name
        ),
        None => println!("battery: none present (desktop or pmset reported none)"),
    }

    println!("gpus: {}", hw.gpus.len());
    for g in &hw.gpus {
        println!(
            "  {:?} dedicated_total={} util={} temp={:?}",
            g.info.name, g.info.dedicated_total, g.util, g.temperature
        );
    }
    check(
        "at least 1 gpu adapter",
        hw.gpus.iter().any(|g| !g.info.name.is_empty()),
        &mut failures,
    );

    if failures > 0 {
        println!("RESULT: FAIL ({failures} checks failed)");
        std::process::exit(1);
    }
    println!("RESULT: PASS");
}

#[cfg(not(target_os = "macos"))]
fn main() {}
