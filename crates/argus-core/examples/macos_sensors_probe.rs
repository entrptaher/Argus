//! macOS sensor probe: SMC temperatures and fans, IOReport CPU/GPU power,
//! and the same readings through the shared `Hardware` model.
//! `forge run -p argus-core --example macos_sensors_probe`

#[cfg(target_os = "macos")]
fn main() {
    use argus_core::hardware::smc_macos;

    let report = smc_macos::probe_macos_sensors();
    println!(
        "SMC: opened={} keys={}",
        report.smc_opened, report.smc_key_count
    );
    for (key, celsius) in &report.cpu_temperatures {
        println!("CPU temp {key}: {celsius:.1} C");
    }
    for (key, celsius) in &report.gpu_temperatures {
        println!("GPU temp {key}: {celsius:.1} C");
    }
    for (key, rpm) in &report.fans {
        println!("Fan {key}: {rpm:.0} rpm");
    }
    let watts = |label: &str, value: Option<f32>| match value {
        Some(w) => println!("{label} power: {w:.3} W"),
        None => println!("{label} power: UNKNOWN"),
    };
    watts("CPU", report.cpu_power_w);
    watts("GPU", report.gpu_power_w);
    watts("Memory", report.memory_power_w);
    watts("Package", report.package_power_w);
    watts("System (SMC total)", report.sys_power_w);

    let mut failures = 0;
    let cpu_ok = report
        .cpu_temperatures
        .iter()
        .any(|(_, c)| (20.0..110.0).contains(c));
    if report.cpu_temperatures.is_empty() {
        println!(
            "CPU temperature: UNKNOWN (SMC opened={}, {} keys; tried Tp*/Te*/Ts* \
             CPU die keys, Tg* GPU die keys, and the Intel-era TC0H/TC0D/TC0P)",
            report.smc_opened, report.smc_key_count
        );
    }
    println!(
        "{}: at least one CPU temp in 20..110 C",
        if cpu_ok { "PASS" } else { "FAIL" }
    );
    if !cpu_ok {
        failures += 1;
    }
    if let Some(avg) = smc_macos::cpu_temperature_average(&report.cpu_temperatures) {
        println!("CPU temp average ({} keys): {avg:.1} C", report.cpu_temperatures.len());
    }

    // The same readings through the collector's hardware model: prime the
    // IOReport baseline, wait one interval, then sample again.
    use argus_core::HardwareSource;
    use argus_core::hardware::HardwareTracker;
    let mut tracker = HardwareTracker::new();
    let _ = <HardwareTracker as HardwareSource>::sample(&mut tracker, &[]);
    std::thread::sleep(std::time::Duration::from_millis(700));
    let hw = <HardwareTracker as HardwareSource>::sample(&mut tracker, &[]);
    match &hw.cpu_sensors {
        Some(s) => {
            println!(
                "model: state={:?} package_temp={:?} fans={:?}",
                s.state, s.package_celsius, s.board_fans
            );
            let model_ok = s
                .package_celsius
                .is_some_and(|c| (20.0..110.0).contains(&c));
            println!(
                "{}: model package temp in 20..110 C",
                if model_ok { "PASS" } else { "FAIL" }
            );
            if !model_ok {
                failures += 1;
            }
        }
        None => {
            println!("model: cpu_sensors=None");
            if report.smc_opened && !report.cpu_temperatures.is_empty() {
                println!("FAIL: model carries no sensor snapshot");
                failures += 1;
            }
        }
    }
    println!(
        "model power: package={:?} cores={:?} graphics={:?} memory={:?}",
        hw.power.package, hw.power.cores, hw.power.graphics, hw.power.memory
    );

    if failures > 0 {
        println!("RESULT: FAIL ({failures} checks failed)");
        std::process::exit(1);
    }
    println!("RESULT: PASS");
}

#[cfg(not(target_os = "macos"))]
fn main() {}
