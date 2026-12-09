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
    if report.clpc_channels.is_empty() {
        println!("CLPC channels: none synthesized (no AppleCLPC bundle with a known macOS 27 mapping)");
    } else {
        for channel in &report.clpc_channels {
            println!("CLPC subscribed: {channel}");
        }
    }
    println!("DVFS efficiency tier (MHz): {:?}", report.freq_tables.0);
    println!("DVFS performance tier (MHz): {:?}", report.freq_tables.1);
    println!("cpuN cluster order: {:?}", report.cluster_types);
    println!("CPU Stats delta state order: {:?}", report.freq_state_names);
    let mut core_freqs = report.core_freqs.clone();
    core_freqs.sort_by(|a, b| a.channel.cmp(&b.channel));
    for core in &core_freqs {
        match core.mhz {
            Some(mhz) => println!(
                "core freq {}: processor={:?} efficient={} {mhz} MHz",
                core.channel, core.processor, core.efficient
            ),
            None => println!(
                "core freq {}: UNKNOWN (idle or no active residency) processor={:?} efficient={}",
                core.channel, core.processor, core.efficient
            ),
        }
    }
    let known: Vec<u32> = report.core_freqs.iter().filter_map(|c| c.mhz).collect();
    if known.is_empty() {
        println!("CPU frequency: UNKNOWN (no active residency in any CPU Stats core channel)");
    } else {
        let avg = known.iter().sum::<u32>() / known.len() as u32;
        println!("CPU frequency average over {} active cores: {avg} MHz", known.len());
    }
    // Absence evidence: every group the kernel reports, then the power
    // and frequency groups in full.
    let mut groups: Vec<&str> = report.channels.iter().map(|c| c.group.as_str()).collect();
    groups.sort_unstable();
    groups.dedup();
    println!("IOReport groups ({} channels): {}", report.channels.len(), groups.join(", "));
    for c in &report.channels {
        let relevant = matches!(c.group.as_str(), "Energy Model" | "CLPC")
            || (c.group == "CPU Stats" && c.subgroup == "CPU Core Performance States")
            || (c.group == "GPU Stats" && c.subgroup == "GPU Performance States")
            || (c.group.starts_with("PMP") && c.subgroup == "Energy");
        if relevant {
            println!(
                "channel: group={} subgroup={} name={} unit={} states={:?}",
                c.group, c.subgroup, c.channel, c.unit, c.states
            );
        }
    }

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
    let mut hw = <HardwareTracker as HardwareSource>::sample(&mut tracker, &[]);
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
    if let Some(sensors) = &hw.cpu_sensors {
        for core in &sensors.cores {
            println!(
                "model core: processor={} core={} efficient={} clock_mhz={:?}",
                core.processor, core.core, core.efficient, core.clock_mhz
            );
        }
        println!("model core_temperatures: {:?}", sensors.core_temperatures);
    }
    hw.supplement_cpu_clocks();
    println!("model clock: cpu_mhz={:?} core_mhz={:?}", hw.cpu_mhz, hw.core_mhz);

    if failures > 0 {
        println!("RESULT: FAIL ({failures} checks failed)");
        std::process::exit(1);
    }
    println!("RESULT: PASS");
}

#[cfg(not(target_os = "macos"))]
fn main() {}
