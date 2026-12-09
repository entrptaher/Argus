//! Phase 1 acceptance probe for the Linux collector: construct it the way
//! the host does, sample twice one second apart, and print what a user sees.
//! `cargo run -p argus-core --example linux_probe`

#[cfg(target_os = "linux")]
fn main() {
    use std::time::Duration;

    let mut collector = argus_core::collector::Collector::new(argus_core::MetaStore::inactive());
    let _first = collector.sample();
    collector.set_extra_counters(argus_core::ExtraCounters::All);
    std::thread::sleep(Duration::from_secs(1));
    let snap = collector.sample();

    println!("processes: {}", snap.processes.len());
    println!(
        "system: cpu={:.1}% cpu_kernel={:.1}% logical_cpus={} cores={:?}",
        snap.system.cpu,
        snap.system.cpu_kernel,
        snap.system.logical_cpus,
        snap.system
            .cores
            .iter()
            .map(|c| c.map(|v| format!("{v:.0}")))
            .collect::<Vec<_>>()
    );
    println!(
        "memory: total={} used={} available={} cached={} uptime_ms={}",
        snap.system.mem_total,
        snap.system.mem_used,
        snap.system.mem_available,
        snap.system.cached,
        snap.system.uptime_ms,
    );
    println!(
        "hardware cpu: {:?} (cores={} logical={})",
        snap.hardware.cpu.name, snap.hardware.cpu.cores, snap.hardware.cpu.logical,
    );
    println!("first 5 rows (pid, name, cpu%, working_set bytes):");
    for p in snap.processes.iter().take(5) {
        println!(
            "  pid={} name={:?} cpu={:.2}% mem={} threads={} cpu_time_ms={}",
            p.pid, p.name, p.cpu, p.working_set, p.threads, p.cpu_time,
        );
    }
    let mut by_cpu: Vec<_> = snap.processes.iter().collect();
    by_cpu.sort_by(|a, b| b.cpu.total_cmp(&a.cpu));
    println!("top 5 by cpu:");
    for p in by_cpu.iter().take(5) {
        println!(
            "  pid={} name={:?} cpu={:.2}% mem={} cpu_time_ms={} io_read={} io_write={}",
            p.pid, p.name, p.cpu, p.working_set, p.cpu_time, p.io_read, p.io_write,
        );
    }
    let mut by_io: Vec<_> = snap.processes.iter().collect();
    by_io.sort_by_key(|p| std::cmp::Reverse(p.counters.io_read_total));
    println!("top 3 by lifetime io_read_total:");
    for p in by_io.iter().take(3) {
        println!(
            "  pid={} name={:?} io_read_total={} io_write_total={}",
            p.pid, p.name, p.counters.io_read_total, p.counters.io_write_total,
        );
    }
    for want in [0u32, 1, std::process::id()] {
        match snap.processes.iter().find(|p| p.pid == want) {
            Some(p) => println!(
                "pid {want}: name={:?} cpu={:.2}% mem={} threads={} cpu_time_ms={} path={:?}",
                p.name, p.cpu, p.working_set, p.threads, p.cpu_time, p.path,
            ),
            None => println!("pid {want}: NOT PRESENT"),
        }
    }
    let nonzero_mem = snap
        .processes
        .iter()
        .filter(|p| p.working_set > 0)
        .count();
    let nonzero_cpu = snap.processes.iter().filter(|p| p.cpu > 0.).count();
    println!(
        "rows with memory: {nonzero_mem}/{}; rows with cpu>0: {nonzero_cpu}",
        snap.processes.len()
    );
    println!("sessions: {:?}", snap.sessions);
    let in_session = snap.processes.iter().filter(|p| p.session_id != 0).count();
    let pending = snap.processes.iter().filter(|p| p.counters_pending).count();
    let app_window = snap.processes.iter().filter(|p| p.app_window).count();
    let with_cmdline = snap
        .processes
        .iter()
        .filter(|p| p.facts.command_line.is_some())
        .count();
    println!(
        "rows in a user session: {in_session}; counters_pending: {pending}; app_window owners: {app_window}; with command_line (extra=All): {with_cmdline}"
    );
    if let Some(me) = snap.processes.iter().find(|p| p.pid == std::process::id()) {
        println!(
            "self: name={:?} session_id={} base_priority={} command_line={:?}",
            me.name, me.session_id, me.base_priority, me.facts.command_line
        );
    }
    let cpu = &snap.hardware.cpu;
    println!(
        "cpu kinds: cores={} logical={} perf={} eff={} low_power={} l1={} l2={} l3={} virt={}",
        cpu.cores,
        cpu.logical,
        cpu.performance_cores,
        cpu.efficiency_cores,
        cpu.low_power_cores,
        cpu.l1,
        cpu.l2,
        cpu.l3,
        cpu.virtualization
    );
    for d in &snap.hardware.disks {
        println!(
            "disk {} model={:?} volumes={:?}",
            d.info.index, d.info.model, d.info.volumes
        );
    }
    for n in &snap.hardware.nics {
        println!("nic {} id={:?} kind={}", n.info.name, n.info.id, n.info.kind);
    }
    for want in [1u32, std::process::id()] {
        let d = argus_core::details::query(want, None);
        println!(
            "details pid {want}: accessible={} user={:?} priority={:?}",
            d.accessible, d.user, d.priority_class
        );
    }
    let startup = argus_core::startup::list(&argus_core::MetaStore::inactive());
    let disabled: Vec<&str> = startup
        .iter()
        .filter(|item| !item.enabled)
        .map(|item| item.name.as_str())
        .collect();
    println!(
        "startup items: {}; disabled: {} {:?}",
        startup.len(),
        disabled.len(),
        &disabled[..disabled.len().min(5)]
    );
    for g in &snap.hardware.gpus {
        println!(
            "gpu {:?} util={:.1} source={}",
            g.info.name,
            g.util,
            g.util_source.as_str()
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {}
