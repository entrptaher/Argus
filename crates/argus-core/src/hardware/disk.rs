//! Physical disks: identity via storage IOCTLs, activity via IOCTL_DISK_PERFORMANCE.
//! Device presence is independent of performance counter support.
#[cfg(windows)]
mod access;
#[cfg(windows)]
pub(super) mod controller;
#[cfg(windows)]
mod discovery;
#[cfg(all(test, windows))]
mod tests;
#[cfg(windows)]
mod volume_probe;
#[cfg(windows)]
mod volumes;
#[cfg(windows)]
mod worker;

use std::sync::Arc;
#[cfg(windows)]
use std::{
    collections::{HashMap, HashSet},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
#[cfg(windows)]
use windows::Win32::Foundation::HANDLE;
#[cfg(windows)]
use windows::Win32::System::IO::DeviceIoControl;
#[cfg(windows)]
use windows::Win32::System::Ioctl::{
    DEVICE_SEEK_PENALTY_DESCRIPTOR, DISK_EXTENT, DISK_GEOMETRY_EX, DISK_PERFORMANCE,
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_PERFORMANCE, IOCTL_STORAGE_QUERY_PROPERTY,
    PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    STORAGE_TEMPERATURE_DATA_DESCRIPTOR, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty,
    StorageDeviceTemperatureProperty, VOLUME_DISK_EXTENTS,
};
#[cfg(windows)]
use windows::Win32::System::Power::GetDevicePowerState;

#[cfg(windows)]
use crate::util::AlignedBuf;
#[cfg(windows)]
use access::DeviceHandle;

#[cfg(windows)]
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

#[cfg(windows)]
pub(super) fn bus_name(code: u32) -> &'static str {
    match code {
        1 => "scsi",
        3 => "ata",
        7 => "usb",
        8 => "raid",
        10 => "sas",
        11 => "sata",
        12 => "sd",
        13 => "mmc",
        14 | 15 => "virtual",
        16 => "spaces",
        17 => "nvme",
        _ => "other",
    }
}
/// Whether a disk is asked for its temperature: by its bus, and by the driver
/// that serves it (`controller`, a service name from the PnP tree).
///
/// Storport hands `StorageDeviceTemperatureProperty` to the adapter's miniport
/// driver, and nothing in user mode can cancel a request the miniport never
/// completes. Microsoft's NVMe and AHCI miniports answer or decline at once.
/// Vendor miniports (Intel RST and VMD, vendor RAID) serve every disk behind
/// them, the system disk included: an Intel RST release has been seen to leave
/// the request for an NVMe drive pending forever, which stalls the controller
/// and with it Windows until the PC is powered off. The bus type does not tell
/// such a disk apart: Intel RST VMD presents the NVMe drives it passes through
/// as NVMe. A disk on another bus, behind another driver, or behind one PnP
/// does not name therefore reports no temperature rather than risk that.
#[cfg(windows)]
pub(super) fn temperature_query_allowed(bus: &str, controller: Option<&str>) -> bool {
    matches!(bus, "nvme" | "sata" | "ata") && controller::answers_temperature(controller)
}
#[cfg(windows)]
const DRIVE_REMOVABLE: u32 = 2;
#[cfg(windows)]
const DRIVE_FIXED: u32 = 3;
/// Zero-I/O fallback reconciliation interval when no PnP notification arrives.
#[cfg(windows)]
const TOPOLOGY_RECONCILE_EVERY: Duration = Duration::from_secs(15);
/// How often a drive that previously declined temperature queries is re-armed
/// in memory (no handles reopened, no geometry IOCTLs sent).
#[cfg(windows)]
const TEMPERATURE_REARM_EVERY: Duration = Duration::from_secs(60);
/// Startup budget for disk and volume discovery (overlaps GPU/battery init).
#[cfg(windows)]
const INIT_WAIT_BUDGET: Duration = Duration::from_millis(400);
/// Per-sample wait budget across all active disk workers.
#[cfg(windows)]
const SAMPLE_WAIT_BUDGET: Duration = Duration::from_millis(50);
/// The drive reads its sensor for every query; temperature moves slowly anyway.
#[cfg(windows)]
const TEMPERATURE_EVERY: Duration = Duration::from_secs(5);
#[cfg(windows)]
const LEGACY_PROBE_DISKS: u32 = 32;
#[cfg(windows)]
const ERROR_SEM_TIMEOUT: u32 = 121;
#[cfg(windows)]
const SLOW_STALL_THRESHOLD: Duration = Duration::from_secs(2);
#[cfg(windows)]
const BACKOFF_STEPS: [Duration; 3] = [
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(120),
];

/// Exponential cooldown for a stalled disk or drive letter (`30s -> 60s -> 120s`).
#[cfg(windows)]
#[derive(Default, Clone, Copy)]
pub(super) struct Backoff {
    stalls: u8,
    until: Option<Instant>,
}

#[cfg(windows)]
impl Backoff {
    pub(super) fn active(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| now < until)
    }

    pub(super) fn reset(&mut self) {
        self.stalls = 0;
        self.until = None;
    }

    /// Arms exponential backoff on timeouts, slow failures (`>= 2s`), or severe
    /// stalls (`>= STALE_AFTER`). A slow-but-successful drive spin-up under
    /// `STALE_AFTER` resets backoff instead of locking out a healthy disk.
    pub(super) fn observe(
        &mut self,
        now: Instant,
        elapsed: Duration,
        error: Option<u32>,
    ) -> Option<Duration> {
        let should_backoff = error == Some(ERROR_SEM_TIMEOUT)
            || (error.is_some() && elapsed >= SLOW_STALL_THRESHOLD)
            || elapsed >= worker::STALE_AFTER;
        if should_backoff {
            let step = BACKOFF_STEPS
                .get(usize::from(self.stalls))
                .copied()
                .unwrap_or(*BACKOFF_STEPS.last().unwrap());
            self.stalls = self.stalls.saturating_add(1);
            self.until = Some(now + step);
            Some(step)
        } else if error.is_none() {
            self.reset();
            None
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskInfo {
    pub index: u32,
    #[serde(skip)]
    pub(crate) history_id: String,
    /// Empty when the drive does not report one.
    pub model: String,
    pub size: u64,
    /// `nvme` | `sata` | `usb` | `sd` | `other`
    pub bus: &'static str,
    /// False for spinning disks; None when the drive does not say.
    pub ssd: Option<bool>,
    /// The drive's own SMART failure verdict (`Some(true)` predicts
    /// failure); None when the drive reports none. Windows reads this
    /// on demand through `DiskDetails`, not into the snapshot.
    pub smart_failed: Option<bool>,
    pub removable: bool,
    /// Drive letters on this disk, e.g. `["C:", "D:"]`.
    pub volumes: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct DiskInfoWire {
    index: u32,
    model: String,
    size: u64,
    bus: String,
    ssd: Option<bool>,
    smart_failed: Option<bool>,
    removable: bool,
    volumes: Vec<String>,
}

impl<'de> serde::Deserialize<'de> for DiskInfo {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = <DiskInfoWire as serde::Deserialize>::deserialize(deserializer)?;
        Ok(Self {
            index: w.index,
            history_id: String::new(),
            model: w.model,
            size: w.size,
            bus: if w.bus.is_empty() {
                ""
            } else {
                crate::serde_intern::intern(&w.bus, crate::serde_intern::DISK_BUSES)
            },
            ssd: w.ssd,
            smart_failed: w.smart_failed,
            removable: w.removable,
            volumes: w.volumes,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DiskStats {
    pub info: Arc<DiskInfo>,
    /// Percent of time the disk was busy, 0–100; unknown without a valid interval.
    pub active: Option<f32>,
    /// Bytes per second; unavailable counters remain unknown.
    #[serde(deserialize_with = "crate::serde_intern::flex_opt_u64")]
    pub read: Option<u64>,
    #[serde(deserialize_with = "crate::serde_intern::flex_opt_u64")]
    pub write: Option<u64>,
    /// Average time per transfer, ms.
    pub response_ms: Option<f32>,
    /// °C, for drives that report it (most NVMe and SATA SSDs).
    pub temperature: Option<f32>,
    /// The drive's own warning threshold, °C.
    pub temperature_warning: Option<f32>,
    /// Mounted-volume coverage when physical-device counters are unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub performance_volumes: Option<Vec<String>>,
}

#[cfg(windows)]
struct Disk {
    handle: Option<DeviceHandle>,
    generation: u64,
    info: Arc<DiskInfo>,
    /// Service name of the driver that serves the disk, when PnP names it.
    controller: Option<String>,
    prev: Option<DISK_PERFORMANCE>,
    fallback: volumes::Counters,
    fallback_reported: bool,
    /// Last reading as (°C, warning °C); None once the drive declines.
    temperature: Option<(f32, Option<f32>)>,
    temperature_at: Option<Instant>,
    temperature_supported: bool,
    /// Read and write counts at the last temperature query; None before one.
    temperature_transfers: Option<(u32, u32)>,
}

#[cfg(windows)]
impl Disk {
    fn new(handle: Option<DeviceHandle>, info: DiskInfo, controller: Option<String>) -> Self {
        Self {
            handle,
            generation: 0,
            temperature_supported: temperature_query_allowed(info.bus, controller.as_deref()),
            info: Arc::new(info),
            controller,
            prev: None,
            fallback: volumes::Counters::default(),
            fallback_reported: false,
            temperature: None,
            temperature_at: None,
            temperature_transfers: None,
        }
    }

    fn temperature_allowed(&self) -> bool {
        temperature_query_allowed(self.info.bus, self.controller.as_deref())
    }

    /// Lets a drive that declined the temperature query be asked again, only
    /// where the query is sent at all.
    fn arm_temperature(&mut self) {
        self.temperature_supported = self.temperature_allowed();
        if !self.temperature_supported {
            self.temperature = None;
        }
    }

    #[cfg(test)]
    fn sample_with(
        &mut self,
        read: impl FnOnce(HANDLE) -> Result<DISK_PERFORMANCE, u32>,
    ) -> Option<DISK_PERFORMANCE> {
        self.sample_with_queries(read, temperature)
    }

    #[cfg(test)]
    fn sample_with_queries(
        &mut self,
        read: impl FnOnce(HANDLE) -> Result<DISK_PERFORMANCE, u32>,
        temperature: impl FnOnce(HANDLE) -> Option<(f32, Option<f32>)>,
    ) -> Option<DISK_PERFORMANCE> {
        self.sample_with_power(read, temperature, working)
    }

    /// The temperature query is the only request here that reaches the
    /// miniport driver and the drive itself. Like any command sent to a drive,
    /// it starts one that has powered down and counts as activity towards the
    /// idle time after which Windows turns a hard disk off. A drive that is
    /// not in its working state is therefore not asked, and a hard disk is
    /// asked only after transfers that others caused: an idle one keeps its
    /// last reading and can spin down.
    #[cfg(test)]
    fn sample_with_power(
        &mut self,
        read: impl FnOnce(HANDLE) -> Result<DISK_PERFORMANCE, u32>,
        temperature: impl FnOnce(HANDLE) -> Option<(f32, Option<f32>)>,
        working: impl FnOnce(HANDLE) -> bool,
    ) -> Option<DISK_PERFORMANCE> {
        self.sample_with_power_result(read, temperature, working, true)
            .ok()
    }

    fn sample_with_power_result(
        &mut self,
        read: impl FnOnce(HANDLE) -> Result<DISK_PERFORMANCE, u32>,
        temperature: impl FnOnce(HANDLE) -> Option<(f32, Option<f32>)>,
        working: impl FnOnce(HANDLE) -> bool,
        log_failure: bool,
    ) -> Result<DISK_PERFORMANCE, Option<u32>> {
        let Some(handle) = self.handle.as_ref() else {
            return Err(None);
        };
        let result = handle.read(|raw, generation| {
            if self.generation != generation {
                self.generation = generation;
                self.prev = None;
                self.fallback.clear();
                self.temperature_at = None;
                self.temperature_transfers = None;
                // Field by field: the closure must not borrow all of `self`.
                self.temperature_supported =
                    temperature_query_allowed(self.info.bus, self.controller.as_deref());
            }
            // The counters come from the partition manager, not the drive.
            let now = read(raw);
            if self.temperature_supported
                && self
                    .temperature_at
                    .is_none_or(|t| t.elapsed() > TEMPERATURE_EVERY)
            {
                self.temperature_at = Some(Instant::now());
                let transfers = now.as_ref().ok().map(|p| (p.ReadCount, p.WriteCount));
                if !working(raw) {
                    self.temperature = None;
                    // Awake again, it is asked once whatever woke it.
                    self.temperature_transfers = None;
                } else if self.info.ssd != Some(false)
                    || transfers.is_none()
                    || transfers != self.temperature_transfers
                {
                    // Leave a durable record before it when startup is traced.
                    self.temperature = crate::diagnostics::startup_query(
                        "hardware.disk-temperature",
                        u64::from(self.info.index),
                        0,
                        || temperature(raw),
                    );
                    self.temperature_supported = self.temperature.is_some();
                    self.temperature_transfers = transfers;
                }
            }
            now
        });
        match result {
            Ok(now) => Ok(now),
            Err(code) => {
                if handle.suspended() || handle.removed() {
                    self.temperature = None;
                    self.temperature_at = None;
                    Err(None)
                } else {
                    if log_failure {
                        failure("disk.performance", self.info.index, code);
                    }
                    Err(Some(code))
                }
            }
        }
    }

    /// Samples one disk's physical counters, falling back to volume counters
    /// inside the physical device's read guard when the storage stack rejects
    /// `IOCTL_DISK_PERFORMANCE`.
    pub(super) fn sample_one(
        &mut self,
        mut primary: impl FnMut(HANDLE) -> Result<DISK_PERFORMANCE, u32>,
        mut volume: impl FnMut(u32, &str) -> Result<volumes::Reading, u32>,
        fallback_volumes: Option<&[String]>,
    ) -> worker::SampleOutput {
        let index = self.info.index;
        let mut fallback_result = None;
        let result = self.sample_with_power_result(
            |handle| {
                let res = primary(handle);
                if matches!(res, Err(1 | 5 | 13 | 50 | 87))
                    && let Some(paths) = fallback_volumes
                {
                    // The physical read guard covers every child volume query.
                    // Removal waits until these scoped handles have all closed.
                    fallback_result = Some(volumes::read_set(index, paths, &mut volume));
                }
                res
            },
            temperature,
            working,
            false,
        );
        let mut output = worker::SampleOutput {
            active: None,
            read: None,
            write: None,
            response_ms: None,
            temperature: self.temperature.map(|t| t.0),
            temperature_warning: self.temperature.and_then(|t| t.1),
            performance_volumes: None,
            error: None,
        };
        match result {
            Ok(now) => {
                self.fallback.clear();
                if let Some(prev) = self.prev
                    && let Some(r) = rates(&prev, &now)
                {
                    output.apply(r);
                }
                self.prev = Some(now);
            }
            Err(primary_err) => {
                // Failure resets the baseline, so recovery never averages across
                // a missing interval or reports an old sample as current activity.
                self.prev = None;
                match fallback_result {
                    Some(Ok(readings)) => {
                        let reading = self.fallback.update(readings);
                        if !self.fallback_reported {
                            log::info!(target: "argus::disk", "disk performance compatibility path active; disk={}; volume_counters={}", index, reading.volumes.is_some());
                            self.fallback_reported = true;
                        }
                        output.performance_volumes = reading.volumes;
                        if let Some(r) = reading.rates {
                            output.apply(r);
                        }
                    }
                    Some(Err(code)) => {
                        self.fallback.clear();
                        failure("disk.performance.volume", index, code);
                        output.error = Some(code);
                    }
                    None => {
                        self.fallback.clear();
                        if let Some(code) = primary_err {
                            failure("disk.performance", index, code);
                            output.error = Some(code);
                        }
                    }
                }
            }
        }
        output
    }
}

#[cfg(windows)]
enum DiskEvent {
    Volume(volume_probe::VolumeReply),
    Worker {
        slot_id: u64,
        message: worker::WorkerMessage,
    },
}

#[cfg(windows)]
trait TopologySource: Send {
    fn interfaces(&mut self) -> Option<Vec<discovery::InterfaceEntry>>;
    fn dos_physical_drives(&mut self) -> Vec<(u32, String)>;
    fn make_worker(&mut self, target: &worker::DiskTarget) -> Box<dyn worker::DiskWorkerOps>;
}

#[cfg(windows)]
struct NativeTopology;

#[cfg(windows)]
impl TopologySource for NativeTopology {
    fn interfaces(&mut self) -> Option<Vec<discovery::InterfaceEntry>> {
        discovery::enumerate_interfaces()
    }

    fn dos_physical_drives(&mut self) -> Vec<(u32, String)> {
        discovery::dos_physical_drives()
    }

    fn make_worker(&mut self, target: &worker::DiskTarget) -> Box<dyn worker::DiskWorkerOps> {
        Box::new(worker::NativeDiskOps::new(target.clone()))
    }
}

/// Non-blocking coordinator for physical disks and drive-letter mappings.
///
/// Discovery and sampling run on isolated per-disk workers and per-letter
/// volume probes so a stalled USB or SATA drive never stalls the sampler,
/// startup readiness, or healthy disks.
#[cfg(windows)]
pub(crate) struct DiskTracker {
    event_tx: Sender<DiskEvent>,
    event_rx: Receiver<DiskEvent>,
    slots: Vec<worker::DiskSlot>,
    next_slot_id: u64,
    volumes: volume_probe::VolumeMapper,
    watcher: Option<discovery::InterfaceWatcher>,
    topology: Box<dyn TopologySource>,
    created_at: Instant,
    reconciled_at: Instant,
    recheck_topology: bool,
    priming: bool,
    init_budget: Duration,
    sample_budget: Duration,
}

#[cfg(windows)]
impl DiskTracker {
    pub fn new() -> Self {
        Self::with_sources(
            Box::new(NativeTopology),
            volume_probe::VolumeMapper::new(),
            Some(discovery::InterfaceWatcher::new()),
            INIT_WAIT_BUDGET,
            SAMPLE_WAIT_BUDGET,
        )
    }

    fn with_sources(
        topology: Box<dyn TopologySource>,
        volumes: volume_probe::VolumeMapper,
        watcher: Option<discovery::InterfaceWatcher>,
        init_budget: Duration,
        sample_budget: Duration,
    ) -> Self {
        let (event_tx, event_rx) = mpsc::channel();
        let now = Instant::now();
        let mut tracker = Self {
            event_tx,
            event_rx,
            slots: Vec::new(),
            next_slot_id: 1,
            volumes,
            watcher,
            topology,
            created_at: now,
            reconciled_at: now,
            recheck_topology: false,
            priming: true,
            init_budget,
            sample_budget,
        };
        tracker.reconcile_interfaces(now, false);
        tracker
            .volumes
            .sync(now, false, false, &tracker.event_tx, DiskEvent::Volume);
        tracker
    }

    fn spawn_slot(&mut self, target: worker::DiskTarget) {
        let id = self.next_slot_id;
        self.next_slot_id = self.next_slot_id.wrapping_add(1);
        let ops = self.topology.make_worker(&target);
        match worker::DiskSlot::spawn(
            id,
            target,
            ops,
            self.event_tx.clone(),
            |slot_id, message| DiskEvent::Worker { slot_id, message },
        ) {
            Ok(slot) => self.slots.push(slot),
            Err(error) => {
                crate::diagnostics::warn("disk.worker", crate::diagnostics::io(&error));
            }
        }
    }

    fn drain_events(&mut self) {
        while let Ok(event) = self.event_rx.try_recv() {
            self.apply_event(event);
        }
    }

    fn apply_event(&mut self, event: DiskEvent) -> Option<u64> {
        match event {
            DiskEvent::Volume(reply) => {
                self.volumes.apply(reply);
                None
            }
            DiskEvent::Worker { slot_id, message } => {
                let slot = self.slots.iter_mut().find(|s| s.id == slot_id)?;
                match message {
                    worker::WorkerMessage::Init(reply) => slot.apply_init(reply),
                    worker::WorkerMessage::Describe(reply) => slot.apply_describe(reply),
                    worker::WorkerMessage::Sample(reply) => slot.apply_sample(reply),
                }
                Some(slot_id)
            }
        }
    }

    fn retire_removed(&mut self, now: Instant) {
        let before = self.slots.len();
        let mut recheck = false;
        self.slots.retain(|slot| {
            if slot.removed() {
                if slot.pnp_seen_while_delayed {
                    recheck = true;
                }
                false
            } else {
                true
            }
        });
        if self.slots.len() != before {
            // Finish removal before the next regular zero-I/O reconciliation,
            // unless a PnP event arrived while this slot was blocked in I/O.
            self.reconciled_at = now;
            if recheck {
                self.recheck_topology = true;
            }
        }
    }

    /// Zero-I/O SetupDi + `QueryDosDeviceW` reconciliation: spawns workers only
    /// for newly arrived interfaces or genuine non-PnP legacy drives.
    fn reconcile_interfaces(&mut self, now: Instant, pnp_changed: bool) {
        if let Some(entries) = self.topology.interfaces() {
            let live_keys: HashSet<&str> = entries.iter().map(|e| e.key.as_str()).collect();
            self.slots.retain(|slot| match &slot.target {
                worker::DiskTarget::Interface { key, .. } => {
                    live_keys.contains(key.as_str()) || slot.suspended()
                }
                worker::DiskTarget::Legacy { .. } => true,
            });
            for entry in entries {
                if let Some(existing) = self.slots.iter_mut().find(|s| s.key == entry.key) {
                    if pnp_changed {
                        existing.reset_cooldown();
                        if matches!(
                            existing.state,
                            worker::SlotPhase::InitDelayed | worker::SlotPhase::Delayed
                        ) {
                            existing.pnp_seen_while_delayed = true;
                        }
                    }
                    continue;
                }
                self.spawn_slot(worker::DiskTarget::Interface {
                    key: entry.key,
                    path: entry.path,
                    controller: entry.controller,
                });
            }
        }
        // During cold-start priming, defer legacy probing until SetupDi workers
        // resolve their indices (or init_budget expires) so pigeonhole matching
        // does not double-probe SetupDi disks when a legacy drive also exists.
        if !self.priming {
            self.reconcile_legacy(pnp_changed);
        }
        self.reconciled_at = now;
    }

    /// Spawns legacy `PhysicalDriveN` workers only when `\GLOBAL??` exposes
    /// more unclaimed drives than SetupDi interfaces still awaiting an index
    /// (pigeonhole rule: prevents double-probing a stalled SetupDi disk when no
    /// legacy drive is present; if a legacy drive does coexist with a hung
    /// SetupDi disk, all unclaimed drives are probed and the SetupDi entry
    /// replaces any duplicate once resolved).
    fn reconcile_legacy(&mut self, pnp_changed: bool) {
        let dos_drives = self.topology.dos_physical_drives();
        let dos_map: HashMap<u32, String> = dos_drives.iter().cloned().collect();
        let setupdi_indices: HashSet<u32> = self
            .slots
            .iter()
            .filter(|s| matches!(s.target, worker::DiskTarget::Interface { .. }))
            .filter_map(|s| s.index)
            .collect();
        let mut replaced_legacy = Vec::new();
        self.slots.retain(|slot| match &slot.target {
            worker::DiskTarget::Legacy { index, dos_target } => {
                if setupdi_indices.contains(index) {
                    return false;
                }
                if slot.suspended() {
                    return true;
                }
                match dos_map.get(index) {
                    Some(current) if current == dos_target => true,
                    Some(current) => {
                        replaced_legacy.push((*index, current.clone()));
                        false
                    }
                    None => false,
                }
            }
            worker::DiskTarget::Interface { .. } => true,
        });
        for slot in &mut self.slots {
            if pnp_changed && matches!(slot.target, worker::DiskTarget::Legacy { .. }) {
                slot.reset_cooldown();
                if matches!(
                    slot.state,
                    worker::SlotPhase::InitDelayed | worker::SlotPhase::Delayed
                ) {
                    slot.pnp_seen_while_delayed = true;
                }
            }
        }
        for (index, dos_target) in replaced_legacy {
            self.spawn_slot(worker::DiskTarget::Legacy { index, dos_target });
        }
        let claimed: HashSet<u32> = self.slots.iter().filter_map(|s| s.index).collect();
        let unresolved_interfaces = self
            .slots
            .iter()
            .filter(|s| matches!(s.target, worker::DiskTarget::Interface { .. }) && s.unresolved())
            .count();
        let unclaimed: Vec<(u32, String)> = dos_drives
            .into_iter()
            .filter(|(index, _)| !claimed.contains(index))
            .collect();
        if unclaimed.len() > unresolved_interfaces {
            for (index, dos_target) in unclaimed {
                self.spawn_slot(worker::DiskTarget::Legacy { index, dos_target });
            }
        }
    }

    fn sync_volumes_and_log(&mut self) {
        let vol_map = self.volumes.volumes().clone();
        for slot in &mut self.slots {
            if let Some(index) = slot.index {
                let vols = vol_map.get(&index).map_or(&[][..], Vec::as_slice);
                slot.sync_volumes(vols);
            }
            if !slot.logged
                && let Some(info) = slot.info.as_deref()
                && !no_media(info, slot.geometry_error)
            {
                // Names the storage driver in a report, and answers "why is
                // there no temperature" for an internal drive.
                log::info!(
                    target: "argus::disk",
                    "disk: {}; bus={}; storage driver={}; temperature query: {}",
                    info.index,
                    info.bus,
                    controller::label(slot.controller.as_deref()),
                    if slot.temperature_supported { "yes" } else { "no" }
                );
                slot.logged = true;
            }
        }
    }

    pub fn sample(&mut self) -> Vec<DiskStats> {
        let poll_started = Instant::now();
        self.drain_events();
        self.retire_removed(poll_started);
        let paused = self.slots.iter().any(worker::DiskSlot::suspended);
        let pnp_changed = !paused
            && self
                .watcher
                .as_ref()
                .is_some_and(discovery::InterfaceWatcher::take_changed);
        if !paused {
            self.volumes.sync(
                poll_started,
                false,
                pnp_changed,
                &self.event_tx,
                DiskEvent::Volume,
            );
            let reconcile_due = pnp_changed
                || std::mem::take(&mut self.recheck_topology)
                || poll_started.saturating_duration_since(self.reconciled_at)
                    >= TOPOLOGY_RECONCILE_EVERY;
            if reconcile_due {
                self.reconcile_interfaces(poll_started, pnp_changed);
            }
        }

        let was_priming = self.priming;
        let init_deadline =
            (self.created_at + self.init_budget).max(poll_started + self.sample_budget);
        if self.priming {
            let mut legacy_checked = false;
            loop {
                let init_pending = self
                    .slots
                    .iter()
                    .filter(|s| s.state == worker::SlotPhase::InitInFlight)
                    .count();
                if init_pending == 0 && !legacy_checked && !paused {
                    legacy_checked = true;
                    self.reconcile_legacy(false);
                    if self
                        .slots
                        .iter()
                        .any(|s| s.state == worker::SlotPhase::InitInFlight)
                    {
                        continue;
                    }
                }
                let vol_pending = self.volumes.pending_initial();
                if init_pending == 0 && vol_pending == 0 {
                    break;
                }
                let Some(rem) = init_deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                match self.event_rx.recv_timeout(rem) {
                    Ok(event) => {
                        self.apply_event(event);
                    }
                    Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
                }
            }
            let mut delayed_disks = 0usize;
            for slot in &mut self.slots {
                if slot.state == worker::SlotPhase::InitInFlight {
                    slot.state = worker::SlotPhase::InitDelayed;
                    delayed_disks += 1;
                }
            }
            if delayed_disks > 0 {
                crate::diagnostics::warn_with_detail(
                    "disk.probe",
                    format!("pending={delayed_disks}; continuing asynchronously"),
                    format!("; budget_ms={}", self.init_budget.as_millis()),
                );
            }
            if !legacy_checked && !paused {
                self.reconcile_legacy(false);
            }
            let delayed_vols = self.volumes.pending_initial();
            if delayed_vols > 0 {
                crate::diagnostics::warn_with_detail(
                    "disk.volume",
                    format!("pending={delayed_vols}; continuing asynchronously"),
                    format!("; budget_ms={}", self.init_budget.as_millis()),
                );
            }
            self.priming = false;
        }

        self.retire_removed(Instant::now());
        let paused = self.slots.iter().any(worker::DiskSlot::suspended);
        self.sync_volumes_and_log();

        let exclusive =
            volumes::exclusive_paths(self.slots.iter().filter_map(|s| s.info.as_deref()));
        let dispatch_at = Instant::now();
        let mut waiting: HashMap<u64, &'static str> = HashMap::new();
        for slot in &mut self.slots {
            if slot.suspended() || slot.removed() || slot.backoff.active(dispatch_at) {
                continue;
            }
            match slot.state {
                worker::SlotPhase::InitFailed => {
                    if !paused
                        && slot.next_retry.is_none_or(|t| dispatch_at >= t)
                        && slot.dispatch(worker::WorkerCommand::RefreshDescribe)
                    {
                        waiting.insert(slot.id, "disk.describe");
                    }
                }
                worker::SlotPhase::Idle => {
                    if slot.needs_describe {
                        if !paused
                            && slot.next_retry.is_none_or(|t| dispatch_at >= t)
                            && slot.dispatch(worker::WorkerCommand::RefreshDescribe)
                        {
                            waiting.insert(slot.id, "disk.describe");
                        }
                    } else if !slot
                        .info
                        .as_deref()
                        .is_some_and(|i| no_media(i, slot.geometry_error))
                    {
                        let arm = dispatch_at.saturating_duration_since(slot.last_armed_at)
                            >= TEMPERATURE_REARM_EVERY;
                        if arm {
                            slot.last_armed_at = dispatch_at;
                        }
                        let fallback_volumes =
                            slot.index.and_then(|index| exclusive.get(&index).cloned());
                        if slot.dispatch(worker::WorkerCommand::Sample {
                            fallback_volumes,
                            arm_temperature: arm,
                        }) {
                            waiting.insert(slot.id, "disk.sample");
                        }
                    }
                }
                worker::SlotPhase::InitInFlight
                | worker::SlotPhase::InitDelayed
                | worker::SlotPhase::InFlight
                | worker::SlotPhase::Delayed
                | worker::SlotPhase::Stopped => {}
            }
        }

        if !waiting.is_empty() {
            let sample_deadline = if was_priming {
                init_deadline.max(dispatch_at + self.sample_budget)
            } else {
                dispatch_at + self.sample_budget
            };
            let wait_budget = sample_deadline.saturating_duration_since(dispatch_at);
            while !waiting.is_empty() {
                let Some(rem) = sample_deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                match self.event_rx.recv_timeout(rem) {
                    Ok(event) => {
                        if let Some(done) = self.apply_event(event) {
                            waiting.remove(&done);
                        }
                    }
                    Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
                }
            }
            for slot in &mut self.slots {
                if let Some(&event) = waiting.get(&slot.id) {
                    slot.state = match slot.state {
                        worker::SlotPhase::InitInFlight => worker::SlotPhase::InitDelayed,
                        worker::SlotPhase::InFlight => worker::SlotPhase::Delayed,
                        other => other,
                    };
                    if !slot.delay_logged {
                        let disk = slot
                            .index
                            .map_or_else(|| "unknown".into(), |i| i.to_string());
                        crate::diagnostics::warn_with_detail(
                            event,
                            format!("disk={disk}; continuing asynchronously"),
                            format!("; budget_ms={}", wait_budget.as_millis()),
                        );
                        slot.delay_logged = true;
                    }
                }
            }
        }

        self.sync_volumes_and_log();
        let now = Instant::now();
        let mut by_index: HashMap<u32, (bool, DiskStats)> = HashMap::new();
        for slot in &self.slots {
            let Some(stats) = slot.snapshot(now) else {
                continue;
            };
            let index = stats.info.index;
            let preferred = matches!(slot.target, worker::DiskTarget::Interface { .. });
            match by_index.get(&index) {
                Some((true, _)) if !preferred => {}
                _ => {
                    by_index.insert(index, (preferred, stats));
                }
            }
        }
        // Preserve volume-only disks when opening the physical device fails.
        for (&index, vols) in self.volumes.volumes() {
            if by_index.contains_key(&index) || index > 4095 || vols.is_empty() {
                continue;
            }
            let info = Arc::new(DiskInfo {
                index,
                model: String::new(),
                history_id: String::new(),
                size: 0,
                bus: "other",
                ssd: None,
                smart_failed: None,
                removable: false,
                volumes: vols.clone(),
            });
            by_index.insert(index, (false, worker::empty_stats(info)));
        }
        let mut out: Vec<DiskStats> = by_index.into_values().map(|(_, s)| s).collect();
        out.sort_by_key(|d| d.info.index);
        out
    }
}

#[cfg(all(test, windows))]
struct SyncDisks {
    disks: Vec<Disk>,
}

#[cfg(all(test, windows))]
impl SyncDisks {
    fn collect_with_fallback(
        &mut self,
        mut primary: impl FnMut(HANDLE) -> Result<DISK_PERFORMANCE, u32>,
        mut volume: impl FnMut(u32, &str) -> Result<volumes::Reading, u32>,
    ) -> Vec<DiskStats> {
        let paths = volumes::exclusive_paths(self.disks.iter().map(|disk| &*disk.info));
        self.disks
            .iter_mut()
            .map(|d| {
                let index = d.info.index;
                let fallback_volumes = paths.get(&index).map(Vec::as_slice);
                d.sample_one(&mut primary, &mut volume, fallback_volumes)
                    .into_stats(d.info.clone())
            })
            .collect()
    }

    fn collect(
        &mut self,
        mut read: impl FnMut(&mut Disk) -> Option<DISK_PERFORMANCE>,
    ) -> Vec<DiskStats> {
        self.disks
            .iter_mut()
            .map(|d| {
                let now = read(d);
                let mut stats = DiskStats {
                    info: d.info.clone(),
                    active: None,
                    read: None,
                    write: None,
                    response_ms: None,
                    temperature: d.temperature.map(|t| t.0),
                    temperature_warning: d.temperature.and_then(|t| t.1),
                    performance_volumes: None,
                };
                if let (Some(prev), Some(now)) = (d.prev, now)
                    && let Some(rates) = rates(&prev, &now)
                {
                    stats.apply(rates);
                }
                d.prev = now;
                stats
            })
            .collect()
    }
}

#[cfg(windows)]
#[derive(Clone, Copy)]
struct Rates {
    active: Option<f32>,
    read: u64,
    write: u64,
    io_time: f64,
    transfers: u64,
}

#[cfg(all(test, windows))]
impl DiskStats {
    fn apply(&mut self, rates: Rates) {
        self.active = rates.active;
        self.read = Some(rates.read);
        self.write = Some(rates.write);
        self.response_ms = Some(if rates.transfers == 0 {
            0.
        } else {
            (rates.io_time / rates.transfers as f64 / 10_000.) as f32
        });
    }
}

#[cfg(windows)]
fn rates(previous: &DISK_PERFORMANCE, now: &DISK_PERFORMANCE) -> Option<Rates> {
    if !valid_performance(previous)
        || !valid_performance(now)
        || previous.StorageDeviceNumber != now.StorageDeviceNumber
        || previous.StorageManagerName != now.StorageManagerName
        || now.QueryTime <= previous.QueryTime
        || now.BytesRead < previous.BytesRead
        || now.BytesWritten < previous.BytesWritten
        || now.IdleTime < previous.IdleTime
        || now.ReadTime < previous.ReadTime
        || now.WriteTime < previous.WriteTime
    {
        return None;
    }
    let elapsed = (now.QueryTime - previous.QueryTime) as f64;
    let rate = |bytes: i64| {
        let value = bytes as f64 * 1e7 / elapsed;
        (value.is_finite() && value >= 0. && value < u64::MAX as f64).then_some(value as u64)
    };
    Some(Rates {
        active: Some(
            ((1. - (now.IdleTime - previous.IdleTime) as f64 / elapsed) * 100.).clamp(0., 100.)
                as f32,
        ),
        read: rate(now.BytesRead - previous.BytesRead)?,
        write: rate(now.BytesWritten - previous.BytesWritten)?,
        io_time: (now.ReadTime - previous.ReadTime) as f64
            + (now.WriteTime - previous.WriteTime) as f64,
        transfers: u64::from(now.ReadCount.wrapping_sub(previous.ReadCount))
            + u64::from(now.WriteCount.wrapping_sub(previous.WriteCount)),
    })
}

#[cfg(windows)]
fn unknown_disk(index: u32, volumes: Vec<String>) -> DiskInfo {
    DiskInfo {
        index,
        model: String::new(),
        history_id: String::new(),
        size: 0,
        bus: "other",
        ssd: None,
        smart_failed: None,
        removable: false,
        volumes,
    }
}

#[cfg(windows)]
fn no_media(info: &DiskInfo, geometry_error: Option<u32>) -> bool {
    info.size == 0
        && info.volumes.is_empty()
        && (geometry_error == Some(1112) || (info.removable && geometry_error == Some(21)))
}

#[cfg(windows)]
fn native_code(error: windows::core::Error) -> u32 {
    let code = error.code().0 as u32;
    if code >> 16 == 0x8007 {
        code & 0xffff
    } else {
        code
    }
}

#[cfg(windows)]
fn failure(stage: &'static str, index: u32, code: u32) {
    crate::diagnostics::warn(
        stage,
        format!("disk={index}; {}", crate::diagnostics::code(code)),
    );
}

#[cfg(windows)]
fn ioctl(
    handle: HANDLE,
    code: u32,
    input: Option<&[u8]>,
    out: &mut AlignedBuf,
) -> Result<u32, u32> {
    let mut returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            code,
            input.map(|i| i.as_ptr().cast()),
            input.map_or(0, |i| i.len() as u32),
            Some(out.as_mut_ptr()),
            out.len() as u32,
            Some(&mut returned),
            None,
        )
    }
    .map_err(native_code)
    .map(|_| returned)
}

#[cfg(windows)]
mod ops {
    use super::*;

    pub(super) fn performance(handle: HANDLE) -> Result<DISK_PERFORMANCE, u32> {
        let mut buf = AlignedBuf::with_capacity(std::mem::size_of::<DISK_PERFORMANCE>());
        let returned = ioctl(handle, IOCTL_DISK_PERFORMANCE, None, &mut buf)?;
        if returned as usize != std::mem::size_of::<DISK_PERFORMANCE>() {
            return Err(13);
        }
        let value = unsafe { std::ptr::read(buf.as_ptr() as *const DISK_PERFORMANCE) };
        if !valid_performance(&value) {
            return Err(13);
        }
        Ok(value)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn valid_performance(value: &DISK_PERFORMANCE) -> bool {
        value.QueryTime > 0
            && value.BytesRead >= 0
            && value.BytesWritten >= 0
            && value.IdleTime >= 0
            && value.ReadTime >= 0
            && value.WriteTime >= 0
    }

    fn query_property(
        handle: HANDLE,
        id: windows::Win32::System::Ioctl::STORAGE_PROPERTY_ID,
    ) -> Result<(AlignedBuf, usize), u32> {
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: id,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let input = unsafe {
            std::slice::from_raw_parts(
                (&query as *const STORAGE_PROPERTY_QUERY).cast::<u8>(),
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>(),
            )
        };
        let mut buf = AlignedBuf::with_capacity(1024);
        let returned = ioctl(handle, IOCTL_STORAGE_QUERY_PROPERTY, Some(input), &mut buf)? as usize;
        if returned > buf.len() {
            return Err(13);
        }
        Ok((buf, returned))
    }

    /// Whether the drive is in its working state (D0), as the power manager
    /// records it; no request is sent to the drive. An unknown state counts as
    /// working.
    pub(super) fn working(handle: HANDLE) -> bool {
        let mut on = windows::core::BOOL(1);
        !unsafe { GetDevicePowerState(handle, &mut on) }.as_bool() || on.as_bool()
    }

    /// The drive's composite temperature and warning threshold (°C).
    pub(super) fn temperature(handle: HANDLE) -> Option<(f32, Option<f32>)> {
        let (buf, returned) = query_property(handle, StorageDeviceTemperatureProperty).ok()?;
        if returned < std::mem::size_of::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>() {
            return None;
        }
        // SAFETY: the buffer holds the descriptor the IOCTL wrote (1 KB, aligned).
        let d = unsafe { &*(buf.as_ptr() as *const STORAGE_TEMPERATURE_DATA_DESCRIPTOR) };
        if d.InfoCount == 0 {
            return None;
        }
        let t = d.TemperatureInfo[0].Temperature;
        // Unreported values come back as 0 or wildly out of range.
        (t > 0 && t < 120).then(|| {
            (
                t as f32,
                (d.WarningTemperature > 0).then_some(d.WarningTemperature as f32),
            )
        })
    }

    pub(super) fn describe(
        handle: HANDLE,
        index: u32,
        mut volumes: Vec<String>,
    ) -> (DiskInfo, Option<u32>) {
        volumes.sort();
        let mut info = DiskInfo {
            index,
            model: String::new(),
            history_id: String::new(),
            size: 0,
            bus: "other",
            ssd: None,
            smart_failed: None,
            removable: false,
            volumes,
        };

        if let Ok((buf, returned)) = query_property(handle, StorageDeviceProperty)
            .and_then(|(buf, returned)| {
                if returned >= std::mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, RawDeviceProperties)
                {
                    Ok((buf, returned))
                } else {
                    Err(13)
                }
            })
            .inspect_err(|code| failure("disk.identity", index, *code))
        {
            let desc = unsafe { &*(buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
            let raw = unsafe { std::slice::from_raw_parts(buf.as_ptr(), returned) };
            let string_at = |offset: u32| -> String {
                let o = offset as usize;
                if o == 0 || o >= raw.len() {
                    return String::new();
                }
                let end = raw[o..]
                    .iter()
                    .position(|&b| b == 0)
                    .map_or(raw.len(), |p| o + p);
                String::from_utf8_lossy(&raw[o..end]).trim().to_owned()
            };
            info.history_id = string_at(desc.SerialNumberOffset);
            let vendor = string_at(desc.VendorIdOffset);
            let product = string_at(desc.ProductIdOffset);
            let model = if vendor.is_empty() || product.starts_with(&vendor) {
                product
            } else {
                format!("{vendor} {product}")
            };
            if !model.is_empty() {
                info.model = model;
            }
            info.removable = desc.RemovableMedia != 0;
            info.bus = bus_name(desc.BusType.0 as u32);
        }

        if let Ok((buf, returned)) = query_property(handle, StorageDeviceSeekPenaltyProperty)
            && returned >= std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>()
        {
            let desc = unsafe { &*(buf.as_ptr() as *const DEVICE_SEEK_PENALTY_DESCRIPTOR) };
            info.ssd = Some(desc.IncursSeekPenalty == 0);
        }
        if info.bus == "nvme" {
            info.ssd = Some(true);
        }

        let mut geo = AlignedBuf::with_capacity(256);
        let geometry =
            ioctl(handle, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, None, &mut geo).and_then(|returned| {
                if (returned as usize) < std::mem::offset_of!(DISK_GEOMETRY_EX, DiskSize) + 8 {
                    return Err(13);
                }
                Ok(())
            });
        if geometry.is_ok() {
            let g = unsafe { &*(geo.as_ptr() as *const DISK_GEOMETRY_EX) };
            info.size = g.DiskSize.max(0) as u64;
        } else if let Err(code) = geometry
            && !no_media(&info, Some(code))
        {
            failure("disk.geometry", index, code);
        }
        (info, geometry.err())
    }

    /// Maps physical disk number to the drive letters that live on it, with a
    /// bounded wait so a stalled drive letter cannot hang callers indefinitely.
    #[cfg(test)]
    pub(crate) fn volume_map() -> HashMap<u32, Vec<String>> {
        volume_probe::volume_map_bounded(Duration::from_secs(2))
    }

    pub(super) fn volume_disks(handle: HANDLE) -> Result<Vec<u32>, u32> {
        let mut buf = AlignedBuf::with_capacity(512);
        let returned =
            ioctl(handle, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, None, &mut buf)? as usize;
        let offset = std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents);
        if returned < offset || returned > buf.len() {
            return Err(13);
        }
        let ext = unsafe { &*(buf.as_ptr() as *const VOLUME_DISK_EXTENTS) };
        let count = ext.NumberOfDiskExtents as usize;
        let available = (returned - offset) / std::mem::size_of_val(&ext.Extents[0]);
        if count == 0 || count > available {
            return Err(13);
        }
        let extents = unsafe { std::slice::from_raw_parts(ext.Extents.as_ptr(), count) };
        extent_disks(extents)
    }

    /// The disks holding a volume's extents. Virtual drives that look local
    /// answer the query too: Dokan (Google Drive's drive letter) reports one
    /// extent and fills in nothing else, which reads as an empty extent on disk
    /// 0. Space on a disk has a length, so a volume with an empty extent is on
    /// none of them.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn extent_disks(extents: &[DISK_EXTENT]) -> Result<Vec<u32>, u32> {
        if extents.iter().any(|extent| extent.ExtentLength <= 0) {
            return Err(13);
        }
        let mut disks: Vec<_> = extents.iter().map(|extent| extent.DiskNumber).collect();
        disks.sort_unstable();
        disks.dedup();
        Ok(disks)
    }
}

#[cfg(all(test, windows))]
use ops::extent_disks;
#[cfg(all(test, windows))]
use ops::volume_map;
#[cfg(windows)]
use ops::{describe, performance, temperature, valid_performance, volume_disks, working};
#[cfg(windows)]
pub(crate) use volume_probe::volume_map_bounded;

// ---------------------------------------------------------------------------
// macOS collection (user-space only).
//
// Enumeration: `kern.disks` sysctl when the OS still provides it, else the
// whole-disk identifiers from `diskutil list -plist`. Details per disk come
// from `diskutil info -plist /dev/diskN`, converted to JSON via plutil.
// ponytail: tool-exec is the v1 fallback; enumeration is cached and only
// rescanned every 60 seconds because each disk costs a process spawn.
// Ceiling: IOKit IOBlockStorageDriver properties if a helper is approved.
//
// Synthetic disks (APFS containers, disk images) report
// `VirtualOrPhysical = "Virtual"` and are excluded, like the virtual
// entries the Windows discovery drops. Read/write throughput comes from
// the `IOBlockStorageDriver` service's `Statistics` dictionary
// (`Bytes (Read)` / `Bytes (Write)` cumulative counters, verified live
// on an M4 under macOS 27); the driver is matched to a BSD disk through
// its whole-disk `IOMedia` child (`BSD Name` / `BSD Unit`). The
// `Total Time (...)` statistics are nanoseconds, verified empirically
// (`examples/macos_disklatency_probe.rs`): under saturated sync-write
// load their delta gives a plausible per-operation latency while the
// microsecond reading is off by 1000x, and lifetime averages agree.
// `active` sums both directions over the interval (clamped to 100%;
// queued operations overlap, so the raw sum can exceed the wall time)
// and `response_ms` is the operations-weighted mean latency.
// top-level diskutil key: "Verified" / "Failing") is read into
// `DiskInfo::smart_failed` during the same enumeration, and an NVMe
// SMART log `TEMPERATURE` (kelvin, nested under
// `SMARTDeviceSpecificKeysMayVaryNotGuaranteed` on the internal drive)
// is cached for `DiskStats::temperature`; a missing or implausible
// value stays unknown, never guessed. `volumes` holds mount points (the macOS counterpart of
// drive letters) mapped from the `diskutil list` document.

#[cfg(target_os = "macos")]
const MACOS_DISK_RESCAN: std::time::Duration = std::time::Duration::from_secs(60);

#[cfg(target_os = "macos")]
pub(crate) struct DiskTracker {
    infos: Vec<Arc<DiskInfo>>,
    /// SMART-log temperature (°C) per disk index, from the last rescan.
    temperatures: std::collections::HashMap<u32, f32>,
    refreshed_at: Option<std::time::Instant>,
    /// Previous cumulative counters per BSD disk name. A disk absent
    /// here reports unknown rates this sample, exactly like the
    /// Windows tracker's first sample (`prev: None`).
    prev_counters: std::collections::HashMap<String, MacDiskCounters>,
    prev_at: Option<std::time::Instant>,
}

#[cfg(target_os = "macos")]
impl DiskTracker {
    pub fn new() -> Self {
        let mut tracker = Self {
            infos: Vec::new(),
            temperatures: std::collections::HashMap::new(),
            refreshed_at: None,
            prev_counters: std::collections::HashMap::new(),
            prev_at: None,
        };
        tracker.rescan();
        tracker
    }

    fn rescan(&mut self) {
        let (infos, temperatures) = macos_enumerate_disks();
        self.infos = infos;
        self.temperatures = temperatures;
        self.refreshed_at = Some(std::time::Instant::now());
    }

    pub fn sample(&mut self) -> Vec<DiskStats> {
        if self
            .refreshed_at
            .is_none_or(|at| at.elapsed() >= MACOS_DISK_RESCAN)
        {
            self.rescan();
        }
        let now = std::time::Instant::now();
        let secs = self
            .prev_at
            .map(|at| now.duration_since(at).as_secs_f64())
            .filter(|s| *s > 0.0);
        let current = macos_disk_counters();
        let mut next_prev: std::collections::HashMap<String, MacDiskCounters> =
            std::collections::HashMap::new();
        let mut out = Vec::with_capacity(self.infos.len());
        for info in &self.infos {
            let mut stats = DiskStats {
                info: info.clone(),
                ..Default::default()
            };
            stats.temperature = self.temperatures.get(&info.index).copied();
            // `history_id` is the media UUID when diskutil reports one,
            // else the BSD name (`disk0`); the counters are keyed by BSD
            // name, so fall back to the index form (`disk{index}`).
            let by_index = format!("disk{}", info.index);
            let key: Option<&str> = if !info.history_id.is_empty()
                && current.contains_key(info.history_id.as_str())
            {
                Some(info.history_id.as_str())
            } else if current.contains_key(by_index.as_str()) {
                Some(by_index.as_str())
            } else {
                None
            };
            if let Some(key) = key {
                let counters = current[key];
                if let Some(prev) = self.prev_counters.get(key)
                    && let Some(s) = secs
                {
                    // Per-counter reset rule: a decreased counter is
                    // unknown (None) for this interval, never negative;
                    // the other counter keeps its own rate.
                    stats.read = macos_byte_rate(prev.read, counters.read, s);
                    stats.write = macos_byte_rate(prev.write, counters.write, s);
                    (stats.active, stats.response_ms) =
                        macos_active_response(prev, &counters, s);
                }
                next_prev.insert(key.to_owned(), counters);
            }
            out.push(stats);
        }
        // Disks missing from this read lose their baseline, so recovery
        // after a failed read never averages across the gap (the Windows
        // `sample_one` failure rule).
        self.prev_counters = next_prev;
        self.prev_at = Some(now);
        out
    }
}

/// Bytes-per-second between two cumulative readings. A counter that
/// went backwards (reset or wrap) or a non-positive interval is
/// unknown, mirroring the Windows `rates` guard. `DiskStats.read` /
/// `write` carry these values directly (bytes per second, `Option`
/// because an interval may not exist).
#[cfg(target_os = "macos")]
fn macos_byte_rate(prev: u64, now: u64, secs: f64) -> Option<u64> {
    if now < prev || secs <= 0.0 {
        return None;
    }
    let value = (now - prev) as f64 / secs;
    (value.is_finite() && value >= 0.0 && value < u64::MAX as f64).then_some(value as u64)
}

/// Cumulative `IOBlockStorageDriver` `Statistics` counters for one
/// disk. Byte counters are required for a reading at all; the
/// operation and total-time counters are optional so a driver that
/// publishes only bytes still reports throughput.
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy)]
struct MacDiskCounters {
    read: u64,
    write: u64,
    read_ops: Option<u64>,
    write_ops: Option<u64>,
    /// `Total Time`, nanoseconds (empirically verified; see the
    /// macOS collection note above).
    read_total: Option<u64>,
    write_total: Option<u64>,
}

/// (`active` %, `response_ms`) between two cumulative readings.
/// `Total Time` is nanoseconds: summed over both directions it
/// exceeds the wall time under queued load, so the percentage clamps
/// at 100. Any counter that went backwards, or a missing total-time
/// counter, makes the affected value unknown; the latency also needs
/// both operation counters. No operations means a 0 ms response,
/// as on Windows.
#[cfg(any(target_os = "macos", test))]
fn macos_active_response(
    prev: &MacDiskCounters,
    now: &MacDiskCounters,
    secs: f64,
) -> (Option<f32>, Option<f32>) {
    let delta = |before: Option<u64>, after: Option<u64>| -> Option<u64> {
        after?.checked_sub(before?)
    };
    if !(secs.is_finite() && secs > 0.0) {
        return (None, None);
    }
    let Some(read_total) = delta(prev.read_total, now.read_total) else {
        return (None, None);
    };
    let Some(write_total) = delta(prev.write_total, now.write_total) else {
        return (None, None);
    };
    let total_ns = read_total as f64 + write_total as f64;
    let active = (total_ns / (secs * 1e9) * 100.0).clamp(0.0, 100.0);
    let active = active.is_finite().then_some(active as f32);
    let response = delta(prev.read_ops, now.read_ops)
        .zip(delta(prev.write_ops, now.write_ops))
        .and_then(|(read_ops, write_ops)| {
            let ops = read_ops + write_ops;
            let latency = if ops == 0 {
                0.0
            } else {
                total_ns / ops as f64 / 1e6
            };
            latency.is_finite().then_some(latency as f32)
        });
    (active, response)
}

// --- IOKit `IOBlockStorageDriver` statistics (hand FFI, no crates). ---
// Live-verified walk (M4, macOS 27.2): the driver service carries a
// `Statistics` dictionary; it carries no BSD properties itself. Its
// direct `IOMedia` child for the whole disk carries `Whole` (boolean),
// `BSD Name` (string, e.g. `disk0`) and `BSD Unit` (number).

#[cfg(target_os = "macos")]
#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOServiceMatching(name: *const std::ffi::c_char) -> *const std::ffi::c_void;
    fn IOServiceGetMatchingServices(
        master_port: u32,
        matching: *const std::ffi::c_void,
        iterator: *mut u32,
    ) -> i32;
    fn IOIteratorNext(iterator: u32) -> u32;
    fn IOObjectRelease(object: u32) -> i32;
    fn IORegistryEntryGetChildIterator(
        entry: u32,
        plane: *const std::ffi::c_char,
        iterator: *mut u32,
    ) -> i32;
    fn IORegistryEntryCreateCFProperty(
        entry: u32,
        key: *const std::ffi::c_void,
        allocator: *const std::ffi::c_void,
        options: u32,
    ) -> *const std::ffi::c_void;
}

#[cfg(target_os = "macos")]
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(
        allocator: *const std::ffi::c_void,
        c_string: *const std::ffi::c_char,
        encoding: u32,
    ) -> *const std::ffi::c_void;
    fn CFStringGetCStringPtr(
        string: *const std::ffi::c_void,
        encoding: u32,
    ) -> *const std::ffi::c_char;
    fn CFStringGetLength(string: *const std::ffi::c_void) -> isize;
    fn CFStringGetCString(
        string: *const std::ffi::c_void,
        buffer: *mut std::ffi::c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    fn CFDictionaryGetValue(
        dict: *const std::ffi::c_void,
        key: *const std::ffi::c_void,
    ) -> *const std::ffi::c_void;
    fn CFNumberGetValue(
        number: *const std::ffi::c_void,
        kind: i32,
        value: *mut std::ffi::c_void,
    ) -> u8;
    fn CFGetTypeID(value: *const std::ffi::c_void) -> usize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(boolean: *const std::ffi::c_void) -> u8;
    fn CFRelease(value: *const std::ffi::c_void);
}

#[cfg(target_os = "macos")]
const MACOS_UTF8: u32 = 0x0800_0100;
#[cfg(target_os = "macos")]
const MACOS_NUMBER_SINT64: i32 = 4;
#[cfg(target_os = "macos")]
const MACOS_NUMBER_FLOAT64: i32 = 6;

/// Cumulative counters per BSD disk name from every
/// `IOBlockStorageDriver` service. A driver whose statistics or
/// whole-disk child's BSD name cannot be read contributes nothing;
/// its disk then reports unknown rates (never a fabricated zero).
#[cfg(target_os = "macos")]
fn macos_disk_counters() -> std::collections::HashMap<String, MacDiskCounters> {
    let mut out = std::collections::HashMap::new();
    for service in macos_matching_services(c"IOBlockStorageDriver".as_ptr()) {
        let counters = macos_driver_counters(service);
        let bsd_name = macos_driver_bsd_name(service);
        // SAFETY: `service` came from IOIteratorNext and is released here,
        // after both property reads above.
        unsafe { IOObjectRelease(service) };
        if let (Some(counters), Some(name)) = (counters, bsd_name) {
            out.insert(name, counters);
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn macos_matching_services(class: *const std::ffi::c_char) -> Vec<u32> {
    let matching = unsafe { IOServiceMatching(class) };
    if matching.is_null() {
        return Vec::new();
    }
    let mut iterator = 0u32;
    // Takes ownership of the matching dictionary either way.
    if unsafe { IOServiceGetMatchingServices(0, matching, &mut iterator) } != 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    loop {
        let entry = unsafe { IOIteratorNext(iterator) };
        if entry == 0 {
            break;
        }
        out.push(entry);
    }
    unsafe { IOObjectRelease(iterator) };
    out
}

#[cfg(target_os = "macos")]
fn macos_driver_counters(service: u32) -> Option<MacDiskCounters> {
    let stats = macos_property(service, "Statistics")?;
    let counters = MacDiskCounters {
        read: macos_dict_u64(stats, "Bytes (Read)")?,
        write: macos_dict_u64(stats, "Bytes (Write)")?,
        read_ops: macos_dict_u64(stats, "Operations (Read)"),
        write_ops: macos_dict_u64(stats, "Operations (Write)"),
        read_total: macos_dict_u64(stats, "Total Time (Read)"),
        write_total: macos_dict_u64(stats, "Total Time (Write)"),
    };
    unsafe { CFRelease(stats) };
    Some(counters)
}

/// The whole-disk `IOMedia` child's BSD name; falls back to
/// `BSD Unit` -> `disk{unit}` when the name property is absent.
/// ponytail: only direct children are considered (partitions live
/// below the whole-disk media), and `Whole` is trusted when present.
#[cfg(target_os = "macos")]
fn macos_driver_bsd_name(service: u32) -> Option<String> {
    let mut iterator = 0u32;
    if unsafe {
        IORegistryEntryGetChildIterator(service, c"IOService".as_ptr(), &mut iterator)
    } != 0
    {
        return None;
    }
    let mut result: Option<String> = None;
    loop {
        let child = unsafe { IOIteratorNext(iterator) };
        if child == 0 {
            break;
        }
        let whole = macos_property(child, "Whole").and_then(|v| {
            let is_bool =
                !v.is_null() && unsafe { CFGetTypeID(v) } == unsafe { CFBooleanGetTypeID() };
            let value = is_bool.then(|| unsafe { CFBooleanGetValue(v) } != 0);
            unsafe { CFRelease(v) };
            value
        });
        let name = macos_property(child, "BSD Name").and_then(|v| {
            let text = macos_cf_string(v);
            unsafe { CFRelease(v) };
            text
        });
        let unit = macos_property(child, "BSD Unit").and_then(|v| {
            let n = macos_number_u64(v);
            unsafe { CFRelease(v) };
            n
        });
        unsafe { IOObjectRelease(child) };
        let qualifies = whole == Some(true)
            || (whole.is_none()
                && name
                    .as_deref()
                    .is_some_and(|n| whole_disk_index(n).is_some()));
        if !qualifies {
            continue;
        }
        result = name
            .filter(|n| whole_disk_index(n).is_some())
            .or_else(|| unit.map(|u| format!("disk{u}")));
        if result.is_some() {
            break;
        }
    }
    unsafe { IOObjectRelease(iterator) };
    result
}

#[cfg(target_os = "macos")]
fn macos_property(entry: u32, key: &str) -> Option<*const std::ffi::c_void> {
    let key = macos_cf_create_string(key)?;
    let value = unsafe { IORegistryEntryCreateCFProperty(entry, key, std::ptr::null(), 0) };
    unsafe { CFRelease(key) };
    (!value.is_null()).then_some(value)
}

#[cfg(target_os = "macos")]
fn macos_dict_u64(dict: *const std::ffi::c_void, key: &str) -> Option<u64> {
    let key = macos_cf_create_string(key)?;
    let value = unsafe { CFDictionaryGetValue(dict, key) };
    unsafe { CFRelease(key) };
    if value.is_null() {
        return None;
    }
    macos_number_u64(value)
}

/// `CFNumber` -> `u64`: signed-64 first (the statistics are integral),
/// then float64 for values a driver stored as a double. Negative or
/// non-finite results are unknown, never clamped into a reading.
#[cfg(target_os = "macos")]
fn macos_number_u64(value: *const std::ffi::c_void) -> Option<u64> {
    let mut as_int = 0i64;
    if unsafe {
        CFNumberGetValue(
            value,
            MACOS_NUMBER_SINT64,
            std::ptr::addr_of_mut!(as_int).cast(),
        )
    } != 0
        && as_int >= 0
    {
        return Some(as_int as u64);
    }
    let mut as_float = 0.0f64;
    if unsafe {
        CFNumberGetValue(
            value,
            MACOS_NUMBER_FLOAT64,
            std::ptr::addr_of_mut!(as_float).cast(),
        )
    } != 0
        && as_float.is_finite()
        && as_float >= 0.0
    {
        return Some(as_float as u64);
    }
    None
}

#[cfg(target_os = "macos")]
fn macos_cf_string(value: *const std::ffi::c_void) -> Option<String> {
    use std::ffi::CStr;
    if value.is_null() {
        return None;
    }
    let fast = unsafe { CFStringGetCStringPtr(value, MACOS_UTF8) };
    if !fast.is_null() {
        return Some(unsafe { CStr::from_ptr(fast) }.to_string_lossy().into_owned());
    }
    let len = unsafe { CFStringGetLength(value) };
    if len < 0 {
        return None;
    }
    let mut buf = vec![0u8; len as usize + 1];
    let ok = unsafe {
        CFStringGetCString(value, buf.as_mut_ptr().cast(), buf.len() as isize, MACOS_UTF8)
    };
    (ok != 0).then(|| {
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    })
}

#[cfg(target_os = "macos")]
fn macos_cf_create_string(text: &str) -> Option<*const std::ffi::c_void> {
    use std::ffi::CString;
    let c_text = CString::new(text).ok()?;
    let created =
        unsafe { CFStringCreateWithCString(std::ptr::null(), c_text.as_ptr(), MACOS_UTF8) };
    (!created.is_null()).then_some(created)
}

/// The whole-disk identifier a partition identifier belongs to:
/// `disk0s2` -> `disk0`, `disk3s3s1` (a mounted snapshot) -> `disk3`.
#[cfg(any(target_os = "macos", test))]
fn macos_whole_disk_of(id: &str) -> String {
    let Some(rest) = id.strip_prefix("disk") else {
        return id.to_owned();
    };
    let digits: usize = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    // `disk<N>` optionally followed by `s<M>` segments (snapshots add
    // another): the whole disk is the first segment.
    let mut tail = &rest[digits..];
    while let Some(stripped) = tail.strip_prefix('s') {
        let segment: usize = stripped.bytes().take_while(|b| b.is_ascii_digit()).count();
        if segment == 0 {
            break;
        }
        tail = &stripped[segment..];
    }
    if tail.is_empty() && digits > 0 {
        format!("disk{}", &rest[..digits])
    } else {
        id.to_owned()
    }
}

/// Mount points per whole disk from a `diskutil list -plist` document.
/// Classic partitions carry their mount point in the top-level entry's
/// `Partitions` array; APFS volumes carry theirs under the container's
/// `APFSVolumes` (plus `MountedSnapshots`), attributed to the physical
/// disk through the container's `APFSPhysicalStores`. Entries that
/// cannot be attributed to a whole disk are skipped, never guessed.
#[cfg(any(target_os = "macos", test))]
fn macos_volumes_by_disk(
    list: &serde_json::Value,
) -> std::collections::HashMap<String, Vec<String>> {
    use serde_json::Value;
    let mut out: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut add = |disk: &str, mount: &str| {
        let mount = mount.trim();
        if mount.is_empty() {
            return;
        }
        let volumes = out.entry(disk.to_owned()).or_default();
        if !volumes.iter().any(|v| v == mount) {
            volumes.push(mount.to_owned());
        }
    };
    let Some(entries) = list
        .get("AllDisksAndPartitions")
        .and_then(Value::as_array)
    else {
        return out;
    };
    for entry in entries {
        let device = entry
            .get("DeviceIdentifier")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if let Some(mount) = entry.get("MountPoint").and_then(Value::as_str) {
            add(&macos_whole_disk_of(device), mount);
        }
        if let Some(partitions) = entry.get("Partitions").and_then(Value::as_array) {
            for partition in partitions {
                let part_id = partition
                    .get("DeviceIdentifier")
                    .and_then(Value::as_str)
                    .unwrap_or(device);
                if let Some(mount) = partition.get("MountPoint").and_then(Value::as_str) {
                    add(&macos_whole_disk_of(part_id), mount);
                }
            }
        }
        // APFS: the container's physical stores name the partition(s)
        // on the real disk; without one there is nothing to attribute.
        let disks: Vec<String> = entry
            .get("APFSPhysicalStores")
            .and_then(Value::as_array)
            .map(|stores| {
                stores
                    .iter()
                    .filter_map(|store| store.get("DeviceIdentifier").and_then(Value::as_str))
                    .map(|id| macos_whole_disk_of(id))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(volumes) = entry.get("APFSVolumes").and_then(Value::as_array) {
            for volume in volumes {
                let mut mounts: Vec<&str> = Vec::new();
                if let Some(mount) = volume.get("MountPoint").and_then(Value::as_str) {
                    mounts.push(mount);
                }
                if let Some(snaps) =
                    volume.get("MountedSnapshots").and_then(Value::as_array)
                {
                    for snap in snaps {
                        if let Some(mount) =
                            snap.get("SnapshotMountPoint").and_then(Value::as_str)
                        {
                            mounts.push(mount);
                        }
                    }
                }
                for disk in &disks {
                    for mount in &mounts {
                        add(disk, mount);
                    }
                }
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn macos_enumerate_disks() -> (Vec<Arc<DiskInfo>>, std::collections::HashMap<u32, f32>) {
    use super::macos::{plist_to_json, run_tool, sysctl_string};

    let mut candidates: Vec<String> = Vec::new();
    if let Some(list) = sysctl_string("kern.disks") {
        candidates.extend(
            list.split_whitespace()
                .filter(|id| whole_disk_index(id).is_some())
                .map(str::to_owned),
        );
    }
    let list_json = run_tool("/usr/sbin/diskutil", &["list", "-plist"])
        .and_then(|plist| plist_to_json(&plist));
    let volumes_by_disk = list_json
        .as_ref()
        .map(macos_volumes_by_disk)
        .unwrap_or_default();
    if candidates.is_empty()
        && let Some(entries) = list_json
            .as_ref()
            .and_then(|json| json.get("AllDisksAndPartitions"))
            .and_then(|v| v.as_array())
    {
        for entry in entries {
            if let Some(id) = entry.get("DeviceIdentifier").and_then(|v| v.as_str())
                && whole_disk_index(id).is_some()
            {
                candidates.push(id.to_owned());
            }
        }
    }
    candidates.sort_by_key(|id| whole_disk_index(id).unwrap_or(u32::MAX));
    candidates.dedup();

    let mut out = Vec::new();
    let mut temperatures = std::collections::HashMap::new();
    for id in candidates {
        let Some(plist) = run_tool("/usr/sbin/diskutil", &["info", "-plist", &format!("/dev/{id}")])
        else {
            continue;
        };
        let Some(json) = plist_to_json(&plist) else {
            continue;
        };
        if json.get("WholeDisk").and_then(|v| v.as_bool()) == Some(false) {
            continue;
        }
        if json.get("VirtualOrPhysical").and_then(|v| v.as_str()) == Some("Virtual") {
            continue;
        }
        let text = |key: &str| {
            json.get(key)
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_owned())
                .unwrap_or_default()
        };
        let bus = protocol_bus(&text("BusProtocol"));
        let model = {
            let media = text("MediaName");
            if media.is_empty() {
                let registry = text("IORegistryEntryName");
                if registry.is_empty() {
                    id.clone()
                } else {
                    registry
                }
            } else {
                media
            }
        };
        let size = ["Size", "TotalSize", "IOKitSize"]
            .iter()
            .find_map(|key| json.get(*key).and_then(|v| v.as_u64()))
            .unwrap_or(0);
        let ssd = json
            .get("SolidState")
            .and_then(|v| v.as_bool())
            .or((bus == "nvme").then_some(true));
        // Prefer the media UUID when diskutil reports one (the stable
        // per-media identity, like the Windows serial); a whole-disk
        // info plist carries neither on this machine, so the BSD name
        // is the fallback and the counter lookup keys on it either way.
        let history_id = json
            .get("Media UUID")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|uuid| !uuid.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| id.clone());
        let index = whole_disk_index(&id).unwrap_or(0);
        if let Some(celsius) = macos_smart_temperature_c(&json) {
            temperatures.insert(index, celsius);
        }
        out.push(Arc::new(DiskInfo {
            index,
            history_id,
            model,
            size,
            bus,
            ssd,
            smart_failed: macos_smart_failed(json.get("SMARTStatus").and_then(|v| v.as_str())),
            removable: json
                .get("RemovableMedia")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            volumes: volumes_by_disk.get(&id).cloned().unwrap_or_default(),
        }));
    }
    (out, temperatures)
}

/// The drive's SMART verdict as diskutil words it: `"Verified"` is not
/// failing, `"Failing"` predicts failure; anything else (unsupported,
/// absent) is unknown.
#[cfg(any(target_os = "macos", test))]
fn macos_smart_failed(status: Option<&str>) -> Option<bool> {
    match status {
        Some("Verified") => Some(false),
        Some("Failing") => Some(true),
        _ => None,
    }
}

/// Composite temperature °C from the NVMe SMART/Health log diskutil
/// nests under `SMARTDeviceSpecificKeysMayVaryNotGuaranteed`: its
/// `TEMPERATURE` field is in kelvin. An absent key, a non-number, or a
/// value outside a plausible range stays unknown.
#[cfg(any(target_os = "macos", test))]
fn macos_smart_temperature_c(info: &serde_json::Value) -> Option<f32> {
    let kelvin = info
        .get("SMARTDeviceSpecificKeysMayVaryNotGuaranteed")?
        .get("TEMPERATURE")?
        .as_u64()? as f32;
    let celsius = kelvin - 273.15;
    (celsius > 0.0 && celsius < 120.0).then_some(celsius)
}

/// `disk0` -> `Some(0)`; partitions (`disk0s1`) and other names -> `None`.
#[cfg(any(target_os = "macos", test))]
fn whole_disk_index(id: &str) -> Option<u32> {
    let digits = id.strip_prefix("disk")?;
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}

/// Maps a diskutil `BusProtocol` string onto the model's bus names.
/// ponytail: "Apple Fabric" is the internal Apple SSD transport, which
/// carries NVMe storage; mapping it to `nvme` is an inference from the
/// platform, the only mapping here that is not a literal name match.
#[cfg(any(target_os = "macos", test))]
fn protocol_bus(protocol: &str) -> &'static str {
    let p = protocol.to_ascii_lowercase();
    if p.contains("nvme") || p.contains("pci") || p.contains("apple fabric") {
        "nvme"
    } else if p.contains("usb") {
        "usb"
    } else if p.contains("sata") {
        "sata"
    } else if p.contains("scsi") {
        "scsi"
    } else if p.contains("ata") {
        "ata"
    } else if p.contains("secure digital") || p == "sd" {
        "sd"
    } else if p.contains("mmc") {
        "mmc"
    } else {
        "other"
    }
}

#[cfg(test)]
mod macos_tests {
    use super::{
        MacDiskCounters, macos_active_response, macos_smart_failed, macos_smart_temperature_c,
        macos_volumes_by_disk, macos_whole_disk_of, protocol_bus, whole_disk_index,
    };

    #[test]
    fn whole_disk_identifiers_parse_and_partitions_do_not() {
        assert_eq!(whole_disk_index("disk0"), Some(0));
        assert_eq!(whole_disk_index("disk12"), Some(12));
        assert_eq!(whole_disk_index("disk0s1"), None);
        assert_eq!(whole_disk_index("disk"), None);
        assert_eq!(whole_disk_index(""), None);
    }

    #[test]
    fn mount_points_map_to_their_whole_disk() {
        assert_eq!(macos_whole_disk_of("disk0s2"), "disk0");
        assert_eq!(macos_whole_disk_of("disk3s3s1"), "disk3");
        assert_eq!(macos_whole_disk_of("disk12"), "disk12");
        let list = serde_json::json!({
            "AllDisksAndPartitions": [
                {"DeviceIdentifier": "disk0", "Partitions": [
                    {"DeviceIdentifier": "disk0s1", "MountPoint": "/boot"},
                    {"DeviceIdentifier": "disk0s2"}
                ]},
                {"DeviceIdentifier": "disk3",
                 "APFSPhysicalStores": [{"DeviceIdentifier": "disk0s2"}],
                 "APFSVolumes": [
                    {"DeviceIdentifier": "disk3s1", "MountPoint": "/System/Volumes/Data"},
                    {"DeviceIdentifier": "disk3s2", "MountedSnapshots": [
                        {"SnapshotMountPoint": "/"}]}
                 ]}
            ]
        });
        let volumes = macos_volumes_by_disk(&list);
        assert_eq!(
            volumes.get("disk0").cloned(),
            Some(vec![
                "/boot".to_owned(),
                "/System/Volumes/Data".to_owned(),
                "/".to_owned()
            ])
        );
        assert!(!volumes.contains_key("disk3"));
    }

    #[test]
    fn bus_protocols_map_onto_model_names() {
        assert_eq!(protocol_bus("USB"), "usb");
        assert_eq!(protocol_bus("PCI-Express"), "nvme");
        assert_eq!(protocol_bus("Apple Fabric"), "nvme");
        assert_eq!(protocol_bus("SATA"), "sata");
        assert_eq!(protocol_bus(""), "other");
        assert_eq!(protocol_bus("Thunderbolt"), "other");
    }

    #[test]
    fn smart_status_words_map_to_the_failure_verdict() {
        assert_eq!(macos_smart_failed(Some("Verified")), Some(false));
        assert_eq!(macos_smart_failed(Some("Failing")), Some(true));
        assert_eq!(macos_smart_failed(Some("Not Supported")), None);
        assert_eq!(macos_smart_failed(None), None);
    }

    #[test]
    fn total_time_deltas_give_activity_and_latency_in_nanoseconds() {
        let prev = MacDiskCounters {
            read: 0,
            write: 0,
            read_ops: Some(100),
            write_ops: Some(100),
            read_total: Some(1_000_000_000),
            write_total: Some(1_000_000_000),
        };
        // 0.25 s of total time in 1 s, over 100 operations: 25% active,
        // 2.5 ms per operation.
        let now = MacDiskCounters {
            read_total: Some(1_250_000_000),
            write_ops: Some(200),
            ..MacDiskCounters { read_total: prev.read_total, ..prev }
        };
        let (active, response) = macos_active_response(&prev, &now, 1.0);
        assert_eq!(active, Some(25.0));
        assert_eq!(response, Some(2.5));

        // Queued operations overlap: the summed total time passes the
        // wall time and the percentage clamps at 100.
        let saturated = MacDiskCounters {
            read_total: Some(3_000_000_000),
            write_total: Some(3_000_000_000),
            ..prev
        };
        let (active, _) = macos_active_response(&prev, &saturated, 1.0);
        assert_eq!(active, Some(100.0));

        // No operations: a 0 ms response with a 0% activity.
        let (active, response) = macos_active_response(&prev, &prev, 1.0);
        assert_eq!(active, Some(0.0));
        assert_eq!(response, Some(0.0));

        // A counter that went backwards (reset) is unknown, and a
        // missing operation counter keeps activity but not latency.
        let reset = MacDiskCounters {
            read_total: Some(0),
            ..now
        };
        assert_eq!(macos_active_response(&prev, &reset, 1.0), (None, None));
        let no_ops = MacDiskCounters {
            read_ops: None,
            write_ops: None,
            ..now
        };
        assert_eq!(
            macos_active_response(&prev, &no_ops, 1.0),
            (Some(25.0), None)
        );
        assert_eq!(macos_active_response(&prev, &now, 0.0), (None, None));
    }

    #[test]
    fn smart_log_temperature_converts_from_kelvin() {
        let info = serde_json::json!({
            "SMARTStatus": "Verified",
            "SMARTDeviceSpecificKeysMayVaryNotGuaranteed": {"TEMPERATURE": 319}
        });
        let celsius = macos_smart_temperature_c(&info).unwrap();
        assert!((celsius - 45.85).abs() < 0.01, "{celsius}");
        // No nested log, a zero (unavailable) reading, or a non-number
        // stays unknown rather than becoming a guessed temperature.
        assert_eq!(macos_smart_temperature_c(&serde_json::json!({})), None);
        let zero = serde_json::json!({
            "SMARTDeviceSpecificKeysMayVaryNotGuaranteed": {"TEMPERATURE": 0}
        });
        assert_eq!(macos_smart_temperature_c(&zero), None);
        let text = serde_json::json!({
            "SMARTDeviceSpecificKeysMayVaryNotGuaranteed": {"TEMPERATURE": "319"}
        });
        assert_eq!(macos_smart_temperature_c(&text), None);
    }
}
