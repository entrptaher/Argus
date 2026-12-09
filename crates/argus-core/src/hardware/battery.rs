//! Batteries through the battery class driver (the IOCTLs behind
//! `powercfg /batteryreport`): charge, power draw, voltage, wear and cycles.
//! Standard users may open battery devices for reading; no WMI involved.

use std::sync::Arc;
#[cfg(windows)]
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
#[cfg(windows)]
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces,
    SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
#[cfg(windows)]
use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
#[cfg(windows)]
use windows::Win32::System::IO::DeviceIoControl;
#[cfg(windows)]
use windows::Win32::System::Power::{
    BATTERY_CAPACITY_RELATIVE, BATTERY_CHARGING, BATTERY_CRITICAL, BATTERY_DISCHARGING,
    BATTERY_INFORMATION, BATTERY_MANUFACTURE_DATE, BATTERY_POWER_ON_LINE,
    BATTERY_QUERY_INFORMATION, BATTERY_QUERY_INFORMATION_LEVEL, BATTERY_STATUS,
    BATTERY_UNKNOWN_CAPACITY, BATTERY_UNKNOWN_RATE, BATTERY_UNKNOWN_VOLTAGE, BATTERY_WAIT_STATUS,
    BatteryDeviceName, BatteryInformation, BatteryManufactureDate, BatteryManufactureName,
    BatterySerialNumber, BatteryTemperature, GUID_DEVICE_BATTERY, GetSystemPowerStatus,
    IOCTL_BATTERY_QUERY_INFORMATION, IOCTL_BATTERY_QUERY_STATUS, IOCTL_BATTERY_QUERY_TAG,
    SYSTEM_POWER_STATUS,
};
#[cfg(windows)]
use windows::core::PCWSTR;

#[cfg(windows)]
use crate::util::{AlignedBuf, OwnedHandle};

/// Capacity and identity change rarely (full charge capacity drifts with wear).
#[cfg(windows)]
const INFO_EVERY: Duration = Duration::from_secs(60);
/// Batteries come and go only on docks and some tablets.
#[cfg(windows)]
const RESCAN_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BatteryInfo {
    pub id: String,
    pub name: String,
    pub manufacturer: String,
    pub serial: String,
    /// Four-letter code, e.g. `LION`, `LiP`, `PbAc`.
    pub chemistry: String,
    /// mWh. None when the battery reports relative units only.
    pub designed_capacity: Option<u32>,
    pub full_capacity: Option<u32>,
    pub cycle_count: Option<u32>,
    /// `YYYY-MM-DD`.
    pub manufactured: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatteryStats {
    pub info: Arc<BatteryInfo>,
    /// 0–100.
    pub percent: f32,
    /// mWh remaining.
    pub capacity: Option<u32>,
    /// mW into the battery (negative while discharging).
    pub rate: Option<i32>,
    /// mV.
    pub voltage: Option<u32>,
    /// `charging` | `discharging` | `full` | `idle` (plugged in, not charging).
    pub state: &'static str,
    pub plugged_in: bool,
    pub critical: bool,
    /// Seconds until empty, as Windows estimates it (only while discharging).
    pub remaining: Option<u32>,
    /// °C, if the battery reports it.
    pub temperature: Option<f32>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct BatteryStatsWire {
    info: Arc<BatteryInfo>,
    percent: f32,
    capacity: Option<u32>,
    rate: Option<i32>,
    voltage: Option<u32>,
    state: String,
    plugged_in: bool,
    critical: bool,
    remaining: Option<u32>,
    temperature: Option<f32>,
}

impl<'de> serde::Deserialize<'de> for BatteryStats {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = <BatteryStatsWire as serde::Deserialize>::deserialize(deserializer)?;
        Ok(Self {
            info: w.info,
            percent: w.percent,
            capacity: w.capacity,
            rate: w.rate,
            voltage: w.voltage,
            state: if w.state.is_empty() {
                ""
            } else {
                crate::serde_intern::intern(&w.state, crate::serde_intern::BATTERY_STATES)
            },
            plugged_in: w.plugged_in,
            critical: w.critical,
            remaining: w.remaining,
            temperature: w.temperature,
        })
    }
}

#[cfg(windows)]
struct Battery {
    handle: OwnedHandle,
    tag: u32,
    info: Arc<BatteryInfo>,
    relative: bool,
    info_at: Instant,
    has_temperature: bool,
}

#[cfg(windows)]
pub(crate) struct BatteryTracker {
    batteries: Vec<Battery>,
    scanned_at: Instant,
}

#[cfg(windows)]
impl BatteryTracker {
    pub fn new() -> Self {
        let mut t = Self {
            batteries: Vec::new(),
            scanned_at: Instant::now(),
        };
        t.rescan();
        t
    }

    fn rescan(&mut self) {
        self.batteries = device_paths()
            .into_iter()
            .enumerate()
            .filter_map(|(i, path)| open(i, &path))
            .collect();
        self.scanned_at = Instant::now();
    }

    pub fn sample(&mut self) -> Vec<BatteryStats> {
        if self.scanned_at.elapsed() > RESCAN_EVERY {
            self.rescan();
        }
        let mut power = SYSTEM_POWER_STATUS::default();
        let system = unsafe { GetSystemPowerStatus(&mut power) }.is_ok();
        let mut out = Vec::with_capacity(self.batteries.len());
        for b in &mut self.batteries {
            if b.info_at.elapsed() > INFO_EVERY
                && let Some((info, relative)) = describe(&b.handle, b.tag, &b.info.id)
            {
                b.info = Arc::new(info);
                b.relative = relative;
                b.info_at = Instant::now();
            }
            let Some(status) = status(&b.handle, b.tag) else {
                continue;
            };
            let known = |v: u32| (v != BATTERY_UNKNOWN_CAPACITY).then_some(v);
            let capacity = known(status.Capacity);
            let percent = match (b.relative, capacity, b.info.full_capacity) {
                (true, Some(c), _) => c as f32,
                (false, Some(c), Some(full)) if full > 0 => c as f32 / full as f32 * 100.0,
                _ => continue,
            }
            .clamp(0.0, 100.0);
            let state = status.PowerState;
            let plugged_in = state & BATTERY_POWER_ON_LINE != 0;
            let temperature = if b.has_temperature {
                let t = query_u32(&b.handle, b.tag, BatteryTemperature);
                b.has_temperature = t.is_some();
                // Tenths of a kelvin.
                t.map(|t| t as f32 / 10.0 - 273.15)
                    .filter(|c| *c > 0.0 && *c < 100.0)
            } else {
                None
            };
            out.push(BatteryStats {
                info: b.info.clone(),
                percent,
                capacity: capacity.filter(|_| !b.relative),
                rate: (status.Rate != BATTERY_UNKNOWN_RATE as i32 && !b.relative)
                    .then_some(status.Rate),
                voltage: (status.Voltage != BATTERY_UNKNOWN_VOLTAGE && status.Voltage > 0)
                    .then_some(status.Voltage),
                state: if state & BATTERY_CHARGING != 0 {
                    "charging"
                } else if state & BATTERY_DISCHARGING != 0 {
                    "discharging"
                } else if plugged_in && percent >= 99.5 {
                    "full"
                } else {
                    "idle"
                },
                plugged_in,
                critical: state & BATTERY_CRITICAL != 0,
                remaining: (system
                    && state & BATTERY_DISCHARGING != 0
                    && power.BatteryLifeTime != u32::MAX)
                    .then_some(power.BatteryLifeTime),
                temperature,
            });
        }
        out
    }
}

/// Device interface paths of every present battery.
#[cfg(windows)]
fn device_paths() -> Vec<Vec<u16>> {
    let mut paths = Vec::new();
    unsafe {
        let Ok(set) = SetupDiGetClassDevsW(
            Some(&GUID_DEVICE_BATTERY),
            PCWSTR::null(),
            None,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        ) else {
            return paths;
        };
        for index in 0..8 {
            let mut iface = SP_DEVICE_INTERFACE_DATA {
                cbSize: size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
                ..Default::default()
            };
            if SetupDiEnumDeviceInterfaces(set, None, &GUID_DEVICE_BATTERY, index, &mut iface)
                .is_err()
            {
                break;
            }
            let mut needed = 0u32;
            let _ = SetupDiGetDeviceInterfaceDetailW(set, &iface, None, 0, Some(&mut needed), None);
            if needed == 0 {
                continue;
            }
            let mut buf = AlignedBuf::with_capacity(needed as usize);
            let detail = buf.as_mut_ptr().cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
            (*detail).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
            if SetupDiGetDeviceInterfaceDetailW(set, &iface, Some(detail), needed, None, None)
                .is_ok()
            {
                // DevicePath is a NUL-terminated string running past the struct.
                let start = (*detail).DevicePath.as_ptr();
                let len = (0..).take_while(|&i| *start.add(i) != 0).count();
                let mut path = std::slice::from_raw_parts(start, len).to_vec();
                path.push(0);
                paths.push(path);
            }
        }
        let _ = SetupDiDestroyDeviceInfoList(set);
    }
    paths
}

#[cfg(windows)]
fn open(index: usize, path: &[u16]) -> Option<Battery> {
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path.as_ptr()),
            (GENERIC_READ | GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .ok()
    .map(OwnedHandle)?;
    let wait = 0u32;
    let mut tag = 0u32;
    ioctl(&handle, IOCTL_BATTERY_QUERY_TAG, &wait, &mut tag)?;
    if tag == 0 {
        return None; // slot without a battery
    }
    let (info, relative) = describe(&handle, tag, &index.to_string())?;
    Some(Battery {
        handle,
        tag,
        info: Arc::new(info),
        relative,
        info_at: Instant::now(),
        has_temperature: true,
    })
}

#[cfg(windows)]
mod ops {
    use super::*;

    pub(super) fn describe(
        handle: &OwnedHandle,
        tag: u32,
        id: &str,
    ) -> Option<(BatteryInfo, bool)> {
        let mut info = BATTERY_INFORMATION::default();
        ioctl(
            handle,
            IOCTL_BATTERY_QUERY_INFORMATION,
            &query(tag, BatteryInformation),
            &mut info,
        )?;
        let relative = info.Capabilities & BATTERY_CAPACITY_RELATIVE != 0;
        let mwh = |v: u32| (!relative && v != 0 && v != BATTERY_UNKNOWN_CAPACITY).then_some(v);
        let mut date = BATTERY_MANUFACTURE_DATE::default();
        let manufactured = ioctl(
            handle,
            IOCTL_BATTERY_QUERY_INFORMATION,
            &query(tag, BatteryManufactureDate),
            &mut date,
        )
        .filter(|_| date.Year > 1990 && (1..=12).contains(&date.Month))
        .map(|_| format!("{:04}-{:02}-{:02}", date.Year, date.Month, date.Day));
        Some((
            BatteryInfo {
                id: id.to_string(),
                name: query_string(handle, tag, BatteryDeviceName),
                manufacturer: query_string(handle, tag, BatteryManufactureName),
                serial: query_string(handle, tag, BatterySerialNumber),
                chemistry: String::from_utf8_lossy(&info.Chemistry)
                    .trim_matches(['\0', ' '])
                    .to_string(),
                designed_capacity: mwh(info.DesignedCapacity),
                full_capacity: mwh(info.FullChargedCapacity),
                cycle_count: (info.CycleCount > 0).then_some(info.CycleCount),
                manufactured,
            },
            relative,
        ))
    }

    pub(super) fn status(handle: &OwnedHandle, tag: u32) -> Option<BATTERY_STATUS> {
        // Timeout 0: report the current status instead of waiting for a change.
        let wait = BATTERY_WAIT_STATUS {
            BatteryTag: tag,
            ..Default::default()
        };
        let mut status = BATTERY_STATUS::default();
        ioctl(handle, IOCTL_BATTERY_QUERY_STATUS, &wait, &mut status)?;
        Some(status)
    }

    fn query(tag: u32, level: BATTERY_QUERY_INFORMATION_LEVEL) -> BATTERY_QUERY_INFORMATION {
        BATTERY_QUERY_INFORMATION {
            BatteryTag: tag,
            InformationLevel: level,
            AtRate: 0,
        }
    }

    pub(super) fn query_u32(
        handle: &OwnedHandle,
        tag: u32,
        level: BATTERY_QUERY_INFORMATION_LEVEL,
    ) -> Option<u32> {
        let mut v = 0u32;
        ioctl(
            handle,
            IOCTL_BATTERY_QUERY_INFORMATION,
            &query(tag, level),
            &mut v,
        )?;
        Some(v)
    }

    fn query_string(
        handle: &OwnedHandle,
        tag: u32,
        level: BATTERY_QUERY_INFORMATION_LEVEL,
    ) -> String {
        let mut buf = [0u16; 128];
        match ioctl(
            handle,
            IOCTL_BATTERY_QUERY_INFORMATION,
            &query(tag, level),
            &mut buf,
        ) {
            Some(bytes) => {
                let chars = &buf[..(bytes as usize / 2).min(buf.len())];
                let end = chars.iter().position(|&c| c == 0).unwrap_or(chars.len());
                String::from_utf16_lossy(&chars[..end]).trim().to_string()
            }
            None => String::new(),
        }
    }

    /// One fixed-size IOCTL; returns the bytes written.
    pub(super) fn ioctl<I, O>(
        handle: &OwnedHandle,
        code: u32,
        input: &I,
        output: &mut O,
    ) -> Option<u32> {
        let mut returned = 0u32;
        unsafe {
            DeviceIoControl(
                handle.0,
                code,
                Some((input as *const I).cast()),
                size_of::<I>() as u32,
                Some((output as *mut O).cast()),
                size_of::<O>() as u32,
                Some(&mut returned),
                None,
            )
        }
        .ok()
        .map(|_| returned)
    }
}

#[cfg(windows)]
use ops::{describe, ioctl, query_u32, status};

// ---------------------------------------------------------------------------
// macOS collection (user-space only).
//
// Percent and charging state come from `/usr/bin/pmset -g batt` text.
// None of the IOKit battery properties are read in v1.
// ponytail: tool-exec text parsing is the v1 fallback; the result is
// cached for 15 seconds so sampling does not spawn a process per tick.
// Ceiling: IOPS / IOKit SMCPowerSource if a helper is approved.
//
// Capacity (mWh), rate, voltage, temperature, cycle count, chemistry,
// and manufacture date have no pmset text source and stay None / empty.
// `critical` stays false: pmset reports no critical flag and a percent
// threshold would be an invented policy, not a reading.

#[cfg(target_os = "macos")]
const MACOS_BATTERY_REFRESH: std::time::Duration = std::time::Duration::from_secs(15);

#[cfg(target_os = "macos")]
pub(crate) struct BatteryTracker {
    cached: Vec<BatteryStats>,
    refreshed_at: Option<std::time::Instant>,
}

#[cfg(target_os = "macos")]
impl BatteryTracker {
    pub fn new() -> Self {
        Self {
            cached: Vec::new(),
            refreshed_at: None,
        }
    }

    pub fn sample(&mut self) -> Vec<BatteryStats> {
        if self
            .refreshed_at
            .is_none_or(|at| at.elapsed() >= MACOS_BATTERY_REFRESH)
        {
            self.cached = super::macos::run_tool_text("/usr/bin/pmset", &["-g", "batt"])
                .map(|text| parse_pmset_batt(&text))
                .unwrap_or_default();
            self.refreshed_at = Some(std::time::Instant::now());
        }
        self.cached.clone()
    }
}

/// Parses `pmset -g batt` output, for example:
/// `Now drawing from 'Battery Power'`
/// ` -InternalBattery-0 (id=1234567)	42%; discharging; 3:21 remaining present: true`
#[cfg(any(target_os = "macos", test))]
fn parse_pmset_batt(text: &str) -> Vec<BatteryStats> {
    let plugged_header = text.contains("'AC Power'");
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(pct_end) = line.find('%') else {
            continue;
        };
        let Some(percent) = line[..pct_end]
            .split_whitespace()
            .next_back()
            .and_then(|tok| tok.parse::<f32>().ok())
        else {
            continue;
        };
        let percent = percent.clamp(0.0, 100.0);
        let mut fields = line[pct_end..].split(';');
        let _ = fields.next(); // "%..." remainder of the percent field
        let state_word = fields.next().unwrap_or_default().trim().to_ascii_lowercase();
        let rest = fields.next().unwrap_or_default();
        let plugged = plugged_header
            || matches!(
                state_word.as_str(),
                "charging" | "charged" | "finishing charge"
            );
        let state: &'static str = if state_word == "charging" || state_word == "finishing charge"
        {
            "charging"
        } else if state_word == "discharging" {
            "discharging"
        } else if plugged && percent >= 99.5 {
            "full"
        } else {
            "idle"
        };
        // Seconds until empty, only while discharging (model semantics).
        let remaining = (state == "discharging")
            .then(|| {
                rest.split_whitespace().find_map(|tok| {
                    tok.split_once(':').and_then(|(h, m)| {
                        Some(
                            h.parse::<u32>()
                                .ok()?
                                .saturating_mul(3600)
                                .saturating_add(
                                    m.trim_end_matches(|c: char| !c.is_ascii_digit())
                                        .parse::<u32>()
                                        .ok()?
                                        .saturating_mul(60),
                                ),
                        )
                    })
                })
            })
            .flatten();
        let (name, id) = pmset_battery_identity(line);
        out.push(BatteryStats {
            info: Arc::new(BatteryInfo {
                id,
                name,
                ..Default::default()
            }),
            percent,
            state,
            plugged_in: plugged,
            remaining,
            ..Default::default()
        });
    }
    out
}

/// `-InternalBattery-0 (id=1234567)` -> (name `InternalBattery-0`, id `1234567`).
#[cfg(any(target_os = "macos", test))]
fn pmset_battery_identity(line: &str) -> (String, String) {
    let name = line
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_start_matches('-')
        .to_owned();
    let id = line
        .split("id=")
        .nth(1)
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| name.clone());
    (name, id)
}

#[cfg(test)]
mod macos_tests {
    use super::parse_pmset_batt;

    #[test]
    fn parses_charging_on_ac_power() {
        let text = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1234567)\t85%; charging; 2:34 remaining present: true\n";
        let stats = parse_pmset_batt(text);
        assert_eq!(stats.len(), 1);
        let b = &stats[0];
        assert_eq!(b.percent, 85.0);
        assert_eq!(b.state, "charging");
        assert!(b.plugged_in);
        assert_eq!(b.remaining, None);
        assert_eq!(b.info.id, "1234567");
        assert_eq!(b.info.name, "InternalBattery-0");
        assert_eq!(b.capacity, None);
        assert_eq!(b.rate, None);
    }

    #[test]
    fn parses_discharging_with_remaining_time() {
        let text = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=42)\t42%; discharging; 3:21 remaining present: true\n";
        let stats = parse_pmset_batt(text);
        assert_eq!(stats.len(), 1);
        let b = &stats[0];
        assert_eq!((b.percent, b.state, b.plugged_in), (42.0, "discharging", false));
        assert_eq!(b.remaining, Some(3 * 3600 + 21 * 60));
    }

    #[test]
    fn parses_charged_as_full_and_desktop_as_no_battery() {
        let charged = parse_pmset_batt(
            "Now drawing from 'AC Power'\n -InternalBattery-0 (id=7)\t100%; charged; 0:00 remaining present: true\n",
        );
        assert_eq!(charged[0].state, "full");
        assert_eq!(charged[0].remaining, None);
        assert!(parse_pmset_batt("Now drawing from 'AC Power'\n").is_empty());
        assert!(parse_pmset_batt("").is_empty());
    }
}
