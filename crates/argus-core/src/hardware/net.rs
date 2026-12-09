//! Network adapters: throughput from the interface table, addresses from
//! GetAdaptersAddresses.

use std::sync::Arc;
#[cfg(windows)]
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
#[cfg(windows)]
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetIfTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2, MIB_IF_TABLE2,
};
#[cfg(windows)]
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
#[cfg(windows)]
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

#[cfg(windows)]
use crate::util::{AlignedBuf, from_wide};

#[cfg(windows)]
const ADDRESS_REFRESH: Duration = Duration::from_secs(10);
#[cfg(windows)]
const IF_TYPE_ETHERNET: u32 = 6;
#[cfg(windows)]
const IF_TYPE_LOOPBACK: u32 = 24;
#[cfg(windows)]
const IF_TYPE_WIFI: u32 = 71;

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NicInfo {
    /// Interface LUID, as a string.
    pub id: String,
    #[serde(skip)]
    pub(crate) history_guid: String,
    /// User-visible connection name, e.g. `以太网`, `WLAN`.
    pub name: String,
    /// Adapter model, e.g. `Intel(R) Wi-Fi 6E AX211`.
    pub description: String,
    /// `ethernet` | `wifi` | `virtual` | `other`
    pub kind: &'static str,
    /// Link speed in bits per second.
    pub link_speed: u64,
    pub mac: Option<String>,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct NicInfoWire {
    id: String,
    name: String,
    description: String,
    kind: String,
    link_speed: u64,
    mac: Option<String>,
    ipv4: Vec<String>,
    ipv6: Vec<String>,
}

impl<'de> serde::Deserialize<'de> for NicInfo {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = <NicInfoWire as serde::Deserialize>::deserialize(deserializer)?;
        Ok(Self {
            id: w.id,
            history_guid: String::new(),
            name: w.name,
            description: w.description,
            kind: if w.kind.is_empty() {
                ""
            } else {
                crate::serde_intern::intern(&w.kind, crate::serde_intern::NIC_KINDS)
            },
            link_speed: w.link_speed,
            mac: w.mac,
            ipv4: w.ipv4,
            ipv6: w.ipv6,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NicStats {
    pub info: Arc<NicInfo>,
    /// Bytes per second.
    #[serde(deserialize_with = "crate::serde_intern::flex_u64")]
    pub rx: u64,
    #[serde(deserialize_with = "crate::serde_intern::flex_u64")]
    pub tx: u64,
}

#[cfg(windows)]
pub(crate) struct NicTracker {
    prev: HashMap<u64, (u64, u64)>,
    infos: HashMap<u64, Arc<NicInfo>>,
    addresses: HashMap<u64, (Vec<String>, Vec<String>)>,
    addresses_at: Option<Instant>,
    last: Option<Instant>,
}

#[cfg(windows)]
impl NicTracker {
    pub fn new() -> Self {
        Self {
            prev: HashMap::new(),
            infos: HashMap::new(),
            addresses: HashMap::new(),
            addresses_at: None,
            last: None,
        }
    }

    pub fn sample(&mut self) -> Vec<NicStats> {
        let now = Instant::now();
        let secs = self.last.map(|t| now.duration_since(t).as_secs_f64());
        self.last = Some(now);

        if self
            .addresses_at
            .is_none_or(|t| t.elapsed() > ADDRESS_REFRESH)
        {
            self.addresses = adapter_addresses();
            self.addresses_at = Some(now);
            self.infos.clear(); // rebuilt below with fresh addresses
        }

        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if unsafe { GetIfTable2(&mut table) }.is_err() || table.is_null() {
            return Vec::new();
        }
        let rows = unsafe {
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
        };

        let mut out = Vec::new();
        let mut next_prev = HashMap::new();
        for row in rows {
            if !wanted(row) {
                continue;
            }
            let luid = unsafe { row.InterfaceLuid.Value };
            let info = self
                .infos
                .entry(luid)
                .or_insert_with(|| Arc::new(describe(row, self.addresses.get(&luid))))
                .clone();
            let (rx, tx) = match (self.prev.get(&luid), secs) {
                (Some(&(pin, pout)), Some(s)) if s > 0.0 => (
                    (row.InOctets.saturating_sub(pin) as f64 / s) as u64,
                    (row.OutOctets.saturating_sub(pout) as f64 / s) as u64,
                ),
                _ => (0, 0),
            };
            next_prev.insert(luid, (row.InOctets, row.OutOctets));
            out.push(NicStats { info, rx, tx });
        }
        unsafe { FreeMibTable(table.cast()) };
        self.prev = next_prev;

        // Physical adapters first, busiest-capable first.
        out.sort_by_key(|n| {
            (
                n.info.kind == "virtual",
                std::cmp::Reverse(n.info.link_speed),
            )
        });
        out
    }
}

#[cfg(windows)]
mod ops {
    use super::*;

    /// Connected, non-loopback interfaces, excluding the per-filter-driver
    /// duplicates Windows lists for every adapter.
    pub(super) fn wanted(row: &MIB_IF_ROW2) -> bool {
        let flags = row.InterfaceAndOperStatusFlags._bitfield;
        let hardware = flags & 0x01 != 0;
        let filter = flags & 0x02 != 0;
        if filter || row.Type == IF_TYPE_LOOPBACK || row.OperStatus != IfOperStatusUp {
            return false;
        }
        hardware || row.InOctets + row.OutOctets > 0
    }

    pub(super) fn describe(
        row: &MIB_IF_ROW2,
        addrs: Option<&(Vec<String>, Vec<String>)>,
    ) -> NicInfo {
        let hardware = row.InterfaceAndOperStatusFlags._bitfield & 0x01 != 0;
        let mac_len = (row.PhysicalAddressLength as usize).min(row.PhysicalAddress.len());
        let mac = (mac_len == 6).then(|| {
            row.PhysicalAddress[..6]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join("-")
        });
        let (ipv4, ipv6) = addrs.cloned().unwrap_or_default();
        NicInfo {
            id: unsafe { row.InterfaceLuid.Value }.to_string(),
            history_guid: format!("{:032x}", row.InterfaceGuid.to_u128()),
            name: from_wide(&row.Alias),
            description: from_wide(&row.Description),
            kind: match row.Type {
                _ if !hardware => "virtual",
                IF_TYPE_ETHERNET => "ethernet",
                IF_TYPE_WIFI => "wifi",
                _ => "other",
            },
            link_speed: row.ReceiveLinkSpeed.max(row.TransmitLinkSpeed),
            mac,
            ipv4,
            ipv6,
        }
    }

    /// Unicast addresses per interface LUID.
    pub(super) fn adapter_addresses() -> HashMap<u64, (Vec<String>, Vec<String>)> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        adapter_addresses_with_query(|buffer, size| unsafe {
            GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(buffer), size)
        })
    }

    pub(super) fn adapter_addresses_with_query(
        mut query: impl FnMut(*mut IP_ADAPTER_ADDRESSES_LH, &mut u32) -> u32,
    ) -> HashMap<u64, (Vec<String>, Vec<String>)> {
        let mut map = HashMap::new();
        let mut size = 16 * 1024u32;
        let mut buf = AlignedBuf::with_capacity(size as usize);
        let mut completed = false;
        for _ in 0..3 {
            let err = query(buf.as_mut_ptr().cast(), &mut size);
            match err {
                0 => {
                    completed = true;
                    break;
                }
                111 => buf.grow_to(size as usize), // ERROR_BUFFER_OVERFLOW
                _ => return map,
            }
        }
        // Failed calls do not provide a valid linked list, even after resizing.
        if !completed {
            crate::diagnostics::warn("network.addresses", crate::diagnostics::code(111));
            return map;
        }

        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = unsafe { &*cur };
            let (mut v4, mut v6) = (Vec::new(), Vec::new());
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                let ua = unsafe { &*u };
                let sa = ua.Address.lpSockaddr;
                let len = ua.Address.iSockaddrLength as usize;
                if !sa.is_null() && len >= 8 {
                    let bytes = unsafe { std::slice::from_raw_parts(sa as *const u8, len) };
                    let family = u16::from_le_bytes([bytes[0], bytes[1]]);
                    if family == AF_INET.0 && len >= 8 {
                        v4.push(Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]).to_string());
                    } else if family == AF_INET6.0 && len >= 24 {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&bytes[8..24]);
                        let ip = Ipv6Addr::from(octets);
                        // Link-local addresses are noise for most users; keep global ones.
                        if !ip.is_unicast_link_local() {
                            v6.push(ip.to_string());
                        }
                    }
                }
                u = ua.Next;
            }
            map.insert(unsafe { a.Luid.Value }, (v4, v6));
            cur = a.Next;
        }
        map
    }
}

#[cfg(all(test, windows))]
use ops::adapter_addresses_with_query;
#[cfg(windows)]
use ops::{adapter_addresses, describe, wanted};

#[cfg(all(test, windows))]
mod tests {
    use super::adapter_addresses_with_query;
    use windows::Win32::NetworkManagement::IpHelper::IP_ADAPTER_ADDRESSES_LH;

    #[test]
    fn exhausted_retries_never_consume_failed_output() {
        let mut calls = 0;
        let addresses = adapter_addresses_with_query(|buffer, size| {
            calls += 1;
            // The error-path contents are deliberately plausible, but invalid.
            unsafe {
                *buffer = IP_ADAPTER_ADDRESSES_LH::default();
                (*buffer).Luid.Value = 123;
            }
            *size *= 2;
            111
        });
        assert_eq!(calls, 3);
        assert!(addresses.is_empty());
    }

    #[test]
    fn successful_retry_uses_only_the_completed_response() {
        let mut calls = 0;
        let addresses = adapter_addresses_with_query(|buffer, size| {
            calls += 1;
            unsafe {
                *buffer = IP_ADAPTER_ADDRESSES_LH::default();
                (*buffer).Luid.Value = if calls == 1 { 123 } else { 456 };
            }
            if calls == 1 {
                *size *= 2;
                111
            } else {
                0
            }
        });
        assert_eq!(calls, 2);
        assert_eq!(addresses.len(), 1);
        assert!(addresses.contains_key(&456));
    }

    #[test]
    fn other_errors_discard_the_output_immediately() {
        let mut calls = 0;
        let addresses = adapter_addresses_with_query(|buffer, _| {
            calls += 1;
            unsafe {
                *buffer = IP_ADAPTER_ADDRESSES_LH::default();
                (*buffer).Luid.Value = 123;
            }
            5
        });
        assert_eq!(calls, 1);
        assert!(addresses.is_empty());
    }
}

// ---------------------------------------------------------------------------
// macOS collection (user-space only).
//
// Interface names, flags, and addresses come from `getifaddrs` (libc FFI).
// Adapter model has no getifaddrs source and stays empty. Throughput
// and link speed come from the `CTL_NET` / `PF_ROUTE` / `AF_LINK` /
// `NET_RT_IFLIST2` sysctl (`if_msghdr2` + `if_data64`, exposed by libc):
// 64-bit `ifi_ibytes` / `ifi_obytes` deltas become rx/tx bytes per
// second and `ifi_baudrate` becomes the link speed in bits per second,
// matching the Windows `NicTracker` semantics (first sample and a
// reset counter report 0, the model's only unknown for these fields).
// On this macOS the byte counters arrive zero-extended from 32-bit
// counters (verified against `netstat -ib`, whose totals match modulo
// 2^32), so they wrap at 4 GiB; a wrap interval saturates to 0 like
// a Windows reset instead of reporting a huge bogus rate.
// The interface name rides in the `sockaddr_dl` that follows each
// `RTM_IFINFO2` header (`ifm_addrs` `RTA_IFP`); `if_data64` itself has
// no name field. ponytail: the sockaddr walk trusts each `sa_len` and
// falls back to scanning the message tail for a plausible link
// sockaddr; the ceiling is a stricter per-address-family walk.
//
// Kind classification needs the hardware-port names that getifaddrs does
// not carry, so `/usr/sbin/networksetup -listallhardwareports` is run
// once at construction and cached.
// ponytail: tool-exec fallback for the device -> port mapping; the text
// format is stable but unversioned. Interfaces absent from that mapping
// are dropped when the mapping exists (tunnels and other virtual
// interfaces), and only `en*` devices are kept when it does not.

#[cfg(target_os = "macos")]
pub(crate) struct NicTracker {
    /// Device name (`en0`) to hardware port name (`Wi-Fi`, `Ethernet`).
    ports: std::collections::HashMap<String, String>,
    /// Previous cumulative (rx, tx) bytes per interface name.
    prev: std::collections::HashMap<String, (u64, u64)>,
    prev_at: Option<std::time::Instant>,
    /// `en*` names already seen unmapped, so the hardware-port map is
    /// rebuilt only when a genuinely new interface appears, not every
    /// sample while one stays unmapped.
    unmapped_seen: std::collections::HashSet<String>,
}

/// Cumulative counters from one `NET_RT_IFLIST2` read.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
struct MacIfCounters {
    rx: u64,
    tx: u64,
    baudrate: u64,
}

#[cfg(target_os = "macos")]
impl NicTracker {
    pub fn new() -> Self {
        let ports = super::macos::run_tool_text(
            "/usr/sbin/networksetup",
            &["-listallhardwareports"],
        )
        .map(|text| parse_hardware_ports(&text))
        .unwrap_or_default();
        Self {
            ports,
            prev: std::collections::HashMap::new(),
            prev_at: None,
            unmapped_seen: std::collections::HashSet::new(),
        }
    }

    pub fn sample(&mut self) -> Vec<NicStats> {
        let now = std::time::Instant::now();
        let secs = self
            .prev_at
            .map(|at| now.duration_since(at).as_secs_f64())
            .filter(|s| *s > 0.0);
        let counters = macos_if_counters();
        // A sampled `en*` interface the port map does not know (a new
        // adapter appeared since startup): rebuild the map once, and
        // only for names not seen unmapped before.
        if !self.ports.is_empty() {
            let unmapped: Vec<String> = counters
                .keys()
                .filter(|name| name.starts_with("en") && !self.ports.contains_key(*name))
                .cloned()
                .collect();
            if unmapped.iter().any(|name| !self.unmapped_seen.contains(name)) {
                if let Some(text) = super::macos::run_tool_text(
                    "/usr/sbin/networksetup",
                    &["-listallhardwareports"],
                ) {
                    self.ports = parse_hardware_ports(&text);
                }
            }
            self.unmapped_seen = unmapped.into_iter().collect();
        }
        let out = macos_interfaces(&self.ports, &counters, &self.prev, secs);
        // Keep baselines only for interfaces reported this sample, as
        // the Windows tracker rebuilds `prev` from its current rows.
        let mut next_prev: std::collections::HashMap<String, (u64, u64)> =
            std::collections::HashMap::new();
        for stats in &out {
            if let Some(c) = counters.get(stats.info.name.as_str()) {
                next_prev.insert(stats.info.name.clone(), (c.rx, c.tx));
            }
        }
        self.prev = next_prev;
        self.prev_at = Some(now);
        out
    }
}

/// Reads every interface's cumulative counters via
/// `sysctl({CTL_NET, PF_ROUTE, 0, AF_LINK, NET_RT_IFLIST2, 0})`.
/// Constants come from libc, which mirrors the SDK headers
/// (`AF_LINK` = 18, `NET_RT_IFLIST2` = 6); the sixth level (flags, 0)
/// is required on Darwin — the 5-element form returns `EINVAL`,
/// verified live on an M4 under macOS 27. A failed or truncated read
/// yields an empty map, so every rate falls back to the model's
/// unknown 0 instead of a fabricated reading.
#[cfg(target_os = "macos")]
fn macos_if_counters() -> std::collections::HashMap<String, MacIfCounters> {
    let mut out = std::collections::HashMap::new();
    let mut mib: [libc::c_int; 6] = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_LINK,
        libc::NET_RT_IFLIST2,
        0,
    ];
    let mut len: libc::size_t = 0;
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 {
        return out;
    }
    let mut buf = vec![0u8; len];
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return out;
    }
    buf.truncate(len);

    // `if_msghdr2` / `if_data64` are `repr(packed(4))` in libc, so the
    // counters are read with `read_unaligned` at `offset_of!` offsets
    // instead of by field reference.
    let header_size = std::mem::size_of::<libc::if_msghdr2>();
    let off_baudrate = std::mem::offset_of!(libc::if_msghdr2, ifm_data.ifi_baudrate);
    let off_ibytes = std::mem::offset_of!(libc::if_msghdr2, ifm_data.ifi_ibytes);
    let off_obytes = std::mem::offset_of!(libc::if_msghdr2, ifm_data.ifi_obytes);

    let mut offset = 0usize;
    while offset + header_size <= buf.len() {
        let msglen = u16::from_le_bytes([buf[offset], buf[offset + 1]]) as usize;
        if msglen == 0 || offset + msglen > buf.len() {
            break;
        }
        // Shorter messages (address announcements) are skipped by
        // length, not treated as the end of the buffer.
        if msglen >= header_size && buf[offset + 3] == libc::RTM_IFINFO2 as u8 {
            // SAFETY: `msglen >= header_size` and the message fits in
            // `buf`, so every offset below stays inside the buffer.
            let read_u64 = |extra: usize| unsafe {
                buf.as_ptr()
                    .add(offset + extra)
                    .cast::<u64>()
                    .read_unaligned()
            };
            if let Some(name) =
                macos_if_name(&buf, offset + header_size, offset + msglen)
            {
                out.insert(
                    name,
                    MacIfCounters {
                        rx: read_u64(off_ibytes),
                        tx: read_u64(off_obytes),
                        baudrate: read_u64(off_baudrate),
                    },
                );
            }
        }
        offset += msglen;
    }
    out
}

/// Interface name from the `sockaddr_dl` (`AF_LINK`) following an
/// `RTM_IFINFO2` header: `sa_len`, `sa_family`, `sdl_index` (2),
/// `sdl_type`, `sdl_nlen`, `sdl_alen`, `sdl_slen`, then `sdl_data`.
/// ponytail: walks by `sa_len` first; if that shape does not hold it
/// scans the message tail for a plausible link sockaddr (family,
/// length and a printable name must all agree) rather than failing
/// the whole read over one padding difference.
#[cfg(target_os = "macos")]
fn macos_if_name(buf: &[u8], mut pos: usize, end: usize) -> Option<String> {
    fn link_name(buf: &[u8], at: usize, end: usize) -> Option<String> {
        if at + 8 > end {
            return None;
        }
        let sa_len = buf[at] as usize;
        let nlen = buf[at + 5] as usize;
        if buf[at + 1] != libc::AF_LINK as u8
            || nlen == 0
            || nlen > 32
            || 8 + nlen > sa_len
            || at + 8 + nlen > end
        {
            return None;
        }
        let name = &buf[at + 8..at + 8 + nlen];
        if !name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-' || *b == b'.')
        {
            return None;
        }
        std::str::from_utf8(name).ok().map(str::to_owned)
    }
    if let Some(name) = link_name(buf, pos, end) {
        return Some(name);
    }
    while pos + 2 <= end {
        let sa_len = buf[pos] as usize;
        if sa_len < 2 || pos + sa_len > end {
            break;
        }
        if let Some(name) = link_name(buf, pos, end) {
            return Some(name);
        }
        pos += sa_len;
    }
    (pos..end.saturating_sub(8)).find_map(|at| link_name(buf, at, end))
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct MacIface {
    name: String,
    up: bool,
    mac: Option<String>,
    ipv4: Vec<String>,
    ipv6: Vec<String>,
}

#[cfg(target_os = "macos")]
fn macos_interfaces(
    ports: &std::collections::HashMap<String, String>,
    counters: &std::collections::HashMap<String, MacIfCounters>,
    prev: &std::collections::HashMap<String, (u64, u64)>,
    secs: Option<f64>,
) -> Vec<NicStats> {
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};

    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return Vec::new();
    }
    let mut ifaces: Vec<MacIface> = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: getifaddrs built this linked list; it stays valid until
        // freeifaddrs below, after the loop. Fields are only read.
        let entry = unsafe { &*cur };
        cur = entry.ifa_next;
        if entry.ifa_name.is_null() {
            continue;
        }
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }
            .to_string_lossy()
            .into_owned();
        if name.is_empty() || (entry.ifa_flags & libc::IFF_LOOPBACK as libc::c_uint) != 0 {
            continue;
        }
        let iface = match ifaces.iter_mut().find(|i| i.name == name) {
            Some(iface) => iface,
            None => {
                ifaces.push(MacIface {
                    name: name.clone(),
                    ..Default::default()
                });
                ifaces.last_mut().expect("just pushed")
            }
        };
        if entry.ifa_flags & libc::IFF_UP as libc::c_uint != 0 {
            iface.up = true;
        }
        if entry.ifa_addr.is_null() {
            continue;
        }
        let addr = entry.ifa_addr;
        // SAFETY: addr points at a sockaddr of the reported family with
        // sa_len bytes; each arm reads only that family's fields.
        unsafe {
            match (*addr).sa_family as libc::c_int {
                libc::AF_INET => {
                    let sin = addr.cast::<libc::sockaddr_in>();
                    // s_addr is stored in network byte order; to_ne_bytes
                    // reproduces the in-memory octet order on any host.
                    let worker = Ipv4Addr::from((*sin).sin_addr.s_addr.to_ne_bytes());
                    iface.ipv4.push(worker.to_string());
                }
                libc::AF_INET6 => {
                    let sin6 = addr.cast::<libc::sockaddr_in6>();
                    let ip = Ipv6Addr::from((*sin6).sin6_addr.s6_addr);
                    // Link-local addresses are noise here, as on Windows.
                    if !ip.is_unicast_link_local() {
                        iface.ipv6.push(ip.to_string());
                    }
                }
                libc::AF_LINK => {
                    let dl = addr.cast::<libc::sockaddr_dl>();
                    let (nlen, alen) = ((*dl).sdl_nlen as usize, (*dl).sdl_alen as usize);
                    if alen == 6 {
                        // libc's sdl_data array is shorter than the kernel
                        // allocation; read the MAC through the raw offset
                        // of sdl_data + nlen, exactly LLADDR() in C.
                        let start = std::ptr::addr_of!((*dl).sdl_data)
                            .cast::<u8>()
                            .add(nlen);
                        let bytes = std::slice::from_raw_parts(start, alen);
                        iface.mac = Some(
                            bytes
                                .iter()
                                .map(|b| format!("{b:02X}"))
                                .collect::<Vec<_>>()
                                .join("-"),
                        );
                    }
                }
                _ => {}
            }
        }
    }
    unsafe { libc::freeifaddrs(head) };

    let mut out: Vec<NicStats> = Vec::new();
    for iface in ifaces {
        let known = ports.get(&iface.name);
        let wanted = match known {
            Some(_) => true,
            None => ports.is_empty() && iface.name.starts_with("en"),
        };
        if !wanted
            || !iface.up
            || (iface.mac.is_none() && iface.ipv4.is_empty() && iface.ipv6.is_empty())
        {
            continue;
        }
        let kind = match known {
            Some(port) => macos_kind(port, &iface.name),
            None if iface.name.starts_with("bridge") || iface.name.starts_with("vmnet") => {
                "virtual"
            }
            None => "other",
        };
        // Bytes per second from the cumulative counters, as on
        // Windows: no previous reading, no interval, or a counter
        // that went backwards (saturating subtraction) reports 0.
        let (rx, tx) = match (
            counters.get(iface.name.as_str()),
            prev.get(iface.name.as_str()),
            secs,
        ) {
            (Some(c), Some(&(pin, pout)), Some(s)) => (
                (c.rx.saturating_sub(pin) as f64 / s) as u64,
                (c.tx.saturating_sub(pout) as f64 / s) as u64,
            ),
            _ => (0, 0),
        };
        out.push(NicStats {
            info: Arc::new(NicInfo {
                id: iface.name.clone(),
                // The history catalog interpolates this id into channel
                // keys (`nic.<id>.receive`), so the interface name
                // itself is the stable per-interface identity here.
                history_guid: iface.name.clone(),
                name: iface.name.clone(),
                description: known.cloned().unwrap_or_default(),
                kind,
                // `ifi_baudrate` is linespeed in bits per second, the
                // model's unit; 0 when the sysctl gave no counter row
                // (unknown, as on a Windows row with no reported speed).
                link_speed: counters
                    .get(iface.name.as_str())
                    .map_or(0, |c| c.baudrate),
                mac: iface.mac,
                ipv4: iface.ipv4,
                ipv6: iface.ipv6,
            }),
            rx,
            tx,
        });
    }
    out.sort_by_key(|n| n.info.kind == "virtual");
    out
}

/// Parses `networksetup -listallhardwareports` blocks into device -> port.
#[cfg(any(target_os = "macos", test))]
fn parse_hardware_ports(text: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let mut port: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Hardware Port:") {
            port = Some(rest.trim().to_owned());
        } else if let Some(rest) = line.strip_prefix("Device:")
            && let Some(port_name) = port.take()
        {
            map.insert(rest.trim().to_owned(), port_name);
        }
    }
    map
}

/// Classifies an interface from its hardware-port name.
/// ponytail: name heuristics (Wi-Fi / Ethernet / Thunderbolt Bridge) are
/// the v1 mapping; there is no user-space interface-type FFI used here.
#[cfg(any(target_os = "macos", test))]
fn macos_kind(port_name: &str, device: &str) -> &'static str {
    if port_name.contains("Wi-Fi") {
        "wifi"
    } else if port_name.contains("Ethernet") {
        "ethernet"
    } else if device.starts_with("bridge") || port_name.to_ascii_lowercase().contains("bridge") {
        "virtual"
    } else {
        "other"
    }
}

#[cfg(test)]
mod macos_tests {
    use super::{macos_kind, parse_hardware_ports};

    #[test]
    fn hardware_ports_map_devices_to_port_names() {
        let text = "Hardware Port: Ethernet\nDevice: en0\nEthernet Address: 00:00:00:00:00:00\n\nHardware Port: Wi-Fi\nDevice: en1\nEthernet Address: 00:00:00:00:00:01\n\nVLAN Configurations\n===================\n";
        let map = parse_hardware_ports(text);
        assert_eq!(map.get("en0").map(String::as_str), Some("Ethernet"));
        assert_eq!(map.get("en1").map(String::as_str), Some("Wi-Fi"));
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn port_names_classify_interface_kinds() {
        assert_eq!(macos_kind("Wi-Fi", "en1"), "wifi");
        assert_eq!(macos_kind("Ethernet", "en0"), "ethernet");
        assert_eq!(macos_kind("Ethernet Adapter (en5)", "en5"), "ethernet");
        assert_eq!(macos_kind("Thunderbolt Bridge", "bridge0"), "virtual");
        assert_eq!(macos_kind("Thunderbolt 1", "en2"), "other");
    }
}
