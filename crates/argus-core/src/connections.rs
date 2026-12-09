//! TCP and UDP endpoints with their owning process (what `netstat -ano` shows).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    /// `tcp` | `udp`
    pub protocol: &'static str,
    pub ipv6: bool,
    pub local_address: String,
    pub local_port: u16,
    /// None for listening TCP sockets and for UDP.
    pub remote_address: Option<String>,
    pub remote_port: Option<u16>,
    /// TCP only: `listen` | `established` | `synSent` | `synReceived` | `finWait1` |
    /// `finWait2` | `closeWait` | `closing` | `lastAck` | `timeWait` | `closed`
    pub state: Option<&'static str>,
    pub pid: u32,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ConnectionWire {
    protocol: String,
    ipv6: bool,
    local_address: String,
    local_port: u16,
    remote_address: Option<String>,
    remote_port: Option<u16>,
    state: Option<String>,
    pid: u32,
}

impl<'de> serde::Deserialize<'de> for Connection {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = <ConnectionWire as serde::Deserialize>::deserialize(deserializer)?;
        Ok(Self {
            protocol: if w.protocol.is_empty() {
                ""
            } else {
                crate::serde_intern::intern(&w.protocol, crate::serde_intern::CONNECTION_PROTOCOLS)
            },
            ipv6: w.ipv6,
            local_address: w.local_address,
            local_port: w.local_port,
            remote_address: w.remote_address,
            remote_port: w.remote_port,
            state: w
                .state
                .map(|s| crate::serde_intern::intern(&s, crate::serde_intern::CONNECTION_STATES)),
            pid: w.pid,
        })
    }
}

#[cfg(windows)]
mod native {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_DELETE_TCB, MIB_TCP6ROW_OWNER_PID,
        MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDPROW_OWNER_PID, SetTcpEntry, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    use super::Connection;
    use crate::actions::ActionError;
    use crate::util::AlignedBuf;

    pub fn list() -> Vec<Connection> {
        let mut out = Vec::new();
        tcp4(&mut out);
        tcp6(&mut out);
        udp4(&mut out);
        udp6(&mut out);
        out
    }

    /// Ports are stored in network byte order in the low 16 bits.
    fn port(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    fn table(fill: impl Fn(Option<*mut core::ffi::c_void>, &mut u32) -> u32) -> Option<AlignedBuf> {
        let mut size = 0u32;
        let mut buf = AlignedBuf::with_capacity(64 * 1024);
        for _ in 0..4 {
            size = size.max(buf.len() as u32);
            match fill(Some(buf.as_mut_ptr()), &mut size) {
                r if r == NO_ERROR.0 => return Some(buf),
                r if r == ERROR_INSUFFICIENT_BUFFER.0 => buf.grow_to(size as usize + 4096),
                _ => return None,
            }
        }
        None
    }

    /// Rows of a `MIB_*TABLE_OWNER_PID`: a u32 count followed by the rows.
    fn rows<T>(buf: &AlignedBuf) -> &[T] {
        let count = unsafe { *(buf.as_ptr() as *const u32) } as usize;
        // Rows start at the first offset aligned for T after the count.
        let offset = std::mem::align_of::<T>().max(4);
        let max = (buf.len() - offset) / std::mem::size_of::<T>();
        unsafe { std::slice::from_raw_parts(buf.as_ptr().add(offset) as *const T, count.min(max)) }
    }

    fn tcp_state(state: u32) -> &'static str {
        match state {
            1 => "closed",
            2 => "listen",
            3 => "synSent",
            4 => "synReceived",
            5 => "established",
            6 => "finWait1",
            7 => "finWait2",
            8 => "closeWait",
            9 => "closing",
            10 => "lastAck",
            11 => "timeWait",
            _ => "closed",
        }
    }

    fn tcp4(out: &mut Vec<Connection>) {
        let Some(buf) = table(|p, size| unsafe {
            GetExtendedTcpTable(p, size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
        }) else {
            return;
        };
        for r in rows::<MIB_TCPROW_OWNER_PID>(&buf) {
            let listening = r.dwState == 2;
            out.push(Connection {
                protocol: "tcp",
                ipv6: false,
                local_address: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).to_string(),
                local_port: port(r.dwLocalPort),
                remote_address: (!listening)
                    .then(|| Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()).to_string()),
                remote_port: (!listening).then(|| port(r.dwRemotePort)),
                state: Some(tcp_state(r.dwState)),
                pid: r.dwOwningPid,
            });
        }
    }

    fn tcp6(out: &mut Vec<Connection>) {
        let Some(buf) = table(|p, size| unsafe {
            GetExtendedTcpTable(
                p,
                size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        }) else {
            return;
        };
        for r in rows::<MIB_TCP6ROW_OWNER_PID>(&buf) {
            let listening = r.dwState == 2;
            out.push(Connection {
                protocol: "tcp",
                ipv6: true,
                local_address: Ipv6Addr::from(r.ucLocalAddr).to_string(),
                local_port: port(r.dwLocalPort),
                remote_address: (!listening).then(|| Ipv6Addr::from(r.ucRemoteAddr).to_string()),
                remote_port: (!listening).then(|| port(r.dwRemotePort)),
                state: Some(tcp_state(r.dwState)),
                pid: r.dwOwningPid,
            });
        }
    }

    fn udp4(out: &mut Vec<Connection>) {
        let Some(buf) = table(|p, size| unsafe {
            GetExtendedUdpTable(p, size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
        }) else {
            return;
        };
        for r in rows::<MIB_UDPROW_OWNER_PID>(&buf) {
            out.push(Connection {
                protocol: "udp",
                ipv6: false,
                local_address: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).to_string(),
                local_port: port(r.dwLocalPort),
                remote_address: None,
                remote_port: None,
                state: None,
                pid: r.dwOwningPid,
            });
        }
    }

    fn udp6(out: &mut Vec<Connection>) {
        let Some(buf) = table(|p, size| unsafe {
            GetExtendedUdpTable(p, size, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
        }) else {
            return;
        };
        for r in rows::<MIB_UDP6ROW_OWNER_PID>(&buf) {
            out.push(Connection {
                protocol: "udp",
                ipv6: true,
                local_address: Ipv6Addr::from(r.ucLocalAddr).to_string(),
                local_port: port(r.dwLocalPort),
                remote_address: None,
                remote_port: None,
                state: None,
                pid: r.dwOwningPid,
            });
        }
    }

    /// Resets an IPv4 TCP connection (needs administrator rights; Windows offers
    /// no equivalent for IPv6).
    pub fn close_tcp(
        local: &str,
        local_port: u16,
        remote: &str,
        remote_port: u16,
    ) -> Result<(), ActionError> {
        let parse = |s: &str| s.parse::<Ipv4Addr>().map_err(|_| ActionError::Ipv4Only);
        let row = MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 {
                State: MIB_TCP_STATE_DELETE_TCB,
            },
            dwLocalAddr: u32::from_ne_bytes(parse(local)?.octets()),
            dwLocalPort: local_port.to_be() as u32,
            dwRemoteAddr: u32::from_ne_bytes(parse(remote)?.octets()),
            dwRemotePort: remote_port.to_be() as u32,
        };
        match unsafe { SetTcpEntry(&row) } {
            0 => Ok(()),
            // 317 is what SetTcpEntry returns without elevation.
            5 | 317 => Err(ActionError::AccessDenied),
            code => Err(
                windows::core::Error::from(windows::core::WIN32_ERROR(code).to_hresult()).into(),
            ),
        }
    }
}

#[cfg(windows)]
pub use native::*;

#[cfg(target_os = "macos")]
mod native {
    use std::collections::HashSet;

    use super::Connection;
    use crate::actions::ActionError;

    // ponytail: macOS `netstat -anv` prints no TCP/UDP rows for a standard
    // user on macOS 27.2.1 (verified with a live listener: only the empty
    // "Active Multipath Internet connections" header and Unix sockets;
    // `-p tcp` switches to the statistics display, all zero without root).
    // `lsof -i` reads the same sockets through libproc, so v1 lists
    // connections by exec'ing it. Ceiling: without privileges lsof lists
    // only the caller's own processes (its man page says so); a privileged
    // helper is the upgrade path, as on Windows.
    pub fn list() -> Vec<Connection> {
        let mut out = Vec::new();
        for (selector, protocol) in [("-iTCP", "tcp"), ("-iUDP", "udp")] {
            if let Some(text) = run_lsof(selector) {
                out.extend(parse_lsof(&text, protocol));
            }
        }
        out
    }

    fn run_lsof(selector: &str) -> Option<String> {
        // lsof exits 1 when nothing matches; the stdout is still the
        // answer. A hung lsof is killed after 10 s instead of stalling
        // the connection list.
        let (_success, stdout) = crate::hardware::macos::output_with_timeout(
            "/usr/sbin/lsof",
            &["-nP", "-FptnT", selector],
            None,
            std::time::Duration::from_secs(10),
        )?;
        Some(String::from_utf8_lossy(&stdout).into_owned())
    }

    /// One in-flight `lsof -F` record (a process plus one file descriptor).
    struct Record {
        pid: u32,
        ipv6: bool,
        name: Option<String>,
        state: Option<String>,
        active: bool,
    }

    impl Record {
        fn new() -> Self {
            Self {
                pid: 0,
                ipv6: false,
                name: None,
                state: None,
                active: false,
            }
        }

        fn flush(&mut self, protocol: &'static str, out: &mut Vec<Connection>, seen: &mut HashSet<String>) {
            if self.active {
                if let Some(row) = build_row(self.pid, self.ipv6, self.name.as_deref(), self.state.as_deref(), protocol) {
                    let key = format!(
                        "{protocol}|{}|{}|{}|{:?}|{:?}|{:?}|{:?}",
                        row.pid, row.local_address, row.local_port, row.remote_address, row.remote_port, row.state, row.ipv6
                    );
                    if seen.insert(key) {
                        out.push(row);
                    }
                }
            }
            self.name = None;
            self.state = None;
            self.ipv6 = false;
            self.active = false;
        }
    }

    fn parse_lsof(text: &str, protocol: &'static str) -> Vec<Connection> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut record = Record::new();
        for line in text.lines() {
            let Some((tag, value)) = line.split_at_checked(1) else {
                continue;
            };
            match tag {
                "p" => {
                    record.flush(protocol, &mut out, &mut seen);
                    record.pid = value.trim().parse().unwrap_or(0);
                }
                "f" => {
                    record.flush(protocol, &mut out, &mut seen);
                    record.active = true;
                }
                "t" => record.ipv6 = value.trim() == "IPv6",
                "n" => record.name = Some(value.to_owned()),
                "T" => {
                    // The tag is the leading `T`, so `TST=LISTEN` arrives
                    // here as the value `ST=LISTEN`.
                    if let Some(state) = value.strip_prefix("ST=") {
                        record.state = Some(state.trim().to_owned());
                    }
                }
                _ => {}
            }
        }
        record.flush(protocol, &mut out, &mut seen);
        out
    }

    fn build_row(
        pid: u32,
        ipv6: bool,
        name: Option<&str>,
        state: Option<&str>,
        protocol: &'static str,
    ) -> Option<Connection> {
        let name = name?;
        if pid == 0 {
            return None;
        }
        // Field mode carries the state separately; strip a trailing
        // " (STATE)" if a variant prints it inside the name.
        let name = match name.strip_suffix(')') {
            Some(without_paren) => without_paren
                .rsplit_once(" (")
                .map(|(head, _)| head)
                .unwrap_or(name),
            None => name,
        };
        let (local, remote) = match name.split_once("->") {
            Some((local, remote)) => (local, Some(remote)),
            None => (name, None),
        };
        // A socket lsof shows as `*:*` has no port to report; the model has
        // no unknown-port value, so the row is left out rather than faked.
        let (local_address, local_port) = parse_endpoint(local, ipv6)?;
        let listening = state == Some("LISTEN");
        // UDP carries no remote in the Windows model either; for TCP a
        // listening socket has no peer.
        let (remote_address, remote_port) = if protocol == "tcp" && !listening {
            match remote.and_then(|r| parse_endpoint(r, ipv6)) {
                Some((address, port)) => (Some(address), Some(port)),
                None => (None, None),
            }
        } else {
            (None, None)
        };
        Some(Connection {
            protocol,
            ipv6,
            local_address,
            local_port,
            remote_address,
            remote_port,
            state: if protocol == "tcp" {
                state.and_then(tcp_state)
            } else {
                None
            },
            pid,
        })
    }

    /// Parses `host:port` or `[ipv6]:port` as lsof prints it numerically
    /// (`-nP`). `*` is the wildcard address; a `*` port is unrepresentable.
    fn parse_endpoint(endpoint: &str, ipv6: bool) -> Option<(String, u16)> {
        let (address, port) = if let Some(rest) = endpoint.strip_prefix('[') {
            let end = rest.find(']')?;
            (rest.get(..end)?, rest.get(end + 1..)?.strip_prefix(':')?)
        } else {
            endpoint.rsplit_once(':')?
        };
        let port: u16 = port.parse().ok()?;
        // Drop an IPv6 zone suffix (`fe80::1%en0`): the model holds a plain
        // address, as the Windows tables report it.
        let address = address.split('%').next().unwrap_or(address);
        let address = if address == "*" {
            if ipv6 {
                "::".to_owned()
            } else {
                "0.0.0.0".to_owned()
            }
        } else {
            address.to_owned()
        };
        Some((address, port))
    }

    fn tcp_state(state: &str) -> Option<&'static str> {
        Some(match state {
            "LISTEN" => "listen",
            "ESTABLISHED" => "established",
            "SYN_SENT" => "synSent",
            "SYN_RCVD" => "synReceived",
            "CLOSE_WAIT" => "closeWait",
            "LAST_ACK" => "lastAck",
            "FIN_WAIT_1" => "finWait1",
            "FIN_WAIT_2" => "finWait2",
            "CLOSING" => "closing",
            "TIME_WAIT" => "timeWait",
            "CLOSED" => "closed",
            _ => return None,
        })
    }

    /// Resets a TCP connection. macOS offers no public per-socket teardown
    // ponytail: there is no supported way to kill one socket without ending
    // its owner; ending the process stays the actions path. Ceiling lifts
    // only if a private pcsblist-style reset is ever sanctioned.
    pub fn close_tcp(
        _local: &str,
        _local_port: u16,
        _remote: &str,
        _remote_port: u16,
    ) -> Result<(), ActionError> {
        Err(ActionError::UnsupportedPlatform)
    }

    #[cfg(test)]
    mod tests {
        use super::parse_lsof;

        #[test]
        fn parses_listen_wildcard_and_established_ipv6() {
            let tcp = parse_lsof(
                "p855\nf9\ntIPv4\nn*:7000\nTST=LISTEN\nTQR=0\nf10\ntIPv6\nn[::1]:5432->[::1]:50000\nTST=ESTABLISHED\n",
                "tcp",
            );
            assert_eq!(tcp.len(), 2);
            assert_eq!(tcp[0].pid, 855);
            assert_eq!(tcp[0].local_address, "0.0.0.0");
            assert_eq!(tcp[0].local_port, 7000);
            assert_eq!(tcp[0].remote_address, None);
            assert_eq!(tcp[0].state, Some("listen"));
            assert!(tcp[1].ipv6);
            assert_eq!(tcp[1].local_address, "::1");
            assert_eq!(tcp[1].remote_address.as_deref(), Some("::1"));
            assert_eq!(tcp[1].remote_port, Some(50000));
            assert_eq!(tcp[1].state, Some("established"));
        }

        #[test]
        fn skips_unbound_udp_and_drops_udp_remote() {
            let udp = parse_lsof(
                "p797\nf7\ntIPv4\nn*:*\np1156\nf10\ntIPv4\nn127.0.0.1:53535\n",
                "udp",
            );
            assert_eq!(udp.len(), 1);
            assert_eq!(udp[0].protocol, "udp");
            assert_eq!(udp[0].local_port, 53535);
            assert_eq!(udp[0].remote_address, None);
            assert_eq!(udp[0].state, None);
        }
    }
}

#[cfg(target_os = "linux")]
mod native {
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::Connection;
    use crate::actions::ActionError;

    pub fn list() -> Vec<Connection> {
        let mut out = Vec::new();
        let owners = socket_owners();
        parse_table("/proc/net/tcp", "tcp", false, &owners, &mut out);
        parse_table("/proc/net/tcp6", "tcp", true, &owners, &mut out);
        parse_table("/proc/net/udp", "udp", false, &owners, &mut out);
        parse_table("/proc/net/udp6", "udp", true, &owners, &mut out);
        out
    }

    /// socket inode -> owning pid, from the `/proc/<pid>/fd` symlinks
    /// (`socket:[inode]`). Processes we may not read (other users')
    /// are skipped, leaving pid 0 (the kernel), as the Windows
    /// tables report an unknown owner.
    fn socket_owners() -> HashMap<u64, u32> {
        let mut out: HashMap<u64, u32> = HashMap::new();
        let Ok(read) = std::fs::read_dir("/proc") else {
            return out;
        };
        for entry in read.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                let Ok(target) = std::fs::read_link(fd.path()) else {
                    continue;
                };
                let text = target.to_string_lossy();
                let Some(inode) = text
                    .strip_prefix("socket:[")
                    .and_then(|rest| rest.strip_suffix(']'))
                    .and_then(|digits| digits.parse::<u64>().ok())
                else {
                    continue;
                };
                out.entry(inode).or_insert(pid);
            }
        }
        out
    }

    /// IPv4 hex in `/proc/net` is host-endian bytes as one hex word
    /// (`0100007F` is 127.0.0.1); IPv6 is four such words.
    fn hex_address(hex: &str, ipv6: bool) -> String {
        if !ipv6 {
            let Ok(word) = u32::from_str_radix(hex, 16) else {
                return String::new();
            };
            return Ipv4Addr::from(word.to_ne_bytes()).to_string();
        }
        let mut bytes = [0u8; 16];
        for (i, chunk) in hex.as_bytes().chunks(8).enumerate().take(4) {
            let Ok(text) = std::str::from_utf8(chunk) else {
                continue;
            };
            let Ok(word) = u32::from_str_radix(text, 16) else {
                continue;
            };
            bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
        }
        Ipv6Addr::from(bytes).to_string()
    }

    fn hex_port(hex: &str) -> u16 {
        u16::from_str_radix(hex, 16).unwrap_or(0)
    }

    /// Linux TCP state codes (`/proc/net/tcp` field 4), named as the
    /// Windows model names them.
    fn tcp_state(code: &str) -> &'static str {
        match code {
            "01" => "established",
            "02" => "synSent",
            "03" => "synReceived",
            "04" => "finWait1",
            "05" => "finWait2",
            "06" => "timeWait",
            "07" => "closed",
            "08" => "closeWait",
            "09" => "lastAck",
            "0A" => "listen",
            "0B" => "closing",
            "0C" => "synReceived",
            _ => "closed",
        }
    }

    fn parse_table(
        path: &str,
        protocol: &'static str,
        ipv6: bool,
        owners: &HashMap<u64, u32>,
        out: &mut Vec<Connection>,
    ) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        for line in text.lines().skip(1) {
            // sl local_address rem_address st tx_queue:rx_queue
            // tr:tm->when retrnsmt uid timeout inode ...
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }
            let Some((local_hex, local_port_hex)) = fields[1].split_once(':') else {
                continue;
            };
            let Some((remote_hex, remote_port_hex)) = fields[2].split_once(':') else {
                continue;
            };
            let listening = protocol == "tcp" && fields[3] == "0A";
            let inode: u64 = fields[9].parse().unwrap_or(0);
            out.push(Connection {
                protocol,
                ipv6,
                local_address: hex_address(local_hex, ipv6),
                local_port: hex_port(local_port_hex),
                remote_address: (!listening && protocol == "tcp")
                    .then(|| hex_address(remote_hex, ipv6)),
                remote_port: (!listening && protocol == "tcp").then(|| hex_port(remote_port_hex)),
                state: (protocol == "tcp").then(|| tcp_state(fields[3])),
                pid: owners.get(&inode).copied().unwrap_or(0),
            });
        }
    }

    /// Resets a TCP connection.
    // ponytail: Linux offers no supported per-socket teardown from
    // user space; ending the process stays the actions path, as on
    // macOS. Ceiling: a privileged helper with `TCP_REPAIR` if one is
    // ever sanctioned.
    pub fn close_tcp(
        _local: &str,
        _local_port: u16,
        _remote: &str,
        _remote_port: u16,
    ) -> Result<(), ActionError> {
        Err(ActionError::UnsupportedPlatform)
    }
}

#[cfg(target_os = "linux")]
pub use native::*;

#[cfg(target_os = "macos")]
pub use native::*;
