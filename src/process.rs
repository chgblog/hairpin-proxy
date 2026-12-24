use std::collections::HashMap;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Default)]
pub struct TcpTableSnapshot {
    /// Exact 4-tuple index: `(local_ip, local_port, remote_ip, remote_port) -> pid`
    exact: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), u32>,
    /// Fallback by `(local_ip, local_port)`
    by_local: HashMap<(Ipv4Addr, u16), u32>,
    /// Fallback by `local_port` for sockets bound to `0.0.0.0`
    by_port_any: HashMap<u16, u32>,
}

impl TcpTableSnapshot {
    pub fn clear(&mut self) {
        self.exact.clear();
        self.by_local.clear();
        self.by_port_any.clear();
    }

    pub fn insert_row(
        &mut self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        pid: u32,
    ) {
        self.exact
            .insert((local_ip, local_port, remote_ip, remote_port), pid);
        if local_ip.is_unspecified() {
            self.by_port_any.entry(local_port).or_insert(pid);
        } else {
            self.by_local.entry((local_ip, local_port)).or_insert(pid);
        }
    }

    pub fn lookup(
        &self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Option<u32> {
        self.exact
            .get(&(local_ip, local_port, remote_ip, remote_port))
            .copied()
            .or_else(|| self.by_local.get(&(local_ip, local_port)).copied())
            .or_else(|| self.by_port_any.get(&local_port).copied())
    }
}

#[derive(Debug, Default)]
pub struct UdpTableSnapshot {
    by_local: HashMap<(Ipv4Addr, u16), u32>,
    by_port_any: HashMap<u16, u32>,
}

impl UdpTableSnapshot {
    pub fn clear(&mut self) {
        self.by_local.clear();
        self.by_port_any.clear();
    }

    pub fn insert_row(&mut self, local_ip: Ipv4Addr, local_port: u16, pid: u32) {
        if local_ip.is_unspecified() {
            self.by_port_any.entry(local_port).or_insert(pid);
        } else {
            self.by_local.entry((local_ip, local_port)).or_insert(pid);
        }
    }

    pub fn lookup(&self, local_ip: Ipv4Addr, local_port: u16) -> Option<u32> {
        self.by_local
            .get(&(local_ip, local_port))
            .copied()
            .or_else(|| self.by_port_any.get(&local_port).copied())
    }
}

pub trait ProcessTableProvider: Send + 'static {
    fn refresh_tcp(&mut self, out: &mut TcpTableSnapshot) -> bool;
    fn refresh_udp(&mut self, out: &mut UdpTableSnapshot) -> bool;
    fn query_image_path(&self, pid: u32) -> Option<String>;
}

#[derive(Debug, Clone)]
pub struct RuleMatcher {
    self_pid: u32,
    /// Lowercased path/executable patterns to proxy; empty matches all non-excluded processes
    include_patterns: Vec<String>,
    /// Lowercased path/executable patterns to always bypass (highest priority)
    exclude_patterns: Vec<String>,
}

impl RuleMatcher {
    pub fn new(include_patterns: Vec<String>, exclude_patterns: Vec<String>) -> Self {
        Self::with_self_pid(std::process::id(), include_patterns, exclude_patterns)
    }

    pub fn with_self_pid(
        self_pid: u32,
        include_patterns: Vec<String>,
        exclude_patterns: Vec<String>,
    ) -> Self {
        Self {
            self_pid,
            include_patterns: include_patterns
                .into_iter()
                .map(|p| p.to_lowercase())
                .collect(),
            exclude_patterns: exclude_patterns
                .into_iter()
                .map(|p| p.to_lowercase())
                .collect(),
        }
    }

    /// Evaluates routing rules for an already-resolved PID.
    /// `get_path` is only invoked when include/exclude patterns are configured.
    pub fn should_proxy_pid<F>(&self, pid: u32, get_path: F) -> bool
    where
        F: FnOnce(u32) -> Option<String>,
    {
        if pid == self.self_pid || pid == 0 || pid == 4 {
            return false;
        }
        if self.include_patterns.is_empty() && self.exclude_patterns.is_empty() {
            return true;
        }
        let Some(path) = get_path(pid) else {
            return false;
        };
        let lower = path.to_lowercase();
        if self.exclude_patterns.iter().any(|pat| lower.contains(pat)) {
            return false;
        }
        if self.include_patterns.is_empty() {
            return true;
        }
        self.include_patterns.iter().any(|pat| lower.contains(pat))
    }
}

#[cfg(windows)]
pub struct WindowsProcessTableProvider {
    /// Reusable 4-byte-aligned buffer for `GetExtendedTcpTable` (avoids per-call alloc + size probe)
    tcp_buf: Vec<u32>,
    /// Reusable 4-byte-aligned buffer for `GetExtendedUdpTable`
    udp_buf: Vec<u32>,
}

#[cfg(windows)]
impl Default for WindowsProcessTableProvider {
    fn default() -> Self {
        Self {
            // 64 KiB initial TCP table buffer, 32 KiB initial UDP table buffer
            tcp_buf: vec![0u32; 16 * 1024],
            udp_buf: vec![0u32; 8 * 1024],
        }
    }
}

#[cfg(windows)]
impl ProcessTableProvider for WindowsProcessTableProvider {
    fn refresh_tcp(&mut self, out: &mut TcpTableSnapshot) -> bool {
        use std::mem::{offset_of, size_of};
        use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
        use windows::Win32::NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
            MIB_TCP_STATE_LISTEN, TCP_TABLE_OWNER_PID_ALL,
        };
        use windows::Win32::Networking::WinSock::AF_INET;

        out.clear();
        let header_off = offset_of!(MIB_TCPTABLE_OWNER_PID, table);

        for _ in 0..4 {
            let mut cap = (self.tcp_buf.len() * size_of::<u32>()) as u32;
            let status = unsafe {
                GetExtendedTcpTable(
                    Some(self.tcp_buf.as_mut_ptr().cast()),
                    &mut cap,
                    false,
                    AF_INET.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if status == ERROR_INSUFFICIENT_BUFFER.0 {
                let needed_bytes = (cap as usize)
                    .max(self.tcp_buf.len() * size_of::<u32>() * 2)
                    .saturating_add(4096);
                let needed_u32 = needed_bytes.div_ceil(size_of::<u32>());
                self.tcp_buf.resize(needed_u32, 0);
                continue;
            }
            if status != NO_ERROR.0 {
                return false;
            }

            let byte_len = (cap as usize).min(self.tcp_buf.len() * size_of::<u32>());
            if byte_len < header_off {
                return false;
            }
            let num_entries = self.tcp_buf[0] as usize;
            let max_rows = (byte_len - header_off) / size_of::<MIB_TCPROW_OWNER_PID>();
            let count = num_entries.min(max_rows);

            // SAFETY: `self.tcp_buf` is `Vec<u32>` (4-byte aligned, matching MIB_TCPROW_OWNER_PID),
            // and `header_off + count * size_of::<MIB_TCPROW_OWNER_PID>() <= byte_len`.
            let rows = unsafe {
                let rows_ptr = self
                    .tcp_buf
                    .as_ptr()
                    .cast::<u8>()
                    .add(header_off)
                    .cast::<MIB_TCPROW_OWNER_PID>();
                std::slice::from_raw_parts(rows_ptr, count)
            };

            for row in rows {
                if row.dwState == MIB_TCP_STATE_LISTEN.0 as u32 {
                    continue;
                }
                let lip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                let lport = u16::from_be(row.dwLocalPort as u16);
                let rip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                let rport = u16::from_be(row.dwRemotePort as u16);
                out.insert_row(lip, lport, rip, rport, row.dwOwningPid);
            }
            return true;
        }
        false
    }

    fn refresh_udp(&mut self, out: &mut UdpTableSnapshot) -> bool {
        use std::mem::{offset_of, size_of};
        use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
        use windows::Win32::NetworkManagement::IpHelper::{
            GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
        };
        use windows::Win32::Networking::WinSock::AF_INET;

        out.clear();
        let header_off = offset_of!(MIB_UDPTABLE_OWNER_PID, table);

        for _ in 0..4 {
            let mut cap = (self.udp_buf.len() * size_of::<u32>()) as u32;
            let status = unsafe {
                GetExtendedUdpTable(
                    Some(self.udp_buf.as_mut_ptr().cast()),
                    &mut cap,
                    false,
                    AF_INET.0 as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if status == ERROR_INSUFFICIENT_BUFFER.0 {
                let needed_bytes = (cap as usize)
                    .max(self.udp_buf.len() * size_of::<u32>() * 2)
                    .saturating_add(4096);
                let needed_u32 = needed_bytes.div_ceil(size_of::<u32>());
                self.udp_buf.resize(needed_u32, 0);
                continue;
            }
            if status != NO_ERROR.0 {
                return false;
            }

            let byte_len = (cap as usize).min(self.udp_buf.len() * size_of::<u32>());
            if byte_len < header_off {
                return false;
            }
            let num_entries = self.udp_buf[0] as usize;
            let max_rows = (byte_len - header_off) / size_of::<MIB_UDPROW_OWNER_PID>();
            let count = num_entries.min(max_rows);

            // SAFETY: `self.udp_buf` is `Vec<u32>` (4-byte aligned, matching MIB_UDPROW_OWNER_PID),
            // and `header_off + count * size_of::<MIB_UDPROW_OWNER_PID>() <= byte_len`.
            let rows = unsafe {
                let rows_ptr = self
                    .udp_buf
                    .as_ptr()
                    .cast::<u8>()
                    .add(header_off)
                    .cast::<MIB_UDPROW_OWNER_PID>();
                std::slice::from_raw_parts(rows_ptr, count)
            };

            for row in rows {
                let lip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                let lport = u16::from_be(row.dwLocalPort as u16);
                out.insert_row(lip, lport, row.dwOwningPid);
            }
            return true;
        }
        false
    }

    fn query_image_path(&self, pid: u32) -> Option<String> {
        get_process_image_path(pid)
    }
}

#[cfg(windows)]
fn get_process_image_path(pid: u32) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()? };
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
            .is_ok()
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if ok {
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_matcher_priority_and_self_pid_exclusion() {
        let matcher = RuleMatcher::with_self_pid(
            999,
            vec!["worktools".into(), "curl.exe".into()],
            vec!["clash".into()],
        );

        assert!(!matcher.should_proxy_pid(999, |_| Some("D:\\worktools\\curl.exe".into())));
        assert!(!matcher.should_proxy_pid(0, |_| Some("D:\\worktools\\curl.exe".into())));
        assert!(!matcher.should_proxy_pid(4, |_| Some("D:\\worktools\\curl.exe".into())));
        assert!(!matcher.should_proxy_pid(123, |_| Some("D:\\worktools\\clash-verge.exe".into())));
        assert!(matcher.should_proxy_pid(124, |_| Some("C:\\Windows\\System32\\curl.exe".into())));
        assert!(!matcher.should_proxy_pid(125, |_| Some("C:\\Windows\\System32\\notepad.exe".into())));
    }

    #[test]
    fn tcp_and_udp_snapshot_lookup_precedence() {
        let mut tcp = TcpTableSnapshot::default();
        let lip = Ipv4Addr::new(192, 168, 1, 10);
        let rip1 = Ipv4Addr::new(93, 184, 216, 34);
        let rip2 = Ipv4Addr::new(1, 1, 1, 1);

        tcp.insert_row(Ipv4Addr::UNSPECIFIED, 50000, Ipv4Addr::UNSPECIFIED, 0, 10);
        tcp.insert_row(lip, 50000, rip1, 443, 20);

        assert_eq!(tcp.lookup(lip, 50000, rip1, 443), Some(20));
        assert_eq!(tcp.lookup(lip, 50000, rip2, 443), Some(20));
        assert_eq!(
            tcp.lookup(Ipv4Addr::new(10, 0, 0, 2), 50000, rip2, 443),
            Some(10)
        );

        let mut udp = UdpTableSnapshot::default();
        udp.insert_row(Ipv4Addr::UNSPECIFIED, 5353, 30);
        udp.insert_row(lip, 5353, 40);
        assert_eq!(udp.lookup(lip, 5353), Some(40));
        assert_eq!(udp.lookup(Ipv4Addr::new(10, 0, 0, 2), 5353), Some(30));
    }
}
