use std::net::Ipv4Addr;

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
        Self {
            self_pid: std::process::id(),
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

    pub fn should_proxy_tcp(
        &self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> bool {
        let Some(pid) = lookup_tcp_owner_pid(local_ip, local_port, remote_ip, remote_port) else {
            return false;
        };
        if pid == self.self_pid || pid == 0 || pid == 4 {
            return false;
        }
        if self.include_patterns.is_empty() && self.exclude_patterns.is_empty() {
            return true;
        }
        let Some(path) = get_process_image_path(pid) else {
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
fn lookup_tcp_owner_pid(
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
) -> Option<u32> {
    use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_LISTEN,
        TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    let mut size: u32 = 0;
    let first = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER.0 && first != NO_ERROR.0 {
        return None;
    }

    let mut buf = vec![0u8; size as usize + 2048];
    let mut cap = buf.len() as u32;
    let status = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut cap,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != NO_ERROR.0 {
        return None;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe {
        std::slice::from_raw_parts(table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID, count)
    };

    let mut fallback_pid = None;
    for row in rows {
        if row.dwState == MIB_TCP_STATE_LISTEN.0 as u32 {
            continue;
        }
        let lport = u16::from_be(row.dwLocalPort as u16);
        if lport != local_port {
            continue;
        }
        let lip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
        if lip != local_ip && !lip.is_unspecified() {
            continue;
        }

        let rport = u16::from_be(row.dwRemotePort as u16);
        let rip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
        if rip == remote_ip && rport == remote_port {
            return Some(row.dwOwningPid);
        }
        if fallback_pid.is_none() {
            fallback_pid = Some(row.dwOwningPid);
        }
    }
    fallback_pid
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

#[cfg(not(windows))]
fn lookup_tcp_owner_pid(
    _local_ip: Ipv4Addr,
    _local_port: u16,
    _remote_ip: Ipv4Addr,
    _remote_port: u16,
) -> Option<u32> {
    None
}

#[cfg(not(windows))]
fn get_process_image_path(_pid: u32) -> Option<String> {
    None
}
