use crate::process_cache::{extract_exe_name, normalize_windows_path, ProcessInfo};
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

    /// On-demand fallback when a PID is missing from the L3 ETW cache.
    fn query_process_info(&self, pid: u32) -> Option<ProcessInfo> {
        let path = self.query_image_path(pid)?;
        Some(ProcessInfo::new(pid, 0, 0, path))
    }
}

/// Structured process matching rule supporting exact full paths, directory prefixes,
/// `*`/`?` globs, and bare executable basenames (case-insensitive on Windows paths).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessRule {
    /// Exact normalized full path, e.g. `c:\program files\app\app.exe`
    ExactPath(String),
    /// Normalized directory prefix ending with `\`, e.g. `d:\worktools\`
    DirPrefix(String),
    /// Glob pattern with `*` / `?` against full path (or basename if pattern has no `\`)
    Glob { pattern: String, match_full_path: bool },
    /// Exact executable basename, e.g. `curl.exe`
    ExeName(String),
}

impl ProcessRule {
    /// Parses a general rule string:
    /// - Contains `*` or `?` -> `Glob`
    /// - Ends with `\` or `/` -> `DirPrefix`
    /// - Contains `\` or `/` -> `ExactPath`
    /// - Bare filename -> `ExeName`
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = normalize_windows_path(raw).to_lowercase();
        if normalized.is_empty() {
            return None;
        }
        if normalized.contains('*') || normalized.contains('?') {
            let match_full_path = normalized.contains('\\');
            return Some(Self::Glob {
                pattern: normalized,
                match_full_path,
            });
        }
        if normalized.ends_with('\\') {
            return Some(Self::DirPrefix(normalized));
        }
        if normalized.contains('\\') {
            return Some(Self::ExactPath(normalized));
        }
        Some(Self::ExeName(normalized))
    }

    /// Parses an explicit directory prefix rule (appending trailing `\` if omitted).
    pub fn parse_dir(raw: &str) -> Option<Self> {
        let mut normalized = normalize_windows_path(raw).to_lowercase();
        if normalized.is_empty() {
            return None;
        }
        if !normalized.ends_with('\\') {
            normalized.push('\\');
        }
        Some(Self::DirPrefix(normalized))
    }

    pub fn matches(&self, info: &ProcessInfo) -> bool {
        match self {
            Self::ExactPath(path) => info.image_path_lower == *path,
            Self::DirPrefix(dir) => info.image_path_lower.starts_with(dir),
            Self::Glob {
                pattern,
                match_full_path,
            } => {
                if *match_full_path {
                    glob_match(pattern, &info.image_path_lower)
                } else {
                    glob_match(pattern, &info.exe_name_lower)
                }
            }
            Self::ExeName(exe) => info.exe_name_lower == *exe,
        }
    }

    pub fn matches_path_str(&self, raw_path: &str) -> bool {
        let lower = normalize_windows_path(raw_path).to_lowercase();
        let exe = extract_exe_name(&lower);
        match self {
            Self::ExactPath(path) => lower == *path,
            Self::DirPrefix(dir) => lower.starts_with(dir),
            Self::Glob {
                pattern,
                match_full_path,
            } => {
                if *match_full_path {
                    glob_match(pattern, &lower)
                } else {
                    glob_match(pattern, exe)
                }
            }
            Self::ExeName(name) => exe == name,
        }
    }
}

/// Iterative glob matcher supporting `*` (0+ chars) and `?` (single char).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Debug, Clone, Default)]
pub struct RuleSetConfig {
    pub include_exe: Vec<String>,
    pub include_dir: Vec<String>,
    pub include_tree: Vec<String>,
    pub exclude_exe: Vec<String>,
    pub exclude_dir: Vec<String>,
    pub exclude_tree: Vec<String>,
    pub inherit_children: bool,
}

#[derive(Debug, Clone)]
pub struct RuleMatcher {
    self_pid: u32,
    include_rules: Vec<ProcessRule>,
    exclude_rules: Vec<ProcessRule>,
    include_tree_rules: Vec<ProcessRule>,
    exclude_tree_rules: Vec<ProcessRule>,
    inherit_children: bool,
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
        Self::from_config_with_self_pid(
            self_pid,
            RuleSetConfig {
                include_exe: include_patterns,
                exclude_exe: exclude_patterns,
                ..Default::default()
            },
        )
    }

    pub fn from_config(cfg: RuleSetConfig) -> Self {
        Self::from_config_with_self_pid(std::process::id(), cfg)
    }

    pub fn from_config_with_self_pid(self_pid: u32, cfg: RuleSetConfig) -> Self {
        let mut include_rules: Vec<ProcessRule> = cfg
            .include_exe
            .iter()
            .filter_map(|s| ProcessRule::parse(s))
            .collect();
        include_rules.extend(
            cfg.include_dir
                .iter()
                .filter_map(|s| ProcessRule::parse_dir(s)),
        );

        let mut exclude_rules: Vec<ProcessRule> = cfg
            .exclude_exe
            .iter()
            .filter_map(|s| ProcessRule::parse(s))
            .collect();
        exclude_rules.extend(
            cfg.exclude_dir
                .iter()
                .filter_map(|s| ProcessRule::parse_dir(s)),
        );

        let include_tree_rules: Vec<ProcessRule> = cfg
            .include_tree
            .iter()
            .filter_map(|s| ProcessRule::parse(s))
            .collect();

        let exclude_tree_rules: Vec<ProcessRule> = cfg
            .exclude_tree
            .iter()
            .filter_map(|s| ProcessRule::parse(s))
            .collect();

        Self {
            self_pid,
            include_rules,
            exclude_rules,
            include_tree_rules,
            exclude_tree_rules,
            inherit_children: cfg.inherit_children,
        }
    }

    pub fn has_any_rules(&self) -> bool {
        !self.include_rules.is_empty()
            || !self.exclude_rules.is_empty()
            || !self.include_tree_rules.is_empty()
            || !self.exclude_tree_rules.is_empty()
    }

    pub fn needs_process_tree(&self) -> bool {
        self.inherit_children
            || !self.include_tree_rules.is_empty()
            || !self.exclude_tree_rules.is_empty()
    }

    /// Evaluates full path, directory, glob, and process-tree rules against a resolved lineage
    /// (`lineage[0]` is the owning process, followed by its validated ancestors).
    ///
    /// Priority order:
    /// 1. Self PID / System Idle (0) / System (4) -> always Bypass
    /// 2. Direct exclude rules on self -> Bypass
    /// 3. Exclude-tree rules on self or any ancestor -> Bypass
    /// 4. If no include / include-tree rules configured -> Proxy
    /// 5. Direct include rules on self -> Proxy
    /// 6. Include-tree rules on self or any ancestor -> Proxy
    /// 7. If `inherit_children` is enabled, include rules on any ancestor -> Proxy
    /// 8. Otherwise -> Bypass
    pub fn should_proxy_lineage(&self, pid: u32, lineage: &[ProcessInfo]) -> bool {
        if pid == self.self_pid || pid == 0 || pid == 4 {
            return false;
        }
        if !self.has_any_rules() {
            return true;
        }
        let Some(current) = lineage.first() else {
            return false;
        };

        if self.exclude_rules.iter().any(|r| r.matches(current)) {
            return false;
        }
        if !self.exclude_tree_rules.is_empty()
            && lineage
                .iter()
                .any(|p| self.exclude_tree_rules.iter().any(|r| r.matches(p)))
        {
            return false;
        }

        if self.include_rules.is_empty() && self.include_tree_rules.is_empty() {
            return true;
        }

        if self.include_rules.iter().any(|r| r.matches(current)) {
            return true;
        }
        if !self.include_tree_rules.is_empty()
            && lineage
                .iter()
                .any(|p| self.include_tree_rules.iter().any(|r| r.matches(p)))
        {
            return true;
        }
        if self.inherit_children
            && lineage
                .iter()
                .skip(1)
                .any(|p| self.include_rules.iter().any(|r| r.matches(p)))
        {
            return true;
        }

        false
    }

    /// Evaluates routing rules for a single PID without ancestor lineage.
    /// `get_path` is only invoked when rules are configured.
    pub fn should_proxy_pid<F>(&self, pid: u32, get_path: F) -> bool
    where
        F: FnOnce(u32) -> Option<String>,
    {
        if pid == self.self_pid || pid == 0 || pid == 4 {
            return false;
        }
        if !self.has_any_rules() {
            return true;
        }
        let Some(path) = get_path(pid) else {
            return false;
        };
        let info = ProcessInfo::new(pid, 0, 0, path);
        self.should_proxy_lineage(pid, &[info])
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
        crate::process_cache::query_process_image_path_and_time(pid).map(|(p, _)| p)
    }

    fn query_process_info(&self, pid: u32) -> Option<ProcessInfo> {
        let (path, create_time) = crate::process_cache::query_process_image_path_and_time(pid)?;
        Some(ProcessInfo::new(pid, 0, create_time, path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_cache::{ProcessCache, MAX_TREE_DEPTH};

    #[test]
    fn rule_types_exact_dir_glob_and_exe() {
        let exact = ProcessRule::parse(r"C:\Apps\Tools\curl.exe").unwrap();
        assert!(matches!(exact, ProcessRule::ExactPath(_)));
        assert!(exact.matches_path_str(r"c:/apps/tools/curl.exe"));
        assert!(!exact.matches_path_str(r"C:\Other\curl.exe"));

        let dir = ProcessRule::parse(r"D:\WorkTools\").unwrap();
        assert!(matches!(dir, ProcessRule::DirPrefix(_)));
        assert!(dir.matches_path_str(r"d:\worktools\sub\bin\cli.exe"));
        assert!(!dir.matches_path_str(r"d:\worktools2\cli.exe"));

        let dir_explicit = ProcessRule::parse_dir(r"D:/WorkTools").unwrap();
        assert!(dir_explicit.matches_path_str(r"D:\WorkTools\a.exe"));
        assert!(!dir_explicit.matches_path_str(r"D:\WorkToolsExtra\a.exe"));

        let glob_full = ProcessRule::parse(r"D:\WorkTools\*\bin\*.exe").unwrap();
        assert!(glob_full.matches_path_str(r"d:\worktools\v2\bin\worker.exe"));
        assert!(!glob_full.matches_path_str(r"d:\worktools\v2\lib\worker.dll"));

        let exe = ProcessRule::parse("curl.exe").unwrap();
        assert!(matches!(exe, ProcessRule::ExeName(_)));
        assert!(exe.matches_path_str(r"C:\Windows\System32\curl.exe"));
        assert!(!exe.matches_path_str(r"C:\Windows\System32\mycurl.exe"));
    }

    #[test]
    fn rule_matcher_priority_and_self_pid_exclusion() {
        let matcher = RuleMatcher::from_config_with_self_pid(
            999,
            RuleSetConfig {
                include_exe: vec!["curl.exe".into()],
                include_dir: vec![r"D:\WorkTools".into()],
                exclude_exe: vec!["clash-*.exe".into()],
                ..Default::default()
            },
        );

        assert!(!matcher.should_proxy_pid(999, |_| Some(r"D:\WorkTools\curl.exe".into())));
        assert!(!matcher.should_proxy_pid(0, |_| Some(r"D:\WorkTools\curl.exe".into())));
        assert!(!matcher.should_proxy_pid(4, |_| Some(r"D:\WorkTools\curl.exe".into())));
        assert!(!matcher.should_proxy_pid(123, |_| Some(r"D:\WorkTools\clash-verge.exe".into())));
        assert!(matcher.should_proxy_pid(124, |_| Some(r"C:\Windows\System32\curl.exe".into())));
        assert!(matcher.should_proxy_pid(126, |_| Some(r"D:\WorkTools\nested\agent.exe".into())));
        assert!(!matcher.should_proxy_pid(125, |_| Some(r"C:\Windows\System32\notepad.exe".into())));
    }

    #[test]
    fn process_tree_inheritance_and_exclude_tree_override() {
        let cache = ProcessCache::new();
        cache.upsert(ProcessInfo::new(
            100,
            4,
            1000,
            r"C:\Dev\ide.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            200,
            100,
            2000,
            r"C:\Windows\System32\cmd.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            300,
            200,
            3000,
            r"C:\Tools\python.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            400,
            200,
            3500,
            r"C:\Proxy\clash-verge.exe".to_owned(),
        ));

        let matcher = RuleMatcher::from_config_with_self_pid(
            9999,
            RuleSetConfig {
                include_tree: vec![r"C:\Dev\ide.exe".into()],
                exclude_exe: vec!["clash-verge.exe".into()],
                ..Default::default()
            },
        );

        // Grandchild python.exe inherits proxy decision from ide.exe
        let py_chain = cache.collect_lineage_from(cache.get_active(300).unwrap(), MAX_TREE_DEPTH);
        assert!(matcher.should_proxy_lineage(300, &py_chain));

        // Excluded child under the same tree is still bypassed
        let clash_chain =
            cache.collect_lineage_from(cache.get_active(400).unwrap(), MAX_TREE_DEPTH);
        assert!(!matcher.should_proxy_lineage(400, &clash_chain));

        // Exclude-tree overrides include-tree
        let matcher_excl_tree = RuleMatcher::from_config_with_self_pid(
            9999,
            RuleSetConfig {
                include_tree: vec![r"C:\Dev\ide.exe".into()],
                exclude_tree: vec!["cmd.exe".into()],
                ..Default::default()
            },
        );
        assert!(!matcher_excl_tree.should_proxy_lineage(300, &py_chain));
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
