use crate::process_cache::{
    canonicalize_windows_path, extract_exe_name, normalize_windows_path, ProcessInfo,
};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

/// Windows `MIB_TCP_STATE` numeric values for inactive / non-routable TCP rows skipped during L2 snapshots.
#[cfg(any(windows, test))]
const TCP_STATE_CLOSED: u32 = 1;
#[cfg(any(windows, test))]
const TCP_STATE_LISTEN: u32 = 2;
#[cfg(any(windows, test))]
const TCP_STATE_TIME_WAIT: u32 = 11;
#[cfg(any(windows, test))]
const TCP_STATE_DELETE_TCB: u32 = 12;

/// Returns `true` if a Windows IP Helper TCP table row represents an active connection owned by a
/// real process and should be indexed into [`TcpTableSnapshot`].
///
/// Filters out:
/// - `dwOwningPid == 0` (System Idle / orphaned kernel TCBs, common for `TIME_WAIT` rows)
/// - `CLOSED`, `LISTEN`, `TIME_WAIT`, and `DELETE_TCB` states
///
/// Without this filter, short-connection bursts (2000+ conn/s) flood `TcpTableSnapshot` with tens
/// of thousands of `TIME_WAIT` rows and can poison `by_local` with `pid = 0`, causing fresh flows
/// reusing the local port to be immediately bypassed without retrying.
#[cfg(any(windows, test))]
#[inline]
pub(crate) fn should_include_tcp_row(state: u32, owning_pid: u32) -> bool {
    owning_pid != 0
        && !matches!(
            state,
            TCP_STATE_CLOSED | TCP_STATE_LISTEN | TCP_STATE_TIME_WAIT | TCP_STATE_DELETE_TCB
        )
}

/// Socket owner identity from IP Helper (`dwOwningPid` + optional `liCreateTimestamp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketOwner {
    pub pid: u32,
    /// Socket creation FILETIME (100ns ticks since 1601-01-01), or 0 when unavailable.
    pub create_time: u64,
}

/// A local TCP listening socket discovered from IPv4 or IPv6 IP Helper tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpListenerEntry {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub pid: u32,
}

/// Returns `true` if `upstream_ip` refers to this machine (loopback, wildcard, or a local NIC IPv4).
/// Remote LAN/WAN upstream proxies return `false` so we never misattribute a local process on the same port.
pub fn is_local_upstream_ipv4(upstream_ip: Ipv4Addr, local_ipv4s: &[Ipv4Addr]) -> bool {
    upstream_ip.is_loopback() || upstream_ip.is_unspecified() || local_ipv4s.contains(&upstream_ip)
}

/// Checks whether a listening socket (IPv4 or IPv6 dual-stack) can serve TCP connections to `upstream`.
pub fn listener_matches_upstream_v4(listener: &TcpListenerEntry, upstream: SocketAddrV4) -> bool {
    if listener.local_port != upstream.port() {
        return false;
    }
    let target_ip = *upstream.ip();
    match listener.local_ip {
        IpAddr::V4(v4) => v4 == target_ip || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                // Windows dual-stack `[::]:port` sockets accept IPv4 connections to 127.0.0.1 and local NICs.
                return true;
            }
            if v6.is_loopback() && target_ip.is_loopback() {
                return true;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped == target_ip || mapped.is_unspecified();
            }
            false
        }
    }
}

/// Resolves deduplicated, sorted PIDs listening on a local `upstream` address from IPv4 + IPv6 listener entries.
pub fn match_upstream_listener_pids(
    upstream: SocketAddrV4,
    local_ipv4s: &[Ipv4Addr],
    listeners: &[TcpListenerEntry],
) -> Vec<u32> {
    if !is_local_upstream_ipv4(*upstream.ip(), local_ipv4s) {
        return Vec::new();
    }
    let mut pids: Vec<u32> = listeners
        .iter()
        .filter(|entry| entry.pid != 0 && entry.pid != 4)
        .filter(|entry| listener_matches_upstream_v4(entry, upstream))
        .map(|entry| entry.pid)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

#[derive(Debug, Default)]
pub struct TcpTableSnapshot {
    /// Exact 4-tuple index: `(local_ip, local_port, remote_ip, remote_port) -> SocketOwner`
    exact: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), SocketOwner>,
    /// Fallback by `(local_ip, local_port)`
    by_local: HashMap<(Ipv4Addr, u16), SocketOwner>,
    /// Fallback by `local_port` for sockets bound to `0.0.0.0`
    by_port_any: HashMap<u16, SocketOwner>,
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
        self.insert_row_with_time(local_ip, local_port, remote_ip, remote_port, pid, 0);
    }

    pub fn insert_row_with_time(
        &mut self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        pid: u32,
        create_time: u64,
    ) {
        if pid == 0 {
            return;
        }
        let owner = SocketOwner { pid, create_time };
        self.exact
            .insert((local_ip, local_port, remote_ip, remote_port), owner);
        if local_ip.is_unspecified() {
            self.by_port_any.entry(local_port).or_insert(owner);
        } else {
            self.by_local.entry((local_ip, local_port)).or_insert(owner);
        }
    }

    pub fn lookup_owner(
        &self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Option<SocketOwner> {
        self.exact
            .get(&(local_ip, local_port, remote_ip, remote_port))
            .copied()
            .or_else(|| self.by_local.get(&(local_ip, local_port)).copied())
            .or_else(|| self.by_port_any.get(&local_port).copied())
    }

    pub fn lookup(
        &self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Option<u32> {
        self.lookup_owner(local_ip, local_port, remote_ip, remote_port)
            .map(|o| o.pid)
    }
}

#[derive(Debug, Default)]
pub struct UdpTableSnapshot {
    by_local: HashMap<(Ipv4Addr, u16), SocketOwner>,
    by_port_any: HashMap<u16, SocketOwner>,
}

impl UdpTableSnapshot {
    pub fn clear(&mut self) {
        self.by_local.clear();
        self.by_port_any.clear();
    }

    pub fn insert_row(&mut self, local_ip: Ipv4Addr, local_port: u16, pid: u32) {
        self.insert_row_with_time(local_ip, local_port, pid, 0);
    }

    pub fn insert_row_with_time(
        &mut self,
        local_ip: Ipv4Addr,
        local_port: u16,
        pid: u32,
        create_time: u64,
    ) {
        if pid == 0 {
            return;
        }
        let owner = SocketOwner { pid, create_time };
        if local_ip.is_unspecified() {
            self.by_port_any.entry(local_port).or_insert(owner);
        } else {
            self.by_local.entry((local_ip, local_port)).or_insert(owner);
        }
    }

    pub fn lookup_owner(&self, local_ip: Ipv4Addr, local_port: u16) -> Option<SocketOwner> {
        self.by_local
            .get(&(local_ip, local_port))
            .copied()
            .or_else(|| self.by_port_any.get(&local_port).copied())
    }

    pub fn lookup(&self, local_ip: Ipv4Addr, local_port: u16) -> Option<u32> {
        self.lookup_owner(local_ip, local_port).map(|o| o.pid)
    }
}

pub trait ProcessTableProvider: Send + 'static {
    fn refresh_tcp(&mut self, out: &mut TcpTableSnapshot) -> bool;
    fn refresh_udp(&mut self, out: &mut UdpTableSnapshot) -> bool;
    fn query_image_path(&self, pid: u32) -> Option<String>;

    /// Lightweight creation FILETIME query (`OpenProcess` + `GetProcessTimes`) used in non-ETW
    /// mode to verify cached PID entries have not been reused by a newer process.
    fn query_process_create_time(&self, _pid: u32) -> Option<u64> {
        None
    }

    /// On-demand fallback when a PID is missing from the L3 ETW cache.
    fn query_process_info(&self, pid: u32) -> Option<ProcessInfo> {
        let path = self.query_image_path(pid)?;
        let create_time = self.query_process_create_time(pid).unwrap_or(0);
        Some(ProcessInfo::new_canonical(pid, 0, create_time, path))
    }
}

/// Which rule tier produced a [`PrecomputedDecision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleMatchReason {
    /// Highest priority: self PID, System (0/4), `--exclude-pid`, or auto-discovered upstream proxy PID.
    ForcedExcludePid,
    /// Matched `--exclude-exe` or `--exclude-dir`.
    ExcludeRule,
    /// Matched `--exclude-tree` or inherited exclusion from an auto-excluded upstream proxy process.
    ExcludeTreeInherited,
    /// Tier 1: exact normalized absolute path (e.g. `D:\EnvA\python.exe`).
    ExactPath,
    /// Tier 2: directory prefix (`D:\WorkTools\`) or glob wildcard (`D:\WorkTools\**`).
    DirOrGlob,
    /// Tier 2b: exact executable basename (e.g. `curl.exe`).
    ExeName,
    /// Tier 3: matched `--match-tree` directly on self.
    TreeRuleDirect,
    /// Tier 3: inherited proxy decision along `ParentPID` chain.
    InheritedFromParent,
    /// No include rules configured -> proxy all non-excluded processes.
    DefaultProxy,
    /// No include rule matched -> bypass.
    DefaultBypass,
}

/// Precomputed per-process routing decision cached directly inside L3 `ProcessCache`.
///
/// Storing `propagate_exclude` and `propagate_proxy` alongside `should_proxy` makes
/// child process inheritance strictly O(1) at `ProcessStart` time, even if earlier
/// ancestors have already exited or had their PIDs reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecomputedDecision {
    pub should_proxy: bool,
    pub propagate_exclude: bool,
    pub propagate_proxy: bool,
    pub reason: RuleMatchReason,
}

/// Pre-tokenized path-aware glob element stored inside [`ProcessRule::Glob`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobToken {
    /// `**\` — matches zero or more directory segments (ending at a `\` boundary).
    DoubleStarSlash,
    /// `**` — matches any zero or more characters including `\`.
    DoubleStar,
    /// `*` — matches zero or more characters within a single path segment (never `\`).
    Star,
    /// `?` — matches any single character except `\`.
    Question,
    Literal(char),
}

/// Structured process matching rule supporting exact full paths, directory prefixes,
/// `*` / `?` / `**` globs, and bare executable basenames (case-insensitive on Windows paths).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessRule {
    /// Exact normalized full path, e.g. `d:\enva\python.exe`
    ExactPath(String),
    /// Normalized directory prefix ending with `\`, e.g. `d:\worktools\`
    DirPrefix(String),
    /// Pre-tokenized glob pattern with `*` (single segment), `?` (single char), and `**` (recursive across `\`)
    Glob {
        tokens: Vec<GlobToken>,
        match_full_path: bool,
    },
    /// Exact executable basename, e.g. `curl.exe`
    ExeName(String),
}

impl ProcessRule {
    /// Parses a general rule string:
    /// - Contains `*` or `?` -> `Glob` (canonicalizing any static directory prefix before wildcards)
    /// - Ends with `\` or `/` -> `DirPrefix`
    /// - Contains `\` or `/` -> `ExactPath`
    /// - Bare filename -> `ExeName`
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = normalize_windows_path(raw);
        if normalized.is_empty() {
            return None;
        }
        if normalized.contains('*') || normalized.contains('?') {
            let pattern = canonicalize_glob_prefix(&normalized).to_lowercase();
            let match_full_path = pattern.contains('\\');
            let tokens = tokenize_glob(&pattern);
            return Some(Self::Glob {
                tokens,
                match_full_path,
            });
        }
        if normalized.ends_with('\\') {
            return Self::parse_dir(&normalized);
        }
        if normalized.contains('\\') {
            let canonical = canonicalize_windows_path(&normalized).to_lowercase();
            return Some(Self::ExactPath(canonical));
        }
        Some(Self::ExeName(normalized.to_lowercase()))
    }

    /// Parses an explicit directory prefix rule (canonicalizing symlinks if present and
    /// ensuring a trailing `\`).
    pub fn parse_dir(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut canonical = canonicalize_windows_path(trimmed).to_lowercase();
        if canonical.is_empty() {
            return None;
        }
        if !canonical.ends_with('\\') {
            canonical.push('\\');
        }
        Some(Self::DirPrefix(canonical))
    }

    pub fn matches(&self, info: &ProcessInfo) -> bool {
        match self {
            Self::ExactPath(path) => info.image_path_lower == *path,
            Self::DirPrefix(dir) => info.image_path_lower.starts_with(dir),
            Self::Glob {
                tokens,
                match_full_path,
            } => {
                if *match_full_path {
                    glob_match_tokens(tokens, &info.image_path_lower)
                } else {
                    glob_match_tokens(tokens, &info.exe_name_lower)
                }
            }
            Self::ExeName(exe) => info.exe_name_lower == *exe,
        }
    }

    pub fn matches_path_str(&self, raw_path: &str) -> bool {
        let lower = canonicalize_windows_path(raw_path).to_lowercase();
        let exe = extract_exe_name(&lower);
        match self {
            Self::ExactPath(path) => lower == *path,
            Self::DirPrefix(dir) => lower.starts_with(dir),
            Self::Glob {
                tokens,
                match_full_path,
            } => {
                if *match_full_path {
                    glob_match_tokens(tokens, &lower)
                } else {
                    glob_match_tokens(tokens, exe)
                }
            }
            Self::ExeName(name) => exe == name,
        }
    }
}

/// If a glob pattern begins with a concrete directory prefix (e.g. `D:\LinkDir\**`),
/// attempts to resolve symlinks on that prefix so it matches canonicalized process paths.
fn canonicalize_glob_prefix(normalized_glob: &str) -> String {
    let Some(first_wild) = normalized_glob.find(['*', '?']) else {
        return normalized_glob.to_owned();
    };
    let prefix_slice = &normalized_glob[..first_wild];
    let Some(last_sep) = prefix_slice.rfind('\\') else {
        return normalized_glob.to_owned();
    };
    let static_dir = &normalized_glob[..=last_sep];
    let rest = &normalized_glob[last_sep + 1..];
    let mut resolved = canonicalize_windows_path(static_dir);
    if !resolved.ends_with('\\') {
        resolved.push('\\');
    }
    resolved.push_str(rest);
    resolved
}

fn tokenize_glob(pattern: &str) -> Vec<GlobToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '*' {
            let mut stars = 1usize;
            while i + stars < chars.len() && chars[i + stars] == '*' {
                stars += 1;
            }
            if stars >= 2 {
                i += stars;
                if i < chars.len() && chars[i] == '\\' {
                    tokens.push(GlobToken::DoubleStarSlash);
                    i += 1;
                } else {
                    tokens.push(GlobToken::DoubleStar);
                }
            } else {
                tokens.push(GlobToken::Star);
                i += 1;
            }
        } else if chars[i] == '?' {
            tokens.push(GlobToken::Question);
            i += 1;
        } else {
            tokens.push(GlobToken::Literal(chars[i]));
            i += 1;
        }
    }
    tokens
}

fn glob_match_tokens(tokens: &[GlobToken], text: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let n = t.len();

    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    prev[0] = true;

    for &tok in tokens {
        curr.fill(false);
        match tok {
            GlobToken::Literal(c) => {
                for j in 0..n {
                    if prev[j] && t[j] == c {
                        curr[j + 1] = true;
                    }
                }
            }
            GlobToken::Question => {
                for j in 0..n {
                    if prev[j] && t[j] != '\\' {
                        curr[j + 1] = true;
                    }
                }
            }
            GlobToken::Star => {
                let mut active = false;
                for j in 0..=n {
                    if prev[j] {
                        active = true;
                    }
                    if active {
                        curr[j] = true;
                    }
                    if j < n && t[j] == '\\' {
                        active = false;
                    }
                }
            }
            GlobToken::DoubleStar => {
                let mut active = false;
                for j in 0..=n {
                    if prev[j] {
                        active = true;
                    }
                    if active {
                        curr[j] = true;
                    }
                }
            }
            GlobToken::DoubleStarSlash => {
                let mut active = false;
                for j in 0..=n {
                    if prev[j] {
                        active = true;
                        curr[j] = true;
                    }
                    if active && j < n && t[j] == '\\' {
                        curr[j + 1] = true;
                    }
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[n]
}

/// Linear-space O(P*T) path-aware glob matcher for Windows normalized paths (`\` separator):
/// - `*` matches 0+ chars within a single path segment (does NOT cross `\`)
/// - `?` matches 1 char (not `\`)
/// - `**` matches 0+ chars across directory boundaries (including `\`)
/// - `**\` matches 0 or more intermediate directories (so `d:\work\**\*.exe` matches both
///   `d:\work\a.exe` and `d:\work\sub\dir\a.exe`).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let tokens = tokenize_glob(pattern);
    glob_match_tokens(&tokens, text)
}

#[derive(Debug, Clone)]
pub struct RuleSetConfig {
    pub include_exe: Vec<String>,
    pub include_dir: Vec<String>,
    pub include_tree: Vec<String>,
    /// Explicitly excluded PIDs (highest priority, e.g. local upstream proxy client PIDs).
    pub exclude_pid: Vec<u32>,
    pub exclude_exe: Vec<String>,
    pub exclude_dir: Vec<String>,
    pub exclude_tree: Vec<String>,
    /// When true (default), processes matching `--match-exe` / `--match-dir` automatically
    /// propagate their proxy rule down their `ParentPID` child tree.
    pub inherit_children: bool,
}

impl Default for RuleSetConfig {
    fn default() -> Self {
        Self {
            include_exe: Vec::new(),
            include_dir: Vec::new(),
            include_tree: Vec::new(),
            exclude_pid: Vec::new(),
            exclude_exe: Vec::new(),
            exclude_dir: Vec::new(),
            exclude_tree: Vec::new(),
            inherit_children: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuleMatcher {
    self_pid: u32,
    exclude_pids: HashSet<u32>,
    /// Dynamically discovered PIDs listening on the local `--upstream` proxy port.
    /// Combined as a union with manual `--exclude-*` rules and automatically propagated to children.
    auto_exclude_pids: Arc<RwLock<HashSet<u32>>>,
    include_exact: Vec<ProcessRule>,
    include_dir_or_glob: Vec<ProcessRule>,
    include_exe_name: Vec<ProcessRule>,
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
        let mut include_exact = Vec::new();
        let mut include_dir_or_glob = Vec::new();
        let mut include_exe_name = Vec::new();

        for raw in &cfg.include_exe {
            if let Some(rule) = ProcessRule::parse(raw) {
                match rule {
                    ProcessRule::ExactPath(_) => include_exact.push(rule),
                    ProcessRule::DirPrefix(_) | ProcessRule::Glob { .. } => {
                        include_dir_or_glob.push(rule)
                    }
                    ProcessRule::ExeName(_) => include_exe_name.push(rule),
                }
            }
        }
        for raw in &cfg.include_dir {
            if let Some(rule) = ProcessRule::parse_dir(raw) {
                include_dir_or_glob.push(rule);
            }
        }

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

        let exclude_pids: HashSet<u32> = cfg.exclude_pid.into_iter().collect();

        Self {
            self_pid,
            exclude_pids,
            auto_exclude_pids: Arc::new(RwLock::new(HashSet::new())),
            include_exact,
            include_dir_or_glob,
            include_exe_name,
            exclude_rules,
            include_tree_rules,
            exclude_tree_rules,
            inherit_children: cfg.inherit_children,
        }
    }

    /// Replaces the dynamically discovered upstream proxy listener PIDs.
    /// Returns `true` if the effective PID set changed.
    pub fn set_auto_excluded_pids<I>(&self, pids: I) -> bool
    where
        I: IntoIterator<Item = u32>,
    {
        let next: HashSet<u32> = pids
            .into_iter()
            .filter(|&pid| pid != 0 && pid != 4 && pid != self.self_pid)
            .collect();
        let mut guard = self.auto_exclude_pids.write().unwrap();
        if *guard == next {
            return false;
        }
        *guard = next;
        true
    }

    /// Returns a sorted snapshot of the currently auto-excluded upstream proxy PIDs.
    pub fn auto_excluded_pids(&self) -> Vec<u32> {
        let mut pids: Vec<u32> = self
            .auto_exclude_pids
            .read()
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        pids.sort_unstable();
        pids
    }

    /// Returns `true` if `pid` was dynamically discovered as a local upstream proxy listener.
    pub fn is_auto_excluded_pid(&self, pid: u32) -> bool {
        self.auto_exclude_pids
            .read()
            .map(|s| s.contains(&pid))
            .unwrap_or(false)
    }

    /// Returns `true` if `pid` is in the highest-priority forced exclusion list
    /// (self PID, System Idle 0, System 4, user-configured `--exclude-pid`, or auto-excluded upstream PID).
    pub fn is_forced_excluded_pid(&self, pid: u32) -> bool {
        pid == self.self_pid
            || pid == 0
            || pid == 4
            || self.exclude_pids.contains(&pid)
            || self.is_auto_excluded_pid(pid)
    }

    pub fn has_any_rules(&self) -> bool {
        self.has_include_rules()
            || !self.exclude_rules.is_empty()
            || !self.exclude_tree_rules.is_empty()
            || !self
                .auto_exclude_pids
                .read()
                .map(|s| s.is_empty())
                .unwrap_or(true)
    }

    pub fn has_include_rules(&self) -> bool {
        !self.include_exact.is_empty()
            || !self.include_dir_or_glob.is_empty()
            || !self.include_exe_name.is_empty()
            || !self.include_tree_rules.is_empty()
    }

    pub fn needs_process_tree(&self) -> bool {
        self.inherit_children
            || !self.include_tree_rules.is_empty()
            || !self.exclude_tree_rules.is_empty()
            || !self
                .auto_exclude_pids
                .read()
                .map(|s| s.is_empty())
                .unwrap_or(true)
    }

    fn match_direct_include(&self, info: &ProcessInfo) -> Option<RuleMatchReason> {
        if self.include_exact.iter().any(|r| r.matches(info)) {
            return Some(RuleMatchReason::ExactPath);
        }
        if self.include_dir_or_glob.iter().any(|r| r.matches(info)) {
            return Some(RuleMatchReason::DirOrGlob);
        }
        if self.include_exe_name.iter().any(|r| r.matches(info)) {
            return Some(RuleMatchReason::ExeName);
        }
        None
    }

    /// O(1) inductive rule evaluation executed when a process starts (or during hydration).
    ///
    /// Priority order:
    /// 0. Forced exclusion list (highest priority): self PID, System (0/4), `--exclude-pid`,
    ///    auto-discovered upstream proxy PID (and its child tree), `--exclude-exe` / `--exclude-dir`,
    ///    and `--exclude-tree` (direct or inherited) -> Bypass
    /// 1. Exact absolute path (`ExactPath`) -> Proxy
    /// 2. Directory prefix / Glob (`DirPrefix` / `Glob` / `ExeName`) -> Proxy
    /// 3. Direct `--match-tree` or inherited proxy decision along `ParentPID` chain -> Proxy
    /// 4. If no include rules are configured -> Proxy; otherwise -> Bypass
    pub fn evaluate_with_parent(
        &self,
        info: &ProcessInfo,
        parent_decision: Option<PrecomputedDecision>,
    ) -> PrecomputedDecision {
        let inherited_exclude = parent_decision.is_some_and(|p| p.propagate_exclude);
        let inherited_proxy = parent_decision.is_some_and(|p| p.propagate_proxy);

        let self_auto_excluded = self.is_auto_excluded_pid(info.pid);
        let self_exclude_tree = self.exclude_tree_rules.iter().any(|r| r.matches(info));
        let propagate_exclude = inherited_exclude || self_exclude_tree || self_auto_excluded;

        let self_include_direct = self.match_direct_include(info);
        let self_include_tree = self.include_tree_rules.iter().any(|r| r.matches(info));
        let propagate_proxy = inherited_proxy
            || self_include_tree
            || (self.inherit_children && self_include_direct.is_some());

        // Priority 0 (Highest): Forced exclusions to prevent proxy loops.
        if self.is_forced_excluded_pid(info.pid) {
            return PrecomputedDecision {
                should_proxy: false,
                propagate_exclude,
                propagate_proxy,
                reason: RuleMatchReason::ForcedExcludePid,
            };
        }
        if self.exclude_rules.iter().any(|r| r.matches(info)) {
            return PrecomputedDecision {
                should_proxy: false,
                propagate_exclude,
                propagate_proxy,
                reason: RuleMatchReason::ExcludeRule,
            };
        }
        if propagate_exclude {
            return PrecomputedDecision {
                should_proxy: false,
                propagate_exclude: true,
                propagate_proxy,
                reason: RuleMatchReason::ExcludeTreeInherited,
            };
        }

        // No include rules configured -> proxy all non-excluded traffic.
        if !self.has_include_rules() {
            return PrecomputedDecision {
                should_proxy: true,
                propagate_exclude: false,
                propagate_proxy: true,
                reason: RuleMatchReason::DefaultProxy,
            };
        }

        // Priority 1 & 2: Exact path > Dir prefix / Glob > ExeName.
        if let Some(reason) = self_include_direct {
            return PrecomputedDecision {
                should_proxy: true,
                propagate_exclude: false,
                propagate_proxy,
                reason,
            };
        }

        // Priority 3: Direct tree match or inherited from parent.
        if self_include_tree {
            return PrecomputedDecision {
                should_proxy: true,
                propagate_exclude: false,
                propagate_proxy: true,
                reason: RuleMatchReason::TreeRuleDirect,
            };
        }
        if inherited_proxy {
            return PrecomputedDecision {
                should_proxy: true,
                propagate_exclude: false,
                propagate_proxy: true,
                reason: RuleMatchReason::InheritedFromParent,
            };
        }

        PrecomputedDecision {
            should_proxy: false,
            propagate_exclude: false,
            propagate_proxy: false,
            reason: RuleMatchReason::DefaultBypass,
        }
    }

    /// Evaluates full path, directory, glob, and process-tree rules against a resolved lineage
    /// (`lineage[0]` is the owning process, followed by its validated ancestors).
    pub fn should_proxy_lineage(&self, pid: u32, lineage: &[ProcessInfo]) -> bool {
        if self.is_forced_excluded_pid(pid) {
            return false;
        }
        if !self.has_any_rules() {
            return true;
        }
        if lineage.is_empty() {
            return false;
        }
        let mut parent_dec: Option<PrecomputedDecision> = None;
        for proc_info in lineage.iter().rev() {
            let dec = self.evaluate_with_parent(proc_info, parent_dec);
            parent_dec = Some(dec);
        }
        parent_dec.is_some_and(|d| d.should_proxy)
    }

    /// Evaluates routing rules for a single PID without ancestor lineage.
    /// `get_path` is only invoked when path/tree rules are configured.
    pub fn should_proxy_pid<F>(&self, pid: u32, get_path: F) -> bool
    where
        F: FnOnce(u32) -> Option<String>,
    {
        if self.is_forced_excluded_pid(pid) {
            return false;
        }
        if !self.has_any_rules() {
            return true;
        }
        let Some(path) = get_path(pid) else {
            return false;
        };
        let info = ProcessInfo::new_canonical(pid, 0, 0, path);
        self.evaluate_with_parent(&info, None).should_proxy
    }
}

/// Queries both IPv4 and IPv6 TCP LISTEN tables on Windows to find PIDs serving a local `upstream` proxy.
#[cfg(windows)]
pub fn query_upstream_listener_pids(upstream: SocketAddrV4, local_ipv4s: &[Ipv4Addr]) -> Vec<u32> {
    use std::mem::{offset_of, size_of};
    use std::net::Ipv6Addr;
    use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    if !is_local_upstream_ipv4(*upstream.ip(), local_ipv4s) {
        return Vec::new();
    }

    let mut listeners = Vec::new();

    // 1. IPv4 TCP listeners (`AF_INET` + `TCP_TABLE_OWNER_PID_LISTENER`)
    {
        let header_off = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        let mut buf: Vec<u32> = vec![0u32; 4096];
        for _ in 0..4 {
            let mut cap = (buf.len() * size_of::<u32>()) as u32;
            let status = unsafe {
                GetExtendedTcpTable(
                    Some(buf.as_mut_ptr().cast()),
                    &mut cap,
                    false,
                    AF_INET.0 as u32,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if status == ERROR_INSUFFICIENT_BUFFER.0 {
                let needed_bytes = (cap as usize)
                    .max(buf.len() * size_of::<u32>() * 2)
                    .saturating_add(4096);
                buf.resize(needed_bytes.div_ceil(size_of::<u32>()), 0);
                continue;
            }
            if status != NO_ERROR.0 {
                break;
            }
            let byte_len = (cap as usize).min(buf.len() * size_of::<u32>());
            if byte_len >= header_off {
                let num_entries = buf[0] as usize;
                let max_rows = (byte_len - header_off) / size_of::<MIB_TCPROW_OWNER_PID>();
                let count = num_entries.min(max_rows);
                let rows = unsafe {
                    let rows_ptr = buf
                        .as_ptr()
                        .cast::<u8>()
                        .add(header_off)
                        .cast::<MIB_TCPROW_OWNER_PID>();
                    std::slice::from_raw_parts(rows_ptr, count)
                };
                for row in rows {
                    let local_ip = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
                    let local_port = u16::from_be(row.dwLocalPort as u16);
                    listeners.push(TcpListenerEntry {
                        local_ip,
                        local_port,
                        pid: row.dwOwningPid,
                    });
                }
            }
            break;
        }
    }

    // 2. IPv6 / dual-stack TCP listeners (`AF_INET6` + `TCP_TABLE_OWNER_PID_LISTENER`)
    {
        let header_off = offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
        let mut buf: Vec<u32> = vec![0u32; 4096];
        for _ in 0..4 {
            let mut cap = (buf.len() * size_of::<u32>()) as u32;
            let status = unsafe {
                GetExtendedTcpTable(
                    Some(buf.as_mut_ptr().cast()),
                    &mut cap,
                    false,
                    AF_INET6.0 as u32,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if status == ERROR_INSUFFICIENT_BUFFER.0 {
                let needed_bytes = (cap as usize)
                    .max(buf.len() * size_of::<u32>() * 2)
                    .saturating_add(4096);
                buf.resize(needed_bytes.div_ceil(size_of::<u32>()), 0);
                continue;
            }
            if status != NO_ERROR.0 {
                break;
            }
            let byte_len = (cap as usize).min(buf.len() * size_of::<u32>());
            if byte_len >= header_off {
                let num_entries = buf[0] as usize;
                let max_rows = (byte_len - header_off) / size_of::<MIB_TCP6ROW_OWNER_PID>();
                let count = num_entries.min(max_rows);
                let rows = unsafe {
                    let rows_ptr = buf
                        .as_ptr()
                        .cast::<u8>()
                        .add(header_off)
                        .cast::<MIB_TCP6ROW_OWNER_PID>();
                    std::slice::from_raw_parts(rows_ptr, count)
                };
                for row in rows {
                    let local_ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr));
                    let local_port = u16::from_be(row.dwLocalPort as u16);
                    listeners.push(TcpListenerEntry {
                        local_ip,
                        local_port,
                        pid: row.dwOwningPid,
                    });
                }
            }
            break;
        }
    }

    match_upstream_listener_pids(upstream, local_ipv4s, &listeners)
}

#[cfg(windows)]
const _: () = {
    use windows::Win32::NetworkManagement::IpHelper::{
        MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_LISTEN,
        MIB_TCP_STATE_TIME_WAIT,
    };
    assert!(TCP_STATE_CLOSED == MIB_TCP_STATE_CLOSED.0 as u32);
    assert!(TCP_STATE_LISTEN == MIB_TCP_STATE_LISTEN.0 as u32);
    assert!(TCP_STATE_TIME_WAIT == MIB_TCP_STATE_TIME_WAIT.0 as u32);
    assert!(TCP_STATE_DELETE_TCB == MIB_TCP_STATE_DELETE_TCB.0 as u32);
};

#[cfg(windows)]
pub struct WindowsProcessTableProvider {
    /// Reusable 8-byte-aligned buffer for `GetExtendedTcpTable` (`MIB_TCPTABLE_OWNER_MODULE`).
    tcp_buf: Vec<u64>,
    /// Reusable 8-byte-aligned buffer for `GetExtendedUdpTable` (`MIB_UDPTABLE_OWNER_MODULE`).
    udp_buf: Vec<u64>,
}

#[cfg(windows)]
impl Default for WindowsProcessTableProvider {
    fn default() -> Self {
        Self {
            // 128 KiB initial TCP module table buffer, 64 KiB initial UDP module table buffer
            tcp_buf: vec![0u64; 16 * 1024],
            udp_buf: vec![0u64; 8 * 1024],
        }
    }
}

#[cfg(windows)]
impl WindowsProcessTableProvider {
    fn refresh_tcp_owner_module(&mut self, out: &mut TcpTableSnapshot) -> bool {
        use std::mem::{offset_of, size_of};
        use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
        use windows::Win32::NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCPROW_OWNER_MODULE, MIB_TCPTABLE_OWNER_MODULE,
            TCP_TABLE_OWNER_MODULE_CONNECTIONS,
        };
        use windows::Win32::Networking::WinSock::AF_INET;

        let header_off = offset_of!(MIB_TCPTABLE_OWNER_MODULE, table);

        for _ in 0..4 {
            let mut cap = (self.tcp_buf.len() * size_of::<u64>()) as u32;
            let status = unsafe {
                GetExtendedTcpTable(
                    Some(self.tcp_buf.as_mut_ptr().cast()),
                    &mut cap,
                    false,
                    AF_INET.0 as u32,
                    TCP_TABLE_OWNER_MODULE_CONNECTIONS,
                    0,
                )
            };
            if status == ERROR_INSUFFICIENT_BUFFER.0 {
                let needed_bytes = (cap as usize)
                    .max(self.tcp_buf.len() * size_of::<u64>() * 2)
                    .saturating_add(4096);
                let needed_u64 = needed_bytes.div_ceil(size_of::<u64>());
                self.tcp_buf.resize(needed_u64, 0);
                continue;
            }
            if status != NO_ERROR.0 {
                return false;
            }

            let byte_len = (cap as usize).min(self.tcp_buf.len() * size_of::<u64>());
            if byte_len < header_off {
                return false;
            }
            let num_entries = unsafe { *self.tcp_buf.as_ptr().cast::<u32>() } as usize;
            let max_rows = (byte_len - header_off) / size_of::<MIB_TCPROW_OWNER_MODULE>();
            let count = num_entries.min(max_rows);

            // SAFETY: `self.tcp_buf` is `Vec<u64>` (8-byte aligned, matching MIB_TCPROW_OWNER_MODULE),
            // and `header_off + count * size_of::<MIB_TCPROW_OWNER_MODULE>() <= byte_len`.
            let rows = unsafe {
                let rows_ptr = self
                    .tcp_buf
                    .as_ptr()
                    .cast::<u8>()
                    .add(header_off)
                    .cast::<MIB_TCPROW_OWNER_MODULE>();
                std::slice::from_raw_parts(rows_ptr, count)
            };

            for row in rows {
                if !should_include_tcp_row(row.dwState, row.dwOwningPid) {
                    continue;
                }
                let lip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                let lport = u16::from_be(row.dwLocalPort as u16);
                let rip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                let rport = u16::from_be(row.dwRemotePort as u16);
                let create_time = if row.liCreateTimestamp > 0 {
                    row.liCreateTimestamp as u64
                } else {
                    0
                };
                out.insert_row_with_time(lip, lport, rip, rport, row.dwOwningPid, create_time);
            }
            return true;
        }
        false
    }

    fn refresh_tcp_owner_pid_fallback(&mut self, out: &mut TcpTableSnapshot) -> bool {
        use std::mem::{offset_of, size_of};
        use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
        use windows::Win32::NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
        };
        use windows::Win32::Networking::WinSock::AF_INET;

        let header_off = offset_of!(MIB_TCPTABLE_OWNER_PID, table);

        for _ in 0..4 {
            let mut cap = (self.tcp_buf.len() * size_of::<u64>()) as u32;
            let status = unsafe {
                GetExtendedTcpTable(
                    Some(self.tcp_buf.as_mut_ptr().cast()),
                    &mut cap,
                    false,
                    AF_INET.0 as u32,
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            };
            if status == ERROR_INSUFFICIENT_BUFFER.0 {
                let needed_bytes = (cap as usize)
                    .max(self.tcp_buf.len() * size_of::<u64>() * 2)
                    .saturating_add(4096);
                let needed_u64 = needed_bytes.div_ceil(size_of::<u64>());
                self.tcp_buf.resize(needed_u64, 0);
                continue;
            }
            if status != NO_ERROR.0 {
                return false;
            }

            let byte_len = (cap as usize).min(self.tcp_buf.len() * size_of::<u64>());
            if byte_len < header_off {
                return false;
            }
            let num_entries = unsafe { *self.tcp_buf.as_ptr().cast::<u32>() } as usize;
            let max_rows = (byte_len - header_off) / size_of::<MIB_TCPROW_OWNER_PID>();
            let count = num_entries.min(max_rows);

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
                if !should_include_tcp_row(row.dwState, row.dwOwningPid) {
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

    fn refresh_udp_owner_module(&mut self, out: &mut UdpTableSnapshot) -> bool {
        use std::mem::{offset_of, size_of};
        use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
        use windows::Win32::NetworkManagement::IpHelper::{
            GetExtendedUdpTable, MIB_UDPROW_OWNER_MODULE, MIB_UDPTABLE_OWNER_MODULE,
            UDP_TABLE_OWNER_MODULE,
        };
        use windows::Win32::Networking::WinSock::AF_INET;

        let header_off = offset_of!(MIB_UDPTABLE_OWNER_MODULE, table);

        for _ in 0..4 {
            let mut cap = (self.udp_buf.len() * size_of::<u64>()) as u32;
            let status = unsafe {
                GetExtendedUdpTable(
                    Some(self.udp_buf.as_mut_ptr().cast()),
                    &mut cap,
                    false,
                    AF_INET.0 as u32,
                    UDP_TABLE_OWNER_MODULE,
                    0,
                )
            };
            if status == ERROR_INSUFFICIENT_BUFFER.0 {
                let needed_bytes = (cap as usize)
                    .max(self.udp_buf.len() * size_of::<u64>() * 2)
                    .saturating_add(4096);
                let needed_u64 = needed_bytes.div_ceil(size_of::<u64>());
                self.udp_buf.resize(needed_u64, 0);
                continue;
            }
            if status != NO_ERROR.0 {
                return false;
            }

            let byte_len = (cap as usize).min(self.udp_buf.len() * size_of::<u64>());
            if byte_len < header_off {
                return false;
            }
            let num_entries = unsafe { *self.udp_buf.as_ptr().cast::<u32>() } as usize;
            let max_rows = (byte_len - header_off) / size_of::<MIB_UDPROW_OWNER_MODULE>();
            let count = num_entries.min(max_rows);

            let rows = unsafe {
                let rows_ptr = self
                    .udp_buf
                    .as_ptr()
                    .cast::<u8>()
                    .add(header_off)
                    .cast::<MIB_UDPROW_OWNER_MODULE>();
                std::slice::from_raw_parts(rows_ptr, count)
            };

            for row in rows {
                if row.dwOwningPid == 0 {
                    continue;
                }
                let lip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                let lport = u16::from_be(row.dwLocalPort as u16);
                let create_time = if row.liCreateTimestamp > 0 {
                    row.liCreateTimestamp as u64
                } else {
                    0
                };
                out.insert_row_with_time(lip, lport, row.dwOwningPid, create_time);
            }
            return true;
        }
        false
    }

    fn refresh_udp_owner_pid_fallback(&mut self, out: &mut UdpTableSnapshot) -> bool {
        use std::mem::{offset_of, size_of};
        use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
        use windows::Win32::NetworkManagement::IpHelper::{
            GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
        };
        use windows::Win32::Networking::WinSock::AF_INET;

        let header_off = offset_of!(MIB_UDPTABLE_OWNER_PID, table);

        for _ in 0..4 {
            let mut cap = (self.udp_buf.len() * size_of::<u64>()) as u32;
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
                    .max(self.udp_buf.len() * size_of::<u64>() * 2)
                    .saturating_add(4096);
                let needed_u64 = needed_bytes.div_ceil(size_of::<u64>());
                self.udp_buf.resize(needed_u64, 0);
                continue;
            }
            if status != NO_ERROR.0 {
                return false;
            }

            let byte_len = (cap as usize).min(self.udp_buf.len() * size_of::<u64>());
            if byte_len < header_off {
                return false;
            }
            let num_entries = unsafe { *self.udp_buf.as_ptr().cast::<u32>() } as usize;
            let max_rows = (byte_len - header_off) / size_of::<MIB_UDPROW_OWNER_PID>();
            let count = num_entries.min(max_rows);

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
                if row.dwOwningPid == 0 {
                    continue;
                }
                let lip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                let lport = u16::from_be(row.dwLocalPort as u16);
                out.insert_row(lip, lport, row.dwOwningPid);
            }
            return true;
        }
        false
    }
}

#[cfg(windows)]
impl ProcessTableProvider for WindowsProcessTableProvider {
    fn refresh_tcp(&mut self, out: &mut TcpTableSnapshot) -> bool {
        out.clear();
        if self.refresh_tcp_owner_module(out) {
            return true;
        }
        out.clear();
        self.refresh_tcp_owner_pid_fallback(out)
    }

    fn refresh_udp(&mut self, out: &mut UdpTableSnapshot) -> bool {
        out.clear();
        if self.refresh_udp_owner_module(out) {
            return true;
        }
        out.clear();
        self.refresh_udp_owner_pid_fallback(out)
    }

    fn query_image_path(&self, pid: u32) -> Option<String> {
        crate::process_cache::query_process_image_path_and_time(pid).map(|(p, _)| p)
    }

    fn query_process_create_time(&self, pid: u32) -> Option<u64> {
        crate::process_cache::query_process_create_time(pid)
    }

    fn query_process_info(&self, pid: u32) -> Option<ProcessInfo> {
        let (path, create_time, ppid) = crate::process_cache::query_process_metadata(pid)?;
        Some(ProcessInfo::new(pid, ppid, create_time, path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_cache::{ProcessCache, MAX_TREE_DEPTH};
    use std::net::Ipv6Addr;

    #[test]
    fn rule_types_exact_dir_glob_double_star_and_exe() {
        // Exact absolute path isolates same-named executables across different directories.
        let exact = ProcessRule::parse(r"D:\EnvA\python.exe").unwrap();
        assert!(matches!(exact, ProcessRule::ExactPath(_)));
        assert!(exact.matches_path_str(r"d:/enva/python.exe"));
        assert!(!exact.matches_path_str(r"D:\EnvB\python.exe"));

        // Explicit / trailing-\ directory prefix.
        let dir = ProcessRule::parse(r"D:\WorkTools\").unwrap();
        assert!(matches!(dir, ProcessRule::DirPrefix(_)));
        assert!(dir.matches_path_str(r"d:\worktools\sub\bin\cli.exe"));
        assert!(!dir.matches_path_str(r"d:\worktools2\cli.exe"));

        let dir_explicit = ProcessRule::parse_dir(r"D:/WorkTools").unwrap();
        assert!(dir_explicit.matches_path_str(r"D:\WorkTools\a.exe"));
        assert!(!dir_explicit.matches_path_str(r"D:\WorkToolsExtra\a.exe"));

        // Single `*` stays within a single directory segment; `**` crosses directories.
        let single_star = ProcessRule::parse(r"D:\WorkTools\*.exe").unwrap();
        assert!(single_star.matches_path_str(r"d:\worktools\cli.exe"));
        assert!(!single_star.matches_path_str(r"d:\worktools\sub\cli.exe"));

        let double_star_all = ProcessRule::parse(r"D:\WorkTools\**").unwrap();
        assert!(double_star_all.matches_path_str(r"d:\worktools\cli.exe"));
        assert!(double_star_all.matches_path_str(r"d:\worktools\a\b\cli.exe"));
        assert!(!double_star_all.matches_path_str(r"d:\worktools2\cli.exe"));

        let double_star_ext = ProcessRule::parse(r"D:\WorkTools\**\*.exe").unwrap();
        assert!(double_star_ext.matches_path_str(r"d:\worktools\cli.exe"));
        assert!(double_star_ext.matches_path_str(r"d:\worktools\v2\bin\worker.exe"));
        assert!(!double_star_ext.matches_path_str(r"d:\worktools\v2\bin\worker.dll"));

        let glob_segment = ProcessRule::parse(r"D:\WorkTools\*\bin\*.exe").unwrap();
        assert!(glob_segment.matches_path_str(r"d:\worktools\v2\bin\worker.exe"));
        assert!(!glob_segment.matches_path_str(r"d:\worktools\a\b\bin\worker.exe"));
        assert!(!glob_segment.matches_path_str(r"d:\worktools\v2\lib\worker.dll"));

        let exe = ProcessRule::parse("curl.exe").unwrap();
        assert!(matches!(exe, ProcessRule::ExeName(_)));
        assert!(exe.matches_path_str(r"C:\Windows\System32\curl.exe"));
        assert!(!exe.matches_path_str(r"C:\Windows\System32\mycurl.exe"));
    }

    #[test]
    fn glob_rule_precomputes_tokens_at_parse_time() {
        let rule = ProcessRule::parse(r"D:\WorkTools\**\bin\app-?.exe").unwrap();
        match &rule {
            ProcessRule::Glob {
                tokens,
                match_full_path,
            } => {
                assert!(*match_full_path);
                assert!(tokens.contains(&GlobToken::DoubleStarSlash));
                assert!(tokens.contains(&GlobToken::Question));
            }
            other => panic!("expected ProcessRule::Glob, got {other:?}"),
        }
        assert!(rule.matches_path_str(r"d:\worktools\bin\app-1.exe"));
        assert!(rule.matches_path_str(r"d:\worktools\a\b\bin\app-z.exe"));
        assert!(!rule.matches_path_str(r"d:\worktools\a\b\bin\app-12.exe"));
        assert!(!rule.matches_path_str(r"d:\worktools\a\b\bin\app-\.exe"));

        // Basename-only glob sets match_full_path = false
        let base_glob = ProcessRule::parse("clash-*.exe").unwrap();
        assert!(matches!(
            base_glob,
            ProcessRule::Glob {
                match_full_path: false,
                ..
            }
        ));
        assert!(base_glob.matches_path_str(r"C:\Proxy\clash-verge.exe"));
        assert!(!base_glob.matches_path_str(r"C:\clash-dir\curl.exe"));
        assert!(glob_match(r"d:\work\**\*.exe", r"d:\work\sub\a.exe"));
    }

    #[test]
    fn rule_matcher_priority_self_pid_and_exclude_pid() {
        let matcher = RuleMatcher::from_config_with_self_pid(
            999,
            RuleSetConfig {
                include_exe: vec![r"D:\EnvA\python.exe".into(), "curl.exe".into()],
                include_dir: vec![r"D:\WorkTools".into()],
                exclude_pid: vec![7777, 8888],
                exclude_exe: vec!["clash-*.exe".into()],
                ..Default::default()
            },
        );

        // Highest priority: self PID, System PIDs, and configured local proxy client PIDs.
        assert!(!matcher.should_proxy_pid(999, |_| Some(r"D:\WorkTools\curl.exe".into())));
        assert!(!matcher.should_proxy_pid(0, |_| Some(r"D:\WorkTools\curl.exe".into())));
        assert!(!matcher.should_proxy_pid(4, |_| Some(r"D:\WorkTools\curl.exe".into())));
        assert!(!matcher.should_proxy_pid(7777, |_| Some(r"D:\EnvA\python.exe".into())));
        assert!(!matcher.should_proxy_pid(8888, |_| Some(r"D:\WorkTools\curl.exe".into())));
        assert!(!matcher.should_proxy_pid(123, |_| Some(r"D:\WorkTools\clash-verge.exe".into())));

        // Exact path isolates EnvA from EnvB.
        assert!(matcher.should_proxy_pid(201, |_| Some(r"D:\EnvA\python.exe".into())));
        assert!(!matcher.should_proxy_pid(202, |_| Some(r"D:\EnvB\python.exe".into())));

        // ExeName & DirPrefix.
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
    fn upstream_listener_matching_handles_ipv4_ipv6_dual_stack_and_remote_upstream() {
        let local_ips = vec![Ipv4Addr::new(192, 168, 1, 10)];
        let listeners = vec![
            // Exact IPv4 loopback
            TcpListenerEntry {
                local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                local_port: 1080,
                pid: 1001,
            },
            // IPv4 wildcard
            TcpListenerEntry {
                local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                local_port: 7890,
                pid: 2002,
            },
            // IPv6 dual-stack wildcard `[::]:7890` (typical Go/Rust proxy core on Windows)
            TcpListenerEntry {
                local_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                local_port: 7890,
                pid: 2003,
            },
            // IPv4-mapped IPv6 `[::ffff:127.0.0.1]:1081`
            TcpListenerEntry {
                local_ip: IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
                local_port: 1081,
                pid: 3003,
            },
            // IPv6 loopback `[::1]:1082`
            TcpListenerEntry {
                local_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
                local_port: 1082,
                pid: 4004,
            },
            // Unrelated NIC IP on same port 1080
            TcpListenerEntry {
                local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                local_port: 1080,
                pid: 5005,
            },
            // System PID should be filtered out
            TcpListenerEntry {
                local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                local_port: 7890,
                pid: 4,
            },
        ];

        assert_eq!(
            match_upstream_listener_pids(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1080),
                &local_ips,
                &listeners
            ),
            vec![1001]
        );
        assert_eq!(
            match_upstream_listener_pids(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7890),
                &local_ips,
                &listeners
            ),
            vec![2002, 2003]
        );
        assert_eq!(
            match_upstream_listener_pids(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1081),
                &local_ips,
                &listeners
            ),
            vec![3003]
        );
        assert_eq!(
            match_upstream_listener_pids(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1082),
                &local_ips,
                &listeners
            ),
            vec![4004]
        );
        // Local LAN NIC IP matches wildcard IPv4/IPv6 listeners, but NOT `[::1]`
        assert_eq!(
            match_upstream_listener_pids(
                SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 10), 7890),
                &local_ips,
                &listeners
            ),
            vec![2002, 2003]
        );
        assert!(match_upstream_listener_pids(
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 10), 1082),
            &local_ips,
            &listeners
        )
        .is_empty());

        // Remote LAN upstream must NEVER match local listeners on the same port
        assert!(match_upstream_listener_pids(
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 99), 7890),
            &local_ips,
            &listeners
        )
        .is_empty());
    }

    #[test]
    fn auto_exclude_upstream_coexists_with_manual_rules_and_propagates_to_children() {
        let matcher = RuleMatcher::from_config_with_self_pid(
            9999,
            RuleSetConfig {
                include_dir: vec![r"D:\Apps".into()],
                exclude_pid: vec![7000],
                exclude_exe: vec!["clash-verge.exe".into()],
                ..Default::default()
            },
        );
        let cache = ProcessCache::new();
        cache.upsert(ProcessInfo::new(
            5000,
            4,
            100,
            r"D:\Apps\mihomo.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            5001,
            5000,
            200,
            r"D:\Apps\v2ray-plugin.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            6000,
            4,
            300,
            r"D:\Apps\curl.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            7000,
            4,
            350,
            r"D:\Apps\manual_pid.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            7001,
            4,
            360,
            r"D:\Apps\clash-verge.exe".to_owned(),
        ));

        // Before auto-exclude discovers PID 5000, D:\Apps\mihomo.exe and its child would match include_dir.
        cache.recompute_all(&matcher);
        assert!(cache.get_active(5000).unwrap().decision.unwrap().should_proxy);
        assert!(cache.get_active(5001).unwrap().decision.unwrap().should_proxy);
        assert!(cache.get_active(6000).unwrap().decision.unwrap().should_proxy);
        assert!(!cache.get_active(7000).unwrap().decision.unwrap().should_proxy);
        assert!(!cache.get_active(7001).unwrap().decision.unwrap().should_proxy);

        // Auto-discovery detects upstream listener PID 5000 (ignoring self PID 9999 & System 4).
        assert!(matcher.set_auto_excluded_pids([5000, 9999, 4]));
        assert!(!matcher.set_auto_excluded_pids([5000]));
        assert_eq!(matcher.auto_excluded_pids(), vec![5000]);

        cache.recompute_all(&matcher);
        let dec_proxy = cache.get_active(5000).unwrap().decision.unwrap();
        assert!(!dec_proxy.should_proxy);
        assert_eq!(dec_proxy.reason, RuleMatchReason::ForcedExcludePid);
        assert!(dec_proxy.propagate_exclude);

        // Child plugin inherits exclusion from auto-excluded upstream PID 5000.
        let dec_plugin = cache.get_active(5001).unwrap().decision.unwrap();
        assert!(!dec_plugin.should_proxy);
        assert_eq!(dec_plugin.reason, RuleMatchReason::ExcludeTreeInherited);

        // Unrelated target app remains proxied; manual exclusions remain excluded.
        assert!(cache.get_active(6000).unwrap().decision.unwrap().should_proxy);
        assert!(!cache.get_active(7000).unwrap().decision.unwrap().should_proxy);
        assert!(!cache.get_active(7001).unwrap().decision.unwrap().should_proxy);

        // Upstream restarts with new PID 6000 -> old PID 5000 is released, new PID 6000 is excluded.
        assert!(matcher.set_auto_excluded_pids([6000]));
        cache.recompute_all(&matcher);
        assert!(cache.get_active(5000).unwrap().decision.unwrap().should_proxy);
        assert!(!cache.get_active(6000).unwrap().decision.unwrap().should_proxy);
        // Manual exclusions are unaffected by dynamic upstream PID rotation.
        assert!(!cache.get_active(7000).unwrap().decision.unwrap().should_proxy);
        assert!(!cache.get_active(7001).unwrap().decision.unwrap().should_proxy);
    }

    #[test]
    fn auto_exclude_upstream_enables_tree_exclusion_even_without_manual_rules() {
        let matcher = RuleMatcher::from_config_with_self_pid(9999, RuleSetConfig::default());
        assert!(!matcher.has_any_rules());

        assert!(matcher.set_auto_excluded_pids([5000]));
        assert!(matcher.has_any_rules());
        assert!(matcher.needs_process_tree());

        let cache = ProcessCache::new();
        cache.upsert(ProcessInfo::new(
            5000,
            4,
            100,
            r"C:\Proxy\sing-box.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            5001,
            5000,
            200,
            r"C:\Proxy\plugin.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            6000,
            4,
            300,
            r"C:\Windows\System32\curl.exe".to_owned(),
        ));
        cache.recompute_all(&matcher);

        assert!(!cache.get_active(5000).unwrap().decision.unwrap().should_proxy);
        assert!(!cache.get_active(5001).unwrap().decision.unwrap().should_proxy);
        assert!(cache.get_active(6000).unwrap().decision.unwrap().should_proxy);
    }

    #[test]
    fn should_include_tcp_row_filters_time_wait_inactive_states_and_zero_pid() {
        // Inactive / non-routable states are rejected even with a non-zero PID.
        assert!(!should_include_tcp_row(TCP_STATE_CLOSED, 1234));
        assert!(!should_include_tcp_row(TCP_STATE_LISTEN, 1234));
        assert!(!should_include_tcp_row(TCP_STATE_TIME_WAIT, 1234));
        assert!(!should_include_tcp_row(TCP_STATE_DELETE_TCB, 1234));

        // Zero-PID rows are rejected regardless of state (e.g. TIME_WAIT / orphaned TCBs).
        for state in 1..=12 {
            assert!(!should_include_tcp_row(state, 0));
        }

        // Active / transitioning states (SYN_SENT=3 ..= LAST_ACK=10) with real PID are included.
        for state in 3..=10 {
            assert!(should_include_tcp_row(state, 4200));
        }
    }

    #[test]
    fn tcp_and_udp_snapshots_ignore_zero_pid_rows_without_polluting_fallback() {
        let mut tcp = TcpTableSnapshot::default();
        let lip = Ipv4Addr::new(192, 168, 1, 10);
        let rip_old = Ipv4Addr::new(93, 184, 216, 34);
        let rip_new = Ipv4Addr::new(1, 1, 1, 1);

        // Stale pid=0 row (e.g. TIME_WAIT) inserted first must NOT poison exact/by_local/by_port_any.
        tcp.insert_row_with_time(lip, 50000, rip_old, 443, 0, 100);
        tcp.insert_row_with_time(Ipv4Addr::UNSPECIFIED, 50000, Ipv4Addr::UNSPECIFIED, 0, 0, 100);
        assert_eq!(tcp.lookup_owner(lip, 50000, rip_old, 443), None);
        assert_eq!(tcp.lookup_owner(lip, 50000, rip_new, 443), None);

        // Real process reusing local port 50000 resolves cleanly on both exact and fallback lookups.
        tcp.insert_row_with_time(lip, 50000, rip_new, 443, 4200, 200);
        assert_eq!(
            tcp.lookup_owner(lip, 50000, rip_new, 443),
            Some(SocketOwner {
                pid: 4200,
                create_time: 200
            })
        );
        assert_eq!(tcp.lookup(lip, 50000, rip_old, 80), Some(4200));

        let mut udp = UdpTableSnapshot::default();
        udp.insert_row_with_time(lip, 5353, 0, 100);
        udp.insert_row_with_time(Ipv4Addr::UNSPECIFIED, 5353, 0, 100);
        assert_eq!(udp.lookup_owner(lip, 5353), None);
        udp.insert_row_with_time(lip, 5353, 4300, 300);
        assert_eq!(udp.lookup(lip, 5353), Some(4300));
    }

    #[test]
    fn tcp_and_udp_snapshot_lookup_precedence() {
        let mut tcp = TcpTableSnapshot::default();
        let lip = Ipv4Addr::new(192, 168, 1, 10);
        let rip1 = Ipv4Addr::new(93, 184, 216, 34);
        let rip2 = Ipv4Addr::new(1, 1, 1, 1);

        tcp.insert_row_with_time(Ipv4Addr::UNSPECIFIED, 50000, Ipv4Addr::UNSPECIFIED, 0, 10, 111);
        tcp.insert_row_with_time(lip, 50000, rip1, 443, 20, 222);

        assert_eq!(
            tcp.lookup_owner(lip, 50000, rip1, 443),
            Some(SocketOwner {
                pid: 20,
                create_time: 222
            })
        );
        assert_eq!(tcp.lookup(lip, 50000, rip2, 443), Some(20));
        assert_eq!(
            tcp.lookup(Ipv4Addr::new(10, 0, 0, 2), 50000, rip2, 443),
            Some(10)
        );

        let mut udp = UdpTableSnapshot::default();
        udp.insert_row_with_time(Ipv4Addr::UNSPECIFIED, 5353, 30, 333);
        udp.insert_row_with_time(lip, 5353, 40, 444);
        assert_eq!(
            udp.lookup_owner(lip, 5353),
            Some(SocketOwner {
                pid: 40,
                create_time: 444
            })
        );
        assert_eq!(udp.lookup(Ipv4Addr::new(10, 0, 0, 2), 5353), Some(30));
    }
}
