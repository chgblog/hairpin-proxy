use crate::process::{PrecomputedDecision, RuleMatcher};
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Maximum ancestor hops walked during process-tree evaluation.
pub const MAX_TREE_DEPTH: usize = 32;

/// Default short TTL for ephemeral cache entries when ETW is disabled or unavailable.
pub const DEFAULT_NO_ETW_TTL: Duration = Duration::from_secs(2);

/// Composite key `(PID, ProcessCreationTime)` preventing Windows PID reuse mismatches
/// under high-frequency short-lived process workloads (e.g., scripted `curl.exe` loops).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessKey {
    pub pid: u32,
    /// Windows FILETIME (100ns ticks since 1601-01-01), or 0 when unavailable.
    pub create_time: u64,
}

/// Normalized metadata and precomputed routing decision for a running (or recently exited) process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    /// Windows FILETIME (100ns ticks since 1601-01-01), or 0 when unavailable.
    pub create_time: u64,
    /// Normalized full Win32 path (symlink-expanded when accessible; basename fallback otherwise).
    pub image_path: String,
    /// Pre-lowercased path with `/` normalized to `\` and `\\?\` stripped.
    pub image_path_lower: String,
    /// Pre-lowercased executable filename (basename after the last `\`).
    pub exe_name_lower: String,
    /// Precomputed rule engine outcome cached upon process start / hydration.
    pub decision: Option<PrecomputedDecision>,
    /// Set when ETW `ProcessStop` is observed; retained briefly for parent-chain & in-flight lookups before GC.
    pub exited_at: Option<Instant>,
}

impl ProcessInfo {
    pub fn new(pid: u32, ppid: u32, create_time: u64, image_path: String) -> Self {
        let normalized = normalize_windows_path(&image_path);
        let image_path_lower = normalized.to_lowercase();
        let exe_name_lower = extract_exe_name(&image_path_lower).to_owned();
        Self {
            pid,
            ppid,
            create_time,
            image_path: normalized,
            image_path_lower,
            exe_name_lower,
            decision: None,
            exited_at: None,
        }
    }

    /// Creates a `ProcessInfo` while attempting to resolve symlinks / junctions / `subst` drives.
    pub fn new_canonical(pid: u32, ppid: u32, create_time: u64, image_path: String) -> Self {
        let canonical = canonicalize_windows_path(&image_path);
        Self::new(pid, ppid, create_time, canonical)
    }

    pub fn key(&self) -> ProcessKey {
        ProcessKey {
            pid: self.pid,
            create_time: self.create_time,
        }
    }
}

#[derive(Debug, Clone)]
struct CacheRecord {
    info: ProcessInfo,
    cached_at: Instant,
}

/// Normalizes a Windows path: trims surrounding whitespace, converts `/` to `\`,
/// and strips extended-length `\\?\UNC\` / `\\?\` prefixes.
pub fn normalize_windows_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let replaced = trimmed.replace('/', "\\");
    if replaced.len() >= 8 && replaced[..8].eq_ignore_ascii_case(r"\\?\unc\") {
        format!(r"\\{}", &replaced[8..])
    } else if let Some(stripped) = replaced.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        replaced
    }
}

/// Returns `true` if an already-normalized Windows path refers to a UNC share (`\\server\share`),
/// Win32 device namespace (`\\.\...`), or NT network redirector path (`\Device\Mup\...` /
/// `\Device\LanmanRedirector\...`), where synchronous `std::fs::canonicalize` could block on SMB I/O.
pub(crate) fn is_unc_or_network_path(normalized: &str) -> bool {
    normalized.starts_with(r"\\")
        || normalized
            .get(..12)
            .is_some_and(|p| p.eq_ignore_ascii_case(r"\device\mup\"))
        || normalized
            .get(..25)
            .is_some_and(|p| p.eq_ignore_ascii_case(r"\device\lanmanredirector\"))
}

/// Expands symlinks, NTFS directory junctions, and `subst` virtual drives when the path
/// (or its nearest existing ancestor directory) exists on disk, then normalizes it (strips
/// `\\?\` and unifies separators to `\`).
///
/// Walking up to the nearest existing ancestor directory ensures rules targeting not-yet-created
/// files under a symlinked directory (e.g. `D:\LinkDir\venv\Scripts\python.exe`) canonicalize to
/// the same real path prefix that running processes will later resolve to.
/// Skips synchronous `std::fs::canonicalize` on UNC / network redirector paths to avoid SMB stalls.
/// Falls back cleanly to [`normalize_windows_path`] when no existing ancestor can be resolved.
pub fn canonicalize_windows_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let normalized = normalize_windows_path(trimmed);
    if is_unc_or_network_path(&normalized) {
        return normalized;
    }
    if looks_like_filesystem_path(trimmed) {
        if let Some(resolved) = canonicalize_existing_or_ancestor(Path::new(trimmed)) {
            return resolved;
        }
        // Only retry with the normalized form on Windows when stripping a verbatim prefix
        // (`\\?\` / `//?/`) can unlock Win32 `/` -> `\` translation (e.g. `\\?\C:/LinkDir/...`),
        // avoiding redundant filesystem or SMB timeout walks on normal paths.
        if cfg!(windows) && normalized != trimmed && has_extended_prefix(trimmed) {
            if let Some(resolved) = canonicalize_existing_or_ancestor(Path::new(&normalized)) {
                return resolved;
            }
        }
        return normalized;
    }
    normalized
}

fn has_extended_prefix(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(
        (chars.next(), chars.next(), chars.next(), chars.next()),
        (Some('\\' | '/'), Some('\\' | '/'), Some('?'), Some('\\' | '/'))
    )
}

fn is_unrecoverable_canonicalize_err(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        // Stop walking immediately on unreachable network/SMB errors so an offline UNC rule
        // does not incur repeated multi-second timeouts for every path segment.
        matches!(
            err.raw_os_error(),
            Some(53 | 64 | 67 | 121 | 1231 | 1232 | 1326)
        )
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

fn canonicalize_existing_or_ancestor(path: &Path) -> Option<String> {
    match std::fs::canonicalize(path) {
        Ok(resolved) => return Some(normalize_windows_path(&resolved.to_string_lossy())),
        Err(err) if is_unrecoverable_canonicalize_err(&err) => return None,
        Err(_) => {}
    }

    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        tail.push(name);
        match std::fs::canonicalize(parent) {
            Ok(mut resolved) => {
                // Only treat an existing ancestor as a base prefix if it is a directory;
                // if it is a regular file (or symlink to a file), keep walking up.
                if resolved.is_dir() {
                    for component in tail.into_iter().rev() {
                        resolved.push(component);
                    }
                    return Some(normalize_windows_path(&resolved.to_string_lossy()));
                }
            }
            Err(err) if is_unrecoverable_canonicalize_err(&err) => return None,
            Err(_) => {}
        }
        cur = parent;
    }

    None
}

fn looks_like_filesystem_path(s: &str) -> bool {
    s.contains('\\') || s.contains('/') || s.contains(':')
}

/// Extracts the basename (after the last `\`) from an already-normalized path.
pub fn extract_exe_name(normalized_path: &str) -> &str {
    normalized_path
        .rsplit('\\')
        .next()
        .unwrap_or(normalized_path)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessCacheStats {
    pub entries: usize,
    pub active_pids: usize,
    pub etw_starts: u64,
    pub etw_stops: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub precomputed_decisions: u64,
}

/// L3 real-time process metadata and precomputed rule-decision cache.
///
/// Keyed by `(PID, ProcessCreationTime)` (`ProcessKey`) so short-lived process PID reuse
/// never overwrites an exited parent record or misattributes in-flight connections.
///
/// When `etw_active` is `false` (`--no-etw` or ETW startup/runtime failure), the cache
/// operates in fail-safe degraded mode: entries are short-TTL (`no_etw_ttl`), must be
/// verified against live `GetProcessTimes` on hit, and are automatically swept by `gc_exited`
/// even when `mark_exited` is never called.
pub struct ProcessCache {
    /// Primary `ProcessMap` keyed by `(PID, ProcessCreationTime)`.
    records: DashMap<ProcessKey, CacheRecord>,
    /// Fast secondary index: `PID -> active ProcessCreationTime`.
    active_pid: DashMap<u32, u64>,
    /// Secondary history index: `PID -> sorted list of known ProcessCreationTime`s.
    pid_history: DashMap<u32, Vec<u64>>,
    /// Whether a live ETW `ProcessStart`/`ProcessStop` stream is currently maintaining this cache.
    etw_active: AtomicBool,
    /// Maximum lifetime for ephemeral entries when ETW is inactive.
    no_etw_ttl: Duration,
    etw_starts: AtomicU64,
    etw_stops: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    precomputed_decisions: AtomicU64,
}

impl Default for ProcessCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessCache {
    pub fn new() -> Self {
        Self::with_no_etw_ttl(DEFAULT_NO_ETW_TTL)
    }

    pub fn with_no_etw_ttl(no_etw_ttl: Duration) -> Self {
        Self {
            records: DashMap::new(),
            active_pid: DashMap::new(),
            pid_history: DashMap::new(),
            etw_active: AtomicBool::new(false),
            no_etw_ttl,
            etw_starts: AtomicU64::new(0),
            etw_stops: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            precomputed_decisions: AtomicU64::new(0),
        }
    }

    pub fn set_etw_active(&self, active: bool) {
        self.etw_active.store(active, Ordering::Release);
    }

    pub fn is_etw_active(&self) -> bool {
        self.etw_active.load(Ordering::Acquire)
    }

    pub fn no_etw_ttl(&self) -> Duration {
        self.no_etw_ttl
    }

    /// Inserts or updates a process record keyed by `(pid, create_time)` without precomputing rules.
    pub fn upsert(&self, info: ProcessInfo) {
        let key = info.key();
        let pid = info.pid;
        let create_time = info.create_time;
        let is_active = info.exited_at.is_none();

        // Atomically preserve any already-recorded `exited_at` if an older out-of-order refresh arrives.
        let inserted = match self.records.entry(key) {
            Entry::Occupied(mut occ) => {
                if occ.get().info.exited_at.is_some() && is_active {
                    false
                } else {
                    occ.insert(CacheRecord {
                        info,
                        cached_at: Instant::now(),
                    });
                    true
                }
            }
            Entry::Vacant(vac) => {
                vac.insert(CacheRecord {
                    info,
                    cached_at: Instant::now(),
                });
                true
            }
        };
        if !inserted {
            return;
        }

        {
            let mut times = self.pid_history.entry(pid).or_default();
            if let Err(pos) = times.binary_search(&create_time) {
                times.insert(pos, create_time);
            }
        }

        if is_active {
            self.active_pid
                .entry(pid)
                .and_modify(|existing_ct| {
                    let older =
                        *existing_ct != 0 && create_time != 0 && create_time < *existing_ct;
                    if !older {
                        *existing_ct = create_time;
                    }
                })
                .or_insert(create_time);
        }
    }

    /// Inserts a short-TTL record in non-ETW degraded mode.
    ///
    /// - Refuses entries with `create_time == 0` because they cannot be verified against PID reuse.
    /// - Evicts any prior incarnation of `info.pid` first so `pid_history` stays bounded without ETW.
    pub fn upsert_ephemeral(&self, info: ProcessInfo) {
        if info.create_time == 0 || info.exited_at.is_some() {
            return;
        }
        self.evict_pid(info.pid);
        self.upsert(info);
    }

    /// Inserts `info` into `ProcessMap` and immediately precomputes its rule decision
    /// (including O(1) parent inheritance via `(ppid, parent_create_time)`).
    pub fn upsert_and_precompute(
        &self,
        mut info: ProcessInfo,
        matcher: &RuleMatcher,
    ) -> PrecomputedDecision {
        let parent_decision = self.resolve_parent_decision(info.ppid, info.create_time, matcher);
        let decision = matcher.evaluate_with_parent(&info, parent_decision);
        info.decision = Some(decision);
        self.precomputed_decisions.fetch_add(1, Ordering::Relaxed);
        self.upsert(info);
        decision
    }

    /// Records an ETW `ProcessStart` event without rule precomputation.
    pub fn record_etw_start(&self, info: ProcessInfo) {
        self.etw_starts.fetch_add(1, Ordering::Relaxed);
        self.upsert(info);
    }

    /// Records an ETW `ProcessStart` event and immediately precomputes & caches its rule decision.
    pub fn record_etw_start_precompute(
        &self,
        info: ProcessInfo,
        matcher: &RuleMatcher,
    ) -> PrecomputedDecision {
        self.etw_starts.fetch_add(1, Ordering::Relaxed);
        self.upsert_and_precompute(info, matcher)
    }

    /// Computes and caches the rule decision for an existing record (e.g. if it was inserted
    /// before rules were attached), resolving missing ancestor decisions lazily if needed.
    pub fn precompute_for_key(
        &self,
        key: ProcessKey,
        matcher: &RuleMatcher,
    ) -> Option<PrecomputedDecision> {
        let info = self.records.get(&key).map(|e| e.info.clone())?;
        if let Some(dec) = info.decision {
            return Some(dec);
        }
        let parent_decision = self.resolve_parent_decision(info.ppid, info.create_time, matcher);
        let decision = matcher.evaluate_with_parent(&info, parent_decision);
        if let Some(mut entry) = self.records.get_mut(&key) {
            entry.info.decision = Some(decision);
        }
        self.precomputed_decisions.fetch_add(1, Ordering::Relaxed);
        Some(decision)
    }

    /// Recomputes precomputed decisions for every cached process in parent-before-child order.
    pub fn recompute_all(&self, matcher: &RuleMatcher) {
        let mut all: Vec<ProcessInfo> = self
            .records
            .iter()
            .map(|e| e.value().info.clone())
            .collect();
        sort_processes_parent_first(&mut all);

        // Clear stale decisions first so parents always supply fresh propagation flags.
        for mut entry in self.records.iter_mut() {
            entry.info.decision = None;
        }
        for info in all {
            let key = info.key();
            let parent_decision =
                self.resolve_parent_decision(info.ppid, info.create_time, matcher);
            let decision = matcher.evaluate_with_parent(&info, parent_decision);
            if let Some(mut entry) = self.records.get_mut(&key) {
                entry.info.decision = Some(decision);
            }
            self.precomputed_decisions.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Removes all cached incarnations of `pid` from primary and secondary indices.
    pub fn evict_pid(&self, pid: u32) {
        if let Some((_, active_ct)) = self.active_pid.remove(&pid) {
            self.records.remove(&ProcessKey {
                pid,
                create_time: active_ct,
            });
        }
        if let Some((_, times)) = self.pid_history.remove(&pid) {
            for ct in times {
                self.records.remove(&ProcessKey {
                    pid,
                    create_time: ct,
                });
            }
        }
    }

    /// Drops all cached process records and secondary indices.
    pub fn clear(&self) {
        self.records.clear();
        self.active_pid.clear();
        self.pid_history.clear();
    }

    /// Marks the exact `(pid, create_time)` incarnation as exited.
    /// Delayed `ProcessStop` events for an older incarnation never disturb a reused PID's active entry.
    pub fn mark_exited(&self, pid: u32, create_time: u64) {
        self.etw_stops.fetch_add(1, Ordering::Relaxed);

        let target_ct = if create_time != 0 {
            create_time
        } else {
            match self.active_pid.get(&pid).map(|v| *v) {
                Some(ct) => ct,
                None => return,
            }
        };

        let key = ProcessKey {
            pid,
            create_time: target_ct,
        };
        let mut marked = false;
        if let Some(mut entry) = self.records.get_mut(&key) {
            if entry.info.exited_at.is_none() {
                entry.info.exited_at = Some(Instant::now());
            }
            marked = true;
        } else if create_time != 0 {
            // If the entry was hydrated with `create_time == 0` (fallback path), mark that incarnation.
            let zero_key = ProcessKey {
                pid,
                create_time: 0,
            };
            if let Some(mut entry) = self.records.get_mut(&zero_key) {
                if entry.info.exited_at.is_none() {
                    entry.info.exited_at = Some(Instant::now());
                }
                marked = true;
            }
        }

        if marked {
            // Atomic remove_if prevents TOCTOU deletion if a reused PID was inserted concurrently.
            self.active_pid.remove_if(&pid, |_, ct| {
                *ct == target_ct || (*ct == 0 && create_time != 0)
            });
        }
    }

    /// Direct O(1) lookup by exact `(PID, ProcessCreationTime)` key.
    pub fn get_by_key(&self, key: ProcessKey) -> Option<ProcessInfo> {
        self.records.get(&key).map(|e| e.info.clone())
    }

    /// Returns metadata for the currently active (non-exited) incarnation of `pid`.
    pub fn get_active(&self, pid: u32) -> Option<ProcessInfo> {
        if let Some(ct) = self.active_pid.get(&pid).map(|v| *v) {
            let key = ProcessKey {
                pid,
                create_time: ct,
            };
            if let Some(entry) = self.records.get(&key) {
                if entry.info.exited_at.is_none() {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Some(entry.info.clone());
                }
            }
        }
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Verified short-TTL lookup for non-ETW mode (`--no-etw` or ETW failure).
    ///
    /// Returns a cached entry only if:
    /// 1. The entry is active, has a non-zero `create_time`, and is strictly younger than `no_etw_ttl`.
    /// 2. `query_create_time(pid)` confirms the live OS process still has the exact same `create_time`.
    ///
    /// On expiry, missing live process, or PID-reuse mismatch, immediately evicts `pid` from the cache.
    pub fn get_verified_for_non_etw<F>(
        &self,
        pid: u32,
        query_create_time: F,
    ) -> Option<ProcessInfo>
    where
        F: FnOnce(u32) -> Option<u64>,
    {
        let active_ct = match self.active_pid.get(&pid).map(|v| *v) {
            Some(ct) => ct,
            None => {
                self.cache_misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };

        let key = ProcessKey {
            pid,
            create_time: active_ct,
        };
        let cached = self.records.get(&key).map(|e| e.value().clone());
        let Some(rec) = cached else {
            self.evict_pid(pid);
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };

        if rec.info.exited_at.is_some()
            || rec.info.create_time == 0
            || rec.cached_at.elapsed() >= self.no_etw_ttl
        {
            self.evict_pid(pid);
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        match query_create_time(pid) {
            Some(live_ct) if live_ct != 0 && live_ct == rec.info.create_time => {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                Some(rec.info)
            }
            _ => {
                self.evict_pid(pid);
                self.cache_misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Time-aware lookup for an L2 socket owner `(pid, conn_create_time)` in ETW mode.
    ///
    /// - Fast path: if the active incarnation started at or before `conn_create_time` (or
    ///   `conn_create_time == 0`), returns it in O(1).
    /// - PID-reuse / short-lived exit path: if `pid` has already exited or been reused by a
    ///   newer process (`active.create_time > conn_create_time`), selects the cached incarnation
    ///   with the latest `proc.create_time <= conn_create_time` from `(PID, CreateTime)` history.
    pub fn get_for_connection(&self, pid: u32, conn_create_time: u64) -> Option<ProcessInfo> {
        if conn_create_time == 0 {
            return self.get_active(pid);
        }

        if let Some(active_ct) = self.active_pid.get(&pid).map(|v| *v) {
            if active_ct == 0 || active_ct <= conn_create_time {
                let key = ProcessKey {
                    pid,
                    create_time: active_ct,
                };
                if let Some(entry) = self.records.get(&key) {
                    if entry.info.exited_at.is_none() {
                        self.cache_hits.fetch_add(1, Ordering::Relaxed);
                        return Some(entry.info.clone());
                    }
                }
            }
        }

        if let Some(matched) = self.find_latest_not_after(pid, conn_create_time) {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Some(matched);
        }

        self.cache_misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Returns metadata for the latest known incarnation of `pid` regardless of exit status.
    pub fn get_any(&self, pid: u32) -> Option<ProcessInfo> {
        if let Some(ct) = self.active_pid.get(&pid).map(|v| *v) {
            if let Some(entry) = self.records.get(&ProcessKey {
                pid,
                create_time: ct,
            }) {
                return Some(entry.info.clone());
            }
        }
        let latest_ct = self
            .pid_history
            .get(&pid)
            .and_then(|times| times.last().copied())?;
        self.records
            .get(&ProcessKey {
                pid,
                create_time: latest_ct,
            })
            .map(|e| e.info.clone())
    }

    /// Finds the exact `(ppid, parent_create_time)` parent incarnation that could have spawned
    /// a child created at `child_create_time` (guarding against PID reuse of `ppid`).
    pub fn find_parent_for(&self, ppid: u32, child_create_time: u64) -> Option<ProcessInfo> {
        if ppid == 0 {
            return None;
        }
        if child_create_time == 0 {
            return self.get_any(ppid);
        }
        self.find_latest_not_after(ppid, child_create_time)
    }

    fn find_latest_not_after(&self, pid: u32, max_create_time: u64) -> Option<ProcessInfo> {
        let candidate_cts: Vec<u64> = self
            .pid_history
            .get(&pid)
            .map(|times| times.clone())
            .unwrap_or_default();
        // `pid_history` is kept sorted ascending; scan from newest to oldest.
        for ct in candidate_cts.into_iter().rev() {
            if ct == 0 || ct <= max_create_time {
                if let Some(entry) = self.records.get(&ProcessKey {
                    pid,
                    create_time: ct,
                }) {
                    return Some(entry.info.clone());
                }
            }
        }
        None
    }

    fn resolve_parent_decision(
        &self,
        ppid: u32,
        child_create_time: u64,
        matcher: &RuleMatcher,
    ) -> Option<PrecomputedDecision> {
        let mut parent = self.find_parent_for(ppid, child_create_time)?;
        if let Some(dec) = parent.decision {
            return Some(dec);
        }
        // Parent was inserted without precomputation: walk up to `MAX_TREE_DEPTH` once and cache.
        let lineage = self.collect_lineage_from(parent.clone(), MAX_TREE_DEPTH);
        let mut upstream: Option<PrecomputedDecision> = None;
        for ancestor in lineage.into_iter().rev() {
            let dec = match ancestor.decision {
                Some(existing) => existing,
                None => {
                    let computed = matcher.evaluate_with_parent(&ancestor, upstream);
                    if let Some(mut entry) = self.records.get_mut(&ancestor.key()) {
                        entry.info.decision = Some(computed);
                    }
                    self.precomputed_decisions.fetch_add(1, Ordering::Relaxed);
                    computed
                }
            };
            upstream = Some(dec);
            if ancestor.key() == parent.key() {
                parent.decision = Some(dec);
            }
        }
        parent.decision
    }

    /// Walks `[self, parent, grandparent, ...]` starting from `start_info`, using `(PID, CreateTime)`
    /// matching so reused parent PIDs never corrupt the ancestor chain.
    pub fn collect_lineage_from(
        &self,
        start_info: ProcessInfo,
        max_depth: usize,
    ) -> Vec<ProcessInfo> {
        let limit = max_depth.max(1);
        let mut chain = Vec::with_capacity(limit.min(8));
        let mut seen = HashSet::with_capacity(limit.min(8));
        seen.insert(start_info.key());
        chain.push(start_info);

        while chain.len() < limit {
            let child = chain.last().unwrap();
            let ppid = child.ppid;
            if ppid == 0 || ppid == child.pid {
                break;
            }
            let Some(parent) = self.find_parent_for(ppid, child.create_time) else {
                break;
            };
            if !seen.insert(parent.key()) {
                break;
            }
            chain.push(parent);
        }

        chain
    }

    fn prune_secondary_indices_for_key(&self, key: ProcessKey) {
        // Atomic shard-locked retain + empty-removal prevents TOCTOU loss of a concurrently
        // inserted reused PID between unlocking `get_mut`/`get` and calling `remove`.
        self.pid_history.remove_if_mut(&key.pid, |_, times| {
            times.retain(|&ct| ct != key.create_time);
            times.is_empty()
        });
        self.active_pid
            .remove_if(&key.pid, |_, ct| *ct == key.create_time);
    }

    /// Reclaims exited `(PID, CreateTime)` records older than `grace` and prunes secondary indices.
    /// When ETW is inactive (`!is_etw_active()`), also reclaims all entries older than `no_etw_ttl`
    /// so `ProcessCache` never leaks memory without `ProcessStop` notifications.
    pub fn gc_exited(&self, grace: Duration) -> usize {
        let now = Instant::now();
        let etw_active = self.is_etw_active();
        let ttl = self.no_etw_ttl;
        let mut removed_keys = Vec::new();
        self.records.retain(|key, rec| {
            let expired_by_exit = rec
                .info
                .exited_at
                .is_some_and(|exited_at| now.saturating_duration_since(exited_at) >= grace);
            let expired_by_ttl = !etw_active && now.saturating_duration_since(rec.cached_at) >= ttl;
            if expired_by_exit || expired_by_ttl {
                removed_keys.push(*key);
                false
            } else {
                true
            }
        });

        for key in &removed_keys {
            self.prune_secondary_indices_for_key(*key);
        }

        removed_keys.len()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn stats(&self) -> ProcessCacheStats {
        ProcessCacheStats {
            entries: self.records.len(),
            active_pids: self.active_pid.len(),
            etw_starts: self.etw_starts.load(Ordering::Relaxed),
            etw_stops: self.etw_stops.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            precomputed_decisions: self.precomputed_decisions.load(Ordering::Relaxed),
        }
    }
}

/// Orders processes so parents are evaluated before children (important during startup hydration).
pub(crate) fn sort_processes_parent_first(items: &mut Vec<ProcessInfo>) {
    // Primary sort by creation time handles almost all parent-before-child ordering cleanly.
    items.sort_by_key(|p| (p.create_time, p.pid));

    // Secondary topological pass for entries where `create_time == 0` (e.g. protected system processes).
    let index_by_pid: HashMap<u32, usize> = items
        .iter()
        .enumerate()
        .map(|(idx, p)| (p.pid, idx))
        .collect();
    let mut visited = vec![0u8; items.len()]; // 0 = unvisited, 1 = visiting, 2 = done
    let mut order = Vec::with_capacity(items.len());

    fn dfs(
        idx: usize,
        items: &[ProcessInfo],
        index_by_pid: &HashMap<u32, usize>,
        visited: &mut [u8],
        order: &mut Vec<usize>,
    ) {
        if visited[idx] != 0 {
            return;
        }
        visited[idx] = 1;
        let ppid = items[idx].ppid;
        if ppid != 0 && ppid != items[idx].pid {
            if let Some(&p_idx) = index_by_pid.get(&ppid) {
                let p_ct = items[p_idx].create_time;
                let c_ct = items[idx].create_time;
                if p_ct == 0 || c_ct == 0 || p_ct <= c_ct {
                    dfs(p_idx, items, index_by_pid, visited, order);
                }
            }
        }
        visited[idx] = 2;
        order.push(idx);
    }

    for i in 0..items.len() {
        dfs(i, items, &index_by_pid, &mut visited, &mut order);
    }

    let mut slots: Vec<Option<ProcessInfo>> = items.drain(..).map(Some).collect();
    for idx in order {
        if let Some(p) = slots[idx].take() {
            items.push(p);
        }
    }
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawProcessStartFields {
    pub pid: u32,
    pub create_time: u64,
    pub ppid: u32,
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawProcessStopFields {
    pub pid: u32,
    pub create_time: u64,
}

/// Parses `Microsoft-Windows-Kernel-Process` Event ID 1 (`ProcessStart`) raw payload
/// according to `EventDescriptor.Version`:
/// - v0/v1/v2: `[0..4] ProcessID`, `[4..12] CreateTime`, `[12..16] ParentProcessID`
/// - v3/v4+:   `[0..4] ProcessID`, `[4..12] ProcessSequenceNumber`, `[12..20] CreateTime`, `[20..24] ParentProcessID`
#[cfg(any(windows, test))]
pub(crate) fn parse_raw_process_start(version: u8, data: &[u8]) -> Option<RawProcessStartFields> {
    if data.len() < 4 {
        return None;
    }
    let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let ct_off = if version >= 3 { 12 } else { 4 };
    let ppid_off = ct_off + 8;

    let create_time = if data.len() >= ct_off + 8 {
        u64::from_le_bytes(data[ct_off..ct_off + 8].try_into().ok()?)
    } else {
        0
    };
    let ppid = if data.len() >= ppid_off + 4 {
        u32::from_le_bytes(data[ppid_off..ppid_off + 4].try_into().ok()?)
    } else {
        0
    };

    Some(RawProcessStartFields {
        pid,
        create_time,
        ppid,
    })
}

/// Parses `Microsoft-Windows-Kernel-Process` Event ID 2 (`ProcessStop`) raw payload
/// according to `EventDescriptor.Version`:
/// - v0/v1: `[0..4] ProcessID`, `[4..12] CreateTime`
/// - v2+:   `[0..4] ProcessID`, `[4..12] ProcessSequenceNumber`, `[12..20] CreateTime`
#[cfg(any(windows, test))]
pub(crate) fn parse_raw_process_stop(version: u8, data: &[u8]) -> Option<RawProcessStopFields> {
    if data.len() < 4 {
        return None;
    }
    let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let ct_off = if version >= 2 { 12 } else { 4 };

    let create_time = if data.len() >= ct_off + 8 {
        u64::from_le_bytes(data[ct_off..ct_off + 8].try_into().ok()?)
    } else {
        0
    };

    Some(RawProcessStopFields { pid, create_time })
}

#[cfg(any(windows, test))]
fn is_dos_or_unc_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with(r"\\")
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\')
}

/// Converts a kernel MUP UNC path (`\Device\Mup\server\share\app.exe`) directly to a Win32
/// UNC path (`\\server\share\app.exe`) without triggering a DOS device cache miss/refresh.
#[cfg(any(windows, test))]
pub(crate) fn nt_mup_path_to_unc(nt_path: &str) -> Option<String> {
    let prefix = nt_path.get(..12)?;
    if !prefix.eq_ignore_ascii_case(r"\device\mup\") {
        return None;
    }
    let rest = &nt_path[12..];
    if rest.is_empty() || rest.starts_with(';') || rest.starts_with('\\') {
        return None;
    }
    Some(format!(r"\\{rest}"))
}

/// Maps an NT device path (e.g. `\Device\HarddiskVolume3\Windows\System32\curl.exe`)
/// to a Win32 drive path (`C:\Windows\System32\curl.exe`) using pre-sorted `(device, drive_letter)` pairs.
#[cfg(any(windows, test))]
pub(crate) fn match_dos_device_mapping(
    mappings: &[(String, char)],
    nt_path: &str,
) -> Option<String> {
    for (dev, letter) in mappings {
        if dev.is_empty() || nt_path.len() < dev.len() {
            continue;
        }
        let boundary_ok = nt_path.len() == dev.len()
            || nt_path.as_bytes().get(dev.len()) == Some(&b'\\');
        if boundary_ok
            && nt_path.is_char_boundary(dev.len())
            && nt_path[..dev.len()].eq_ignore_ascii_case(dev)
        {
            return Some(format!("{letter}:{}", &nt_path[dev.len()..]));
        }
    }
    None
}

/// Resolves `(image_path, create_time, ppid)` for an ETW `ProcessStart` event without
/// ever pairing a reused PID's live Win32 image path with an older event's `CreateTime`.
///
/// Strategy:
/// 1. Fast zero-`OpenProcess` path: if ETW already provides a resolved DOS/UNC `etw_image_path`
///    along with non-zero `etw_create_time` and `etw_ppid`, use it directly.
/// 2. Otherwise query live Win32 metadata via `query_live(pid)` and accept it ONLY when
///    `etw_create_time == 0` or `win32_ct != 0 && win32_ct == etw_create_time`.
/// 3. On mismatch (high-speed PID reuse) or `OpenProcess` failure, discard live Win32 metadata
///    and fall back to the event's own `etw_image_path` if available, or return `None`.
#[cfg(any(windows, test))]
pub(crate) fn resolve_etw_start_metadata<F>(
    pid: u32,
    etw_create_time: u64,
    etw_ppid: u32,
    etw_image_path: Option<String>,
    query_live: F,
) -> Option<(String, u64, u32)>
where
    F: FnOnce(u32) -> Option<(String, u64, u32)>,
{
    let etw_path_is_dos = etw_image_path.as_deref().is_some_and(is_dos_or_unc_path);

    if etw_path_is_dos && etw_create_time != 0 && etw_ppid != 0 {
        return etw_image_path.map(|p| (p, etw_create_time, etw_ppid));
    }

    if let Some((win32_path, win32_ct, win32_ppid)) = query_live(pid) {
        let ct_verified = etw_create_time == 0 || (win32_ct != 0 && win32_ct == etw_create_time);
        if ct_verified {
            let ct = if etw_create_time != 0 {
                etw_create_time
            } else {
                win32_ct
            };
            let ppid = if etw_ppid != 0 { etw_ppid } else { win32_ppid };
            return Some((win32_path, ct, ppid));
        }
    }

    etw_image_path.map(|path| (path, etw_create_time, etw_ppid))
}

#[cfg(windows)]
mod win_etw {
    use super::{
        canonicalize_windows_path, match_dos_device_mapping, normalize_windows_path,
        nt_mup_path_to_unc, parse_raw_process_start, parse_raw_process_stop,
        resolve_etw_start_metadata, sort_processes_parent_first, ProcessCache, ProcessInfo,
    };
    use crate::process::RuleMatcher;
    use anyhow::{anyhow, Context, Result};
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::sync::{Arc, OnceLock, RwLock};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};
    use tracing::{debug, info, warn};
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, FILETIME,
        HANDLE,
    };
    use windows::Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
        TdhGetProperty, TdhGetPropertySize, CONTROLTRACE_HANDLE,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
        EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
        PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
        PROPERTY_DATA_DESCRIPTOR, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// `Microsoft-Windows-Kernel-Process` provider GUID `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`.
    const KERNEL_PROCESS_PROVIDER: GUID =
        GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
    /// `WINEVENT_KEYWORD_PROCESS` (process start/stop events only, avoiding thread/image noise).
    const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;
    const EVENT_ID_PROCESS_START: u16 = 1;
    const EVENT_ID_PROCESS_STOP: u16 = 2;
    const SESSION_NAME: &str = "hairpin-proxy-etw-process";
    const MAX_WIN32_PATH_CHARS: usize = 32_768;
    const DOS_DEVICE_REFRESH_COOLDOWN: Duration = Duration::from_secs(5);

    struct DosDeviceCacheState {
        mappings: Vec<(String, char)>,
        refreshed_at: Instant,
    }

    static DOS_DEVICE_CACHE: OnceLock<RwLock<DosDeviceCacheState>> = OnceLock::new();

    #[repr(C)]
    struct ProcessBasicInformation {
        exit_status: i32,
        peb_base_address: *mut c_void,
        affinity_mask: usize,
        base_priority: i32,
        unique_process_id: usize,
        inherited_from_unique_process_id: usize,
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process_handle: *mut c_void,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn QueryDosDeviceW(
            device_name: *const u16,
            target_path: *mut u16,
            max_chars: u32,
        ) -> u32;
    }

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    struct EtwContext {
        cache: Arc<ProcessCache>,
        matcher: Arc<RuleMatcher>,
    }

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    fn query_full_image_name(handle: HANDLE) -> Option<String> {
        let mut cap = 512usize;
        loop {
            let mut buf = vec![0u16; cap];
            let mut len = buf.len() as u32;
            let res = unsafe {
                QueryFullProcessImageNameW(
                    handle,
                    PROCESS_NAME_WIN32,
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                )
            };
            match res {
                Ok(()) => return Some(String::from_utf16_lossy(&buf[..len as usize])),
                Err(err) if err.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                    if cap >= MAX_WIN32_PATH_CHARS {
                        return None;
                    }
                    cap = (cap * 2).min(MAX_WIN32_PATH_CHARS);
                }
                Err(_) => return None,
            }
        }
    }

    fn query_parent_pid(handle: HANDLE) -> u32 {
        let mut pbi = ProcessBasicInformation {
            exit_status: 0,
            peb_base_address: core::ptr::null_mut(),
            affinity_mask: 0,
            base_priority: 0,
            unique_process_id: 0,
            inherited_from_unique_process_id: 0,
        };
        let mut ret_len: u32 = 0;
        let status = unsafe {
            NtQueryInformationProcess(
                handle.0,
                0, // ProcessBasicInformation
                (&mut pbi as *mut ProcessBasicInformation).cast::<c_void>(),
                size_of::<ProcessBasicInformation>() as u32,
                &mut ret_len,
            )
        };
        if status >= 0 {
            pbi.inherited_from_unique_process_id as u32
        } else {
            0
        }
    }

    /// Lightweight query returning only the creation FILETIME (`OpenProcess` + `GetProcessTimes`)
    /// for `pid`, used in non-ETW mode to verify cached PIDs have not been reused.
    pub fn query_process_create_time(pid: u32) -> Option<u64> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()? };
        let _guard = HandleGuard(handle);

        let mut create_ft = FILETIME::default();
        let mut exit_ft = FILETIME::default();
        let mut kernel_ft = FILETIME::default();
        let mut user_ft = FILETIME::default();
        let ok = unsafe {
            GetProcessTimes(
                handle,
                &mut create_ft,
                &mut exit_ft,
                &mut kernel_ft,
                &mut user_ft,
            )
            .is_ok()
        };
        if !ok {
            return None;
        }
        let ct = filetime_to_u64(create_ft);
        (ct != 0).then_some(ct)
    }

    fn query_process_metadata_inner(pid: u32, canonicalize: bool) -> Option<(String, u64, u32)> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()? };
        let _guard = HandleGuard(handle);

        let raw_path = query_full_image_name(handle)?;
        let path = if canonicalize {
            canonicalize_windows_path(&raw_path)
        } else {
            normalize_windows_path(&raw_path)
        };

        let mut create_ft = FILETIME::default();
        let mut exit_ft = FILETIME::default();
        let mut kernel_ft = FILETIME::default();
        let mut user_ft = FILETIME::default();
        let create_time = unsafe {
            if GetProcessTimes(
                handle,
                &mut create_ft,
                &mut exit_ft,
                &mut kernel_ft,
                &mut user_ft,
            )
            .is_ok()
            {
                filetime_to_u64(create_ft)
            } else {
                0
            }
        };

        let ppid = query_parent_pid(handle);
        Some((path, create_time, ppid))
    }

    /// Queries symlink-expanded full Win32 image path, creation FILETIME, and ParentPID for `pid`.
    pub fn query_process_metadata(pid: u32) -> Option<(String, u64, u32)> {
        query_process_metadata_inner(pid, true)
    }

    /// Queries full Win32 image path (normalized in memory without synchronous `std::fs::canonicalize`
    /// disk/network I/O), creation FILETIME, and ParentPID for `pid`.
    /// Used inside the single-threaded ETW `ProcessTrace` callback so slow disks or mapped/UNC
    /// network shares cannot stall event consumption and cause kernel buffer drops.
    fn query_process_metadata_no_io(pid: u32) -> Option<(String, u64, u32)> {
        query_process_metadata_inner(pid, false)
    }

    /// Queries symlink-expanded full Win32 image path and creation FILETIME for `pid`.
    pub fn query_process_image_path_and_time(pid: u32) -> Option<(String, u64)> {
        query_process_metadata(pid).map(|(path, ct, _)| (path, ct))
    }

    fn build_dos_device_mappings() -> Vec<(String, char)> {
        let mut mappings = Vec::new();
        let mut target_buf = [0u16; 512];
        for letter in b'A'..=b'Z' {
            let dos_wide = [letter as u16, b':' as u16, 0u16];
            let len = unsafe {
                QueryDosDeviceW(
                    dos_wide.as_ptr(),
                    target_buf.as_mut_ptr(),
                    target_buf.len() as u32,
                )
            };
            if len == 0 {
                continue;
            }
            let valid_len = (len as usize).min(target_buf.len());
            let nul = target_buf[..valid_len]
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(valid_len);
            let dev = String::from_utf16_lossy(&target_buf[..nul]);
            if !dev.is_empty() {
                mappings.push((dev, letter as char));
            }
        }
        // Sort longest device prefix first so more specific mappings win.
        mappings.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        mappings
    }

    /// Converts an NT device path (e.g. `\Device\HarddiskVolume3\Windows\System32\curl.exe`)
    /// from ETW `ImageName` into a Win32 drive path (`C:\Windows\System32\curl.exe`) or UNC path.
    /// Caches DOS device mappings in memory and refreshes at most once per cooldown on miss.
    fn nt_device_path_to_dos_path(nt_path: &str) -> String {
        if !nt_path.starts_with('\\') || nt_path.starts_with(r"\\") {
            return nt_path.to_owned();
        }
        if let Some(unc) = nt_mup_path_to_unc(nt_path) {
            return unc;
        }
        let cache = DOS_DEVICE_CACHE.get_or_init(|| {
            RwLock::new(DosDeviceCacheState {
                mappings: build_dos_device_mappings(),
                refreshed_at: Instant::now(),
            })
        });

        let should_refresh = {
            let guard = cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(dos) = match_dos_device_mapping(&guard.mappings, nt_path) {
                return dos;
            }
            guard.refreshed_at.elapsed() >= DOS_DEVICE_REFRESH_COOLDOWN
        };

        if should_refresh {
            let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
            if let Some(dos) = match_dos_device_mapping(&guard.mappings, nt_path) {
                return dos;
            }
            if guard.refreshed_at.elapsed() >= DOS_DEVICE_REFRESH_COOLDOWN {
                guard.mappings = build_dos_device_mappings();
                guard.refreshed_at = Instant::now();
                if let Some(dos) = match_dos_device_mapping(&guard.mappings, nt_path) {
                    return dos;
                }
            }
        }

        nt_path.to_owned()
    }

    /// Populates `cache` with all currently running processes via `CreateToolhelp32Snapshot`,
    /// ordered parent-before-child, and precomputes rule decisions for each process.
    pub fn hydrate_from_snapshot(cache: &ProcessCache, matcher: &RuleMatcher) -> Result<usize> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .context("CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) failed")?;
        let _guard = HandleGuard(snap);

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut hydrated = Vec::new();
        if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let snap_ppid = entry.th32ParentProcessID;
                if pid != 0 {
                    let (image_path, create_time, ppid) = query_process_metadata(pid)
                        .map(|(path, ct, queried_ppid)| {
                            let effective_ppid = if snap_ppid != 0 {
                                snap_ppid
                            } else {
                                queried_ppid
                            };
                            (path, ct, effective_ppid)
                        })
                        .unwrap_or_else(|| {
                            let nul = entry
                                .szExeFile
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(entry.szExeFile.len());
                            (
                                String::from_utf16_lossy(&entry.szExeFile[..nul]),
                                0,
                                snap_ppid,
                            )
                        });
                    hydrated.push(ProcessInfo::new(pid, ppid, create_time, image_path));
                }
                if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                    break;
                }
            }
        }

        sort_processes_parent_first(&mut hydrated);
        let count = hydrated.len();
        for info in hydrated {
            cache.upsert_and_precompute(info, matcher);
        }
        Ok(count)
    }

    fn encode_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    const PROP_PROCESS_ID: &[u16] = &[
        b'P' as u16, b'r' as u16, b'o' as u16, b'c' as u16, b'e' as u16, b's' as u16,
        b's' as u16, b'I' as u16, b'D' as u16, 0,
    ];
    const PROP_CREATE_TIME: &[u16] = &[
        b'C' as u16, b'r' as u16, b'e' as u16, b'a' as u16, b't' as u16, b'e' as u16,
        b'T' as u16, b'i' as u16, b'm' as u16, b'e' as u16, 0,
    ];
    const PROP_PARENT_PROCESS_ID: &[u16] = &[
        b'P' as u16, b'a' as u16, b'r' as u16, b'e' as u16, b'n' as u16, b't' as u16,
        b'P' as u16, b'r' as u16, b'o' as u16, b'c' as u16, b'e' as u16, b's' as u16,
        b's' as u16, b'I' as u16, b'D' as u16, 0,
    ];
    const PROP_IMAGE_NAME: &[u16] = &[
        b'I' as u16, b'm' as u16, b'a' as u16, b'g' as u16, b'e' as u16, b'N' as u16,
        b'a' as u16, b'm' as u16, b'e' as u16, 0,
    ];

    fn tdh_read_u32(record: *const EVENT_RECORD, prop_wide: &[u16]) -> Option<u32> {
        let desc = [PROPERTY_DATA_DESCRIPTOR {
            PropertyName: prop_wide.as_ptr() as u64,
            ArrayIndex: u32::MAX,
            Reserved: 0,
        }];
        let mut buf = [0u8; 4];
        let status = unsafe { TdhGetProperty(record, None, &desc, &mut buf) };
        if status == ERROR_SUCCESS.0 {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        }
    }

    fn tdh_read_u64(record: *const EVENT_RECORD, prop_wide: &[u16]) -> Option<u64> {
        let desc = [PROPERTY_DATA_DESCRIPTOR {
            PropertyName: prop_wide.as_ptr() as u64,
            ArrayIndex: u32::MAX,
            Reserved: 0,
        }];
        let mut buf = [0u8; 8];
        let status = unsafe { TdhGetProperty(record, None, &desc, &mut buf) };
        if status == ERROR_SUCCESS.0 {
            Some(u64::from_le_bytes(buf))
        } else {
            None
        }
    }

    fn tdh_read_string(record: *const EVENT_RECORD, prop_wide: &[u16]) -> Option<String> {
        let desc = [PROPERTY_DATA_DESCRIPTOR {
            PropertyName: prop_wide.as_ptr() as u64,
            ArrayIndex: u32::MAX,
            Reserved: 0,
        }];
        let mut size: u32 = 0;
        let status = unsafe { TdhGetPropertySize(record, None, &desc, &mut size) };
        if status != ERROR_SUCCESS.0 || size == 0 || size > 65_536 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let status = unsafe { TdhGetProperty(record, None, &desc, &mut buf) };
        if status != ERROR_SUCCESS.0 {
            return None;
        }
        // `ProcessStart.ImageName` is UTF-16LE (`win:UnicodeString`); handle ANSI fallback if odd.
        if buf.len() >= 2 && buf.len() % 2 == 0 {
            let units: Vec<u16> = buf
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            if !units.is_empty() {
                return Some(String::from_utf16_lossy(&units));
            }
        }
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let s = String::from_utf8_lossy(&buf[..nul]).into_owned();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    fn alloc_trace_properties(session_wide: &[u16]) -> Vec<u64> {
        let name_bytes = session_wide.len() * size_of::<u16>();
        let total_bytes = size_of::<EVENT_TRACE_PROPERTIES>() + name_bytes;
        let words = total_bytes.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; words];
        let props = unsafe { &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
        props.Wnode.BufferSize = (buf.len() * size_of::<u64>()) as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        // ClientContext = 2 requests system FILETIME timestamps matching GetProcessTimes.
        props.Wnode.ClientContext = 2;
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        // Explicitly request 1s flush interval (ETW minimum; matches Windows real-time default).
        props.FlushTimer = 1;
        props.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        buf
    }

    fn stop_session_by_name(session_wide: &[u16]) {
        let mut props_buf = alloc_trace_properties(session_wide);
        unsafe {
            let _ = ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                PCWSTR(session_wide.as_ptr()),
                props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
    }

    unsafe extern "system" fn etw_event_record_callback(record: *mut EVENT_RECORD) {
        if record.is_null() {
            return;
        }
        let rec = unsafe { &*record };
        if rec.UserContext.is_null() {
            return;
        }
        let ctx = unsafe { &*(rec.UserContext as *const EtwContext) };
        let event_id = rec.EventHeader.EventDescriptor.Id;
        let version = rec.EventHeader.EventDescriptor.Version;
        let data = if rec.UserData.is_null() || rec.UserDataLength == 0 {
            &[][..]
        } else {
            unsafe {
                std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize)
            }
        };

        match event_id {
            EVENT_ID_PROCESS_START => {
                // Version-agnostic TDH property parsing with version-aware raw-offset fallback.
                let raw_fallback = parse_raw_process_start(version, data);
                let pid = tdh_read_u32(record, PROP_PROCESS_ID)
                    .or_else(|| raw_fallback.map(|r| r.pid));
                let Some(pid) = pid else {
                    return;
                };
                if pid == 0 {
                    return;
                }

                let etw_create_time = tdh_read_u64(record, PROP_CREATE_TIME)
                    .or_else(|| raw_fallback.map(|r| r.create_time))
                    .unwrap_or(0);

                let etw_ppid = tdh_read_u32(record, PROP_PARENT_PROCESS_ID)
                    .or_else(|| raw_fallback.map(|r| r.ppid))
                    .unwrap_or(0);

                // Never call synchronous `std::fs::canonicalize` (CreateFileW + GetFinalPathNameByHandleW)
                // inside the single-threaded ETW consumer callback: slow disks, sleeping USB drives,
                // mapped network drives, or UNC shares would stall `ProcessTrace` and cause kernel
                // buffer drops. Kernel-provided `ImageName` and `QueryFullProcessImageNameW` already
                // carry the resolved image section path, so pure in-memory normalization suffices here.
                let etw_image_path = tdh_read_string(record, PROP_IMAGE_NAME).and_then(|raw_img| {
                    let dos_path = nt_device_path_to_dos_path(&raw_img);
                    let normalized = normalize_windows_path(&dos_path);
                    (!normalized.is_empty()).then_some(normalized)
                });

                let Some((path, create_time, ppid)) = resolve_etw_start_metadata(
                    pid,
                    etw_create_time,
                    etw_ppid,
                    etw_image_path,
                    query_process_metadata_no_io,
                ) else {
                    return;
                };

                ctx.cache.record_etw_start_precompute(
                    ProcessInfo::new(pid, ppid, create_time, path),
                    &ctx.matcher,
                );
            }
            EVENT_ID_PROCESS_STOP => {
                let raw_fallback = parse_raw_process_stop(version, data);
                let pid = tdh_read_u32(record, PROP_PROCESS_ID)
                    .or_else(|| raw_fallback.map(|r| r.pid));
                let Some(pid) = pid else {
                    return;
                };
                if pid == 0 {
                    return;
                }
                let create_time = tdh_read_u64(record, PROP_CREATE_TIME)
                    .or_else(|| raw_fallback.map(|r| r.create_time))
                    .unwrap_or(0);
                ctx.cache.mark_exited(pid, create_time);
            }
            _ => {}
        }
    }

    /// Manages a real-time ETW consumer session for `Microsoft-Windows-Kernel-Process`.
    pub struct EtwProcessMonitor {
        cache: Arc<ProcessCache>,
        session_wide: Vec<u16>,
        trace_handle: PROCESSTRACE_HANDLE,
        worker: Option<JoinHandle<()>>,
    }

    impl EtwProcessMonitor {
        pub fn start(cache: Arc<ProcessCache>, matcher: Arc<RuleMatcher>) -> Result<Self> {
            let session_wide = encode_wide_nul(SESSION_NAME);
            // Clean up any stale session left by an unclean previous exit.
            stop_session_by_name(&session_wide);

            let mut props_buf = alloc_trace_properties(&session_wide);
            let mut control_handle = CONTROLTRACE_HANDLE::default();
            let mut status = unsafe {
                StartTraceW(
                    &mut control_handle,
                    PCWSTR(session_wide.as_ptr()),
                    props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                )
            };
            if status == ERROR_ALREADY_EXISTS {
                stop_session_by_name(&session_wide);
                props_buf = alloc_trace_properties(&session_wide);
                status = unsafe {
                    StartTraceW(
                        &mut control_handle,
                        PCWSTR(session_wide.as_ptr()),
                        props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                    )
                };
            }
            if status != ERROR_SUCCESS {
                return Err(anyhow!(
                    "StartTraceW failed with WIN32_ERROR({})",
                    status.0
                ));
            }

            let enable_status = unsafe {
                EnableTraceEx2(
                    control_handle,
                    &KERNEL_PROCESS_PROVIDER,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                    TRACE_LEVEL_INFORMATION as u8,
                    WINEVENT_KEYWORD_PROCESS,
                    0,
                    0,
                    None,
                )
            };
            if enable_status != ERROR_SUCCESS {
                stop_session_by_name(&session_wide);
                return Err(anyhow!(
                    "EnableTraceEx2(Microsoft-Windows-Kernel-Process) failed with WIN32_ERROR({})",
                    enable_status.0
                ));
            }

            let cache_for_monitor = Arc::clone(&cache);
            let ctx_ptr = Arc::into_raw(Arc::new(EtwContext { cache, matcher }));
            let mut open_name = session_wide.clone();
            let mut logfile = EVENT_TRACE_LOGFILEW::default();
            logfile.LoggerName = PWSTR(open_name.as_mut_ptr());
            logfile.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(etw_event_record_callback);
            logfile.Context = ctx_ptr as *mut c_void;

            let trace_handle = unsafe { OpenTraceW(&mut logfile) };
            if trace_handle.Value == u64::MAX {
                unsafe {
                    let _ = Arc::from_raw(ctx_ptr);
                }
                stop_session_by_name(&session_wide);
                return Err(anyhow!("OpenTraceW failed for ETW session '{SESSION_NAME}'"));
            }

            // Mark ETW active before spawning the consumer thread so a rapid ProcessTrace exit
            // can cleanly flip `etw_active` back to `false` without racing with this store.
            cache_for_monitor.set_etw_active(true);

            let ctx_addr = ctx_ptr as usize;
            let worker = thread::Builder::new()
                .name("l3-etw-process-cache".to_owned())
                .spawn(move || {
                    let handles = [trace_handle];
                    let res = unsafe { ProcessTrace(&handles, None, None) };
                    if res != ERROR_SUCCESS {
                        debug!("ETW ProcessTrace exited with WIN32_ERROR({})", res.0);
                    }
                    // Reclaim the Arc passed via EVENT_TRACE_LOGFILEW.Context once callbacks cease,
                    // and degrade ProcessCache to verified short-TTL mode if ETW ended unexpectedly.
                    unsafe {
                        let ctx = Arc::from_raw(ctx_addr as *const EtwContext);
                        ctx.cache.set_etw_active(false);
                    }
                })
                .map_err(|err| {
                    cache_for_monitor.set_etw_active(false);
                    unsafe {
                        let _ = CloseTrace(trace_handle);
                        let _ = Arc::from_raw(ctx_ptr);
                    }
                    stop_session_by_name(&session_wide);
                    anyhow!("failed to spawn ETW consumer thread: {err}")
                })?;

            info!("L3 ETW process cache active (session='{SESSION_NAME}')");
            Ok(Self {
                cache: cache_for_monitor,
                session_wide,
                trace_handle,
                worker: Some(worker),
            })
        }

        pub fn shutdown(&mut self) {
            if self.worker.is_none() {
                return;
            }
            self.cache.set_etw_active(false);
            stop_session_by_name(&self.session_wide);
            unsafe {
                let _ = CloseTrace(self.trace_handle);
            }
            if let Some(handle) = self.worker.take() {
                if handle.join().is_err() {
                    warn!("ETW consumer thread panicked during shutdown");
                }
            }
        }
    }

    impl Drop for EtwProcessMonitor {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    #[cfg(test)]
    mod win_tests {
        use super::*;

        #[test]
        fn alloc_trace_properties_sets_realtime_mode_and_flush_timer() {
            let session_wide = encode_wide_nul(SESSION_NAME);
            let buf = alloc_trace_properties(&session_wide);
            let props = unsafe { &*(buf.as_ptr() as *const EVENT_TRACE_PROPERTIES) };
            assert_eq!(props.LogFileMode, EVENT_TRACE_REAL_TIME_MODE);
            assert_eq!(props.FlushTimer, 1);
            assert_eq!(props.Wnode.ClientContext, 2);
            assert_eq!(
                props.LoggerNameOffset,
                size_of::<EVENT_TRACE_PROPERTIES>() as u32
            );
        }
    }
}

#[cfg(windows)]
pub use win_etw::{
    hydrate_from_snapshot, query_process_create_time, query_process_image_path_and_time,
    query_process_metadata, EtwProcessMonitor,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::{RuleMatchReason, RuleSetConfig};

    #[test]
    fn normalize_path_handles_slashes_extended_and_unc_prefix() {
        assert_eq!(
            normalize_windows_path(r"\\?\C:/Program Files/App/curl.exe"),
            r"C:\Program Files\App\curl.exe"
        );
        assert_eq!(
            normalize_windows_path(r"\\?\UNC\fileserver\tools\python.exe"),
            r"\\fileserver\tools\python.exe"
        );
        assert_eq!(
            extract_exe_name(r"c:\program files\app\curl.exe"),
            "curl.exe"
        );
        assert!(has_extended_prefix(r"\\?\C:/Tools/app.exe"));
        assert!(has_extended_prefix("//?/C:/Tools/app.exe"));
        assert!(!has_extended_prefix(r"C:\Tools\app.exe"));
        assert!(!has_extended_prefix("中文"));
    }

    #[test]
    fn unc_and_network_paths_skip_canonicalize_and_convert_mup() {
        assert!(is_unc_or_network_path(r"\\fileserver\share\app.exe"));
        assert!(is_unc_or_network_path(
            &normalize_windows_path("//fileserver/share/app.exe")
        ));
        assert!(is_unc_or_network_path(&normalize_windows_path(
            r"\\?\UNC\fileserver\share\app.exe"
        )));
        assert!(is_unc_or_network_path(
            r"\Device\Mup\fileserver\share\app.exe"
        ));
        assert!(is_unc_or_network_path(
            r"\Device\LanmanRedirector\fileserver\share\app.exe"
        ));
        assert!(!is_unc_or_network_path(r"C:\Apps\app.exe"));
        assert!(!is_unc_or_network_path(&normalize_windows_path(
            r"\\?\C:\Apps\app.exe"
        )));
        assert!(!is_unc_or_network_path(r"\tmp\app"));

        // Must return immediately without touching SMB / network I/O for unreachable UNC hosts.
        assert_eq!(
            canonicalize_windows_path(r"\\nonexistent-unc-host.invalid\share\tools\app.exe"),
            r"\\nonexistent-unc-host.invalid\share\tools\app.exe"
        );
        assert_eq!(
            canonicalize_windows_path("//nonexistent-unc-host.invalid/share/tools/app.exe"),
            r"\\nonexistent-unc-host.invalid\share\tools\app.exe"
        );
        assert_eq!(
            canonicalize_windows_path(
                r"\\?\UNC\nonexistent-unc-host.invalid\share\tools\app.exe"
            ),
            r"\\nonexistent-unc-host.invalid\share\tools\app.exe"
        );

        assert_eq!(
            nt_mup_path_to_unc(r"\Device\Mup\fileserver\tools\python.exe"),
            Some(r"\\fileserver\tools\python.exe".to_owned())
        );
        assert_eq!(
            nt_mup_path_to_unc(r"\device\mup\fileserver\tools\python.exe"),
            Some(r"\\fileserver\tools\python.exe".to_owned())
        );
        assert_eq!(
            nt_mup_path_to_unc(r"\Device\Mup\;LanmanRedirector\;Z:0000\server\share\app.exe"),
            None
        );
        assert_eq!(nt_mup_path_to_unc(r"\Device\Mup\"), None);
        assert_eq!(
            nt_mup_path_to_unc(r"\Device\HarddiskVolume3\Windows\System32\curl.exe"),
            None
        );
    }

    #[test]
    fn composite_key_preserves_exited_parent_across_pid_reuse() {
        let cache = ProcessCache::new();
        cache.set_etw_active(true);
        let matcher = RuleMatcher::from_config_with_self_pid(
            9999,
            RuleSetConfig {
                include_exe: vec![r"D:\EnvA\python.exe".into()],
                inherit_children: true,
                ..Default::default()
            },
        );

        // Parent PID 100 (EnvA\python.exe, create_time=1000) starts and is precomputed as Proxy.
        let parent_dec = cache.record_etw_start_precompute(
            ProcessInfo::new(100, 4, 1000, r"D:\EnvA\python.exe".to_owned()),
            &matcher,
        );
        assert!(parent_dec.should_proxy);
        assert_eq!(parent_dec.reason, RuleMatchReason::ExactPath);

        // Child PID 200 (curl.exe, create_time=2000) starts under PID 100 -> inherits Proxy immediately.
        let child_dec = cache.record_etw_start_precompute(
            ProcessInfo::new(200, 100, 2000, r"C:\Windows\System32\curl.exe".to_owned()),
            &matcher,
        );
        assert!(child_dec.should_proxy);
        assert_eq!(child_dec.reason, RuleMatchReason::InheritedFromParent);

        // Parent PID 100 exits, then Windows immediately reuses PID 100 for unrelated notepad.exe (create_time=3000).
        cache.mark_exited(100, 1000);
        let reused_dec = cache.record_etw_start_precompute(
            ProcessInfo::new(100, 4, 3000, r"C:\Windows\System32\notepad.exe".to_owned()),
            &matcher,
        );
        assert!(!reused_dec.should_proxy);

        // Both incarnations coexist under distinct `(PID, CreateTime)` keys!
        assert!(cache
            .get_by_key(ProcessKey {
                pid: 100,
                create_time: 1000
            })
            .is_some());
        assert!(cache
            .get_by_key(ProcessKey {
                pid: 100,
                create_time: 3000
            })
            .is_some());

        // Time-aware connection lookup for a socket opened at T=1500 resolves the OLD EnvA\python.exe!
        let old_conn_proc = cache.get_for_connection(100, 1500).unwrap();
        assert_eq!(old_conn_proc.create_time, 1000);
        assert!(old_conn_proc.decision.unwrap().should_proxy);

        // Time-aware connection lookup for a socket opened at T=3500 resolves the NEW notepad.exe!
        let new_conn_proc = cache.get_for_connection(100, 3500).unwrap();
        assert_eq!(new_conn_proc.create_time, 3000);
        assert!(!new_conn_proc.decision.unwrap().should_proxy);

        // Child PID 200's lineage still resolves the original `(100, 1000)` parent, NOT `(100, 3000)`!
        let chain = cache.collect_lineage_from(cache.get_active(200).unwrap(), MAX_TREE_DEPTH);
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[1].create_time, 1000);
        assert_eq!(chain[1].image_path_lower, r"d:\enva\python.exe");

        // Grandchild PID 300 spawned by PID 200 STILL inherits Proxy in O(1)!
        let grandchild_dec = cache.record_etw_start_precompute(
            ProcessInfo::new(300, 200, 4000, r"C:\Tools\helper.exe".to_owned()),
            &matcher,
        );
        assert!(grandchild_dec.should_proxy);
        assert_eq!(grandchild_dec.reason, RuleMatchReason::InheritedFromParent);
    }

    #[test]
    fn lineage_stops_on_cycle_and_respects_max_depth() {
        let cache = ProcessCache::new();
        cache.upsert(ProcessInfo::new(10, 20, 0, r"C:\a.exe".to_owned()));
        cache.upsert(ProcessInfo::new(20, 10, 0, r"C:\b.exe".to_owned()));

        let start = cache.get_active(10).unwrap();
        let chain = cache.collect_lineage_from(start, MAX_TREE_DEPTH);
        assert_eq!(chain.len(), 2);

        let limited = cache.collect_lineage_from(cache.get_active(10).unwrap(), 1);
        assert_eq!(limited.len(), 1);
    }

    #[test]
    fn delayed_process_stop_does_not_mark_reused_pid_exited_and_gc_prunes_history() {
        let cache = ProcessCache::new();
        cache.set_etw_active(true);
        cache.record_etw_start(ProcessInfo::new(
            500,
            100,
            1000,
            r"C:\Apps\old_curl.exe".to_owned(),
        ));
        cache.record_etw_start(ProcessInfo::new(
            500,
            100,
            5000,
            r"C:\Apps\new_app.exe".to_owned(),
        ));

        // Delayed stop from older incarnation (create_time = 1000) only marks (500, 1000) exited.
        cache.mark_exited(500, 1000);
        let active = cache.get_active(500).unwrap();
        assert_eq!(active.create_time, 5000);

        // Zero grace GC reclaims ONLY the exited (500, 1000) incarnation.
        assert_eq!(cache.gc_exited(Duration::ZERO), 1);
        assert!(cache
            .get_by_key(ProcessKey {
                pid: 500,
                create_time: 1000
            })
            .is_none());
        assert!(cache.get_active(500).is_some());

        // Matching incarnation stop marks (500, 5000) exited, then GC reclaims it.
        cache.mark_exited(500, 5000);
        assert!(cache.get_active(500).is_none());
        assert!(cache.get_any(500).is_some());
        assert_eq!(cache.gc_exited(Duration::ZERO), 1);
        assert!(cache.get_any(500).is_none());
        assert!(cache.is_empty());
    }

    #[test]
    fn non_etw_verified_lookup_evicts_on_pid_reuse_and_expiry() {
        let cache = ProcessCache::with_no_etw_ttl(Duration::from_millis(30));
        assert!(!cache.is_etw_active());

        cache.upsert_ephemeral(ProcessInfo::new(
            4200,
            4,
            1000,
            r"D:\EnvA\curl.exe".to_owned(),
        ));

        // Matching live create_time hits within TTL.
        let hit = cache.get_verified_for_non_etw(4200, |_| Some(1000));
        assert!(hit.is_some());
        assert_eq!(hit.unwrap().exe_name_lower, "curl.exe");

        // PID reused by clash-verge.exe (create_time=2000) inside TTL window -> immediate miss + evict.
        assert!(cache.get_verified_for_non_etw(4200, |_| Some(2000)).is_none());
        assert!(cache.is_empty());
        assert_eq!(cache.stats().active_pids, 0);

        // Re-insert and verify TTL expiration also misses and evicts.
        cache.upsert_ephemeral(ProcessInfo::new(
            4200,
            4,
            2000,
            r"C:\Proxy\clash-verge.exe".to_owned(),
        ));
        std::thread::sleep(Duration::from_millis(80));
        assert!(cache.get_verified_for_non_etw(4200, |_| Some(2000)).is_none());
        assert!(cache.is_empty());
    }

    #[test]
    fn non_etw_gc_reclaims_unexited_entries_after_ttl_without_mark_exited() {
        let cache = ProcessCache::with_no_etw_ttl(Duration::from_millis(30));
        cache.upsert_ephemeral(ProcessInfo::new(
            1111,
            4,
            1000,
            r"C:\Apps\a.exe".to_owned(),
        ));
        cache.upsert_ephemeral(ProcessInfo::new(
            2222,
            4,
            2000,
            r"C:\Apps\b.exe".to_owned(),
        ));
        assert_eq!(cache.len(), 2);

        // Never call mark_exited(); wait past TTL and run gc_exited with a long exit grace.
        std::thread::sleep(Duration::from_millis(80));
        let removed = cache.gc_exited(Duration::from_secs(60));
        assert_eq!(removed, 2);
        assert!(cache.is_empty());
        assert_eq!(cache.stats().active_pids, 0);
        assert!(cache.get_any(1111).is_none());
        assert!(cache.get_any(2222).is_none());
    }

    #[test]
    fn upsert_ephemeral_ignores_zero_create_time_and_replaces_prior_incarnation() {
        let cache = ProcessCache::new();
        cache.upsert_ephemeral(ProcessInfo::new(3000, 4, 0, r"C:\Apps\unknown.exe".to_owned()));
        assert!(cache.is_empty());

        cache.upsert_ephemeral(ProcessInfo::new(3000, 4, 1000, r"C:\Apps\old.exe".to_owned()));
        cache.upsert_ephemeral(ProcessInfo::new(3000, 4, 2000, r"C:\Apps\new.exe".to_owned()));
        assert_eq!(cache.len(), 1);
        assert!(cache
            .get_by_key(ProcessKey {
                pid: 3000,
                create_time: 1000
            })
            .is_none());
        assert_eq!(cache.get_active(3000).unwrap().create_time, 2000);
    }

    #[test]
    fn recompute_all_handles_out_of_order_snapshot_parent_inheritance() {
        let cache = ProcessCache::new();
        // Insert child before parent (simulating unordered snapshot) with unknown create_time=0.
        cache.upsert(ProcessInfo::new(
            300,
            200,
            0,
            r"C:\Tools\curl.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            200,
            100,
            0,
            r"C:\Windows\System32\cmd.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            100,
            4,
            0,
            r"D:\WorkTools\launcher.exe".to_owned(),
        ));

        let matcher = RuleMatcher::from_config_with_self_pid(
            9999,
            RuleSetConfig {
                include_dir: vec![r"D:\WorkTools".into()],
                inherit_children: true,
                ..Default::default()
            },
        );

        cache.recompute_all(&matcher);
        assert!(cache.get_active(100).unwrap().decision.unwrap().should_proxy);
        assert!(cache.get_active(200).unwrap().decision.unwrap().should_proxy);
        assert!(cache.get_active(300).unwrap().decision.unwrap().should_proxy);
    }

    #[test]
    fn parse_raw_process_start_respects_version_offsets() {
        // v0 / v1 / v2: [0..4] PID, [4..12] CreateTime, [12..16] ParentPID (no ProcessSequenceNumber)
        let mut v2_buf = Vec::new();
        v2_buf.extend_from_slice(&4200u32.to_le_bytes());
        v2_buf.extend_from_slice(&133_500_000_000_000_000u64.to_le_bytes());
        v2_buf.extend_from_slice(&1000u32.to_le_bytes());
        for ver in [0u8, 1, 2] {
            let parsed = parse_raw_process_start(ver, &v2_buf).unwrap();
            assert_eq!(
                parsed,
                RawProcessStartFields {
                    pid: 4200,
                    create_time: 133_500_000_000_000_000,
                    ppid: 1000,
                }
            );
        }

        // v3 / v4+: [0..4] PID, [4..12] ProcessSequenceNumber, [12..20] CreateTime, [20..24] ParentPID
        let mut v3_buf = Vec::new();
        v3_buf.extend_from_slice(&4200u32.to_le_bytes());
        v3_buf.extend_from_slice(&987_654u64.to_le_bytes()); // ProcessSequenceNumber
        v3_buf.extend_from_slice(&133_600_000_000_000_000u64.to_le_bytes());
        v3_buf.extend_from_slice(&2048u32.to_le_bytes());
        for ver in [3u8, 4] {
            let parsed = parse_raw_process_start(ver, &v3_buf).unwrap();
            assert_eq!(
                parsed,
                RawProcessStartFields {
                    pid: 4200,
                    create_time: 133_600_000_000_000_000,
                    ppid: 2048,
                }
            );
        }

        // Truncated payloads degrade safely without panicking or misreading sequence number.
        assert!(parse_raw_process_start(3, &[1, 2, 3]).is_none());
        let short_v3 = parse_raw_process_start(3, &v3_buf[..16]).unwrap();
        assert_eq!(short_v3.pid, 4200);
        assert_eq!(short_v3.create_time, 0);
        assert_eq!(short_v3.ppid, 0);
    }

    #[test]
    fn parse_raw_process_stop_respects_version_offsets() {
        // v0 / v1: [0..4] PID, [4..12] CreateTime
        let mut v1_buf = Vec::new();
        v1_buf.extend_from_slice(&4200u32.to_le_bytes());
        v1_buf.extend_from_slice(&133_500_000_000_000_000u64.to_le_bytes());
        for ver in [0u8, 1] {
            let parsed = parse_raw_process_stop(ver, &v1_buf).unwrap();
            assert_eq!(
                parsed,
                RawProcessStopFields {
                    pid: 4200,
                    create_time: 133_500_000_000_000_000,
                }
            );
        }

        // v2+: [0..4] PID, [4..12] ProcessSequenceNumber, [12..20] CreateTime
        let mut v2_buf = Vec::new();
        v2_buf.extend_from_slice(&4200u32.to_le_bytes());
        v2_buf.extend_from_slice(&42u64.to_le_bytes()); // ProcessSequenceNumber
        v2_buf.extend_from_slice(&133_700_000_000_000_000u64.to_le_bytes());
        for ver in [2u8, 3] {
            let parsed = parse_raw_process_stop(ver, &v2_buf).unwrap();
            assert_eq!(
                parsed,
                RawProcessStopFields {
                    pid: 4200,
                    create_time: 133_700_000_000_000_000,
                }
            );
        }

        assert!(parse_raw_process_stop(2, &[0, 0]).is_none());
        let short_v2 = parse_raw_process_stop(2, &v2_buf[..12]).unwrap();
        assert_eq!(short_v2.pid, 4200);
        assert_eq!(short_v2.create_time, 0);
    }

    #[test]
    fn resolve_etw_start_metadata_prevents_pid_reuse_poisoning() {
        // 1. Fast zero-OpenProcess path when ETW ImageName is already a DOS path with CT & PPID.
        let mut live_called = false;
        let fast = resolve_etw_start_metadata(
            4200,
            1000,
            500,
            Some(r"D:\EnvA\curl.exe".to_owned()),
            |_| {
                live_called = true;
                Some((r"C:\Proxy\clash-verge.exe".to_owned(), 2000, 4))
            },
        );
        assert!(!live_called);
        assert_eq!(fast, Some((r"D:\EnvA\curl.exe".to_owned(), 1000, 500)));

        // 2. High-speed PID reuse when live query is needed (e.g. etw_ppid == 0):
        //    live Win32 metadata belongs to process B (ct=2000 != etw_ct=1000), so it MUST be rejected
        //    and fall back to process A's own ETW ImageName.
        let reused_with_img = resolve_etw_start_metadata(
            4200,
            1000,
            0,
            Some(r"D:\EnvA\curl.exe".to_owned()),
            |_| Some((r"C:\Proxy\clash-verge.exe".to_owned(), 2000, 888)),
        );
        assert_eq!(
            reused_with_img,
            Some((r"D:\EnvA\curl.exe".to_owned(), 1000, 0))
        );

        // 3. PID reuse with no ETW ImageName -> must return None rather than poisoning cache.
        let reused_no_img = resolve_etw_start_metadata(4200, 1000, 500, None, |_| {
            Some((r"C:\Proxy\clash-verge.exe".to_owned(), 2000, 888))
        });
        assert!(reused_no_img.is_none());

        // 4. Unverifiable live metadata (win32_ct == 0 while etw_create_time != 0) must also be rejected.
        let unverified_ct = resolve_etw_start_metadata(4200, 1000, 500, None, |_| {
            Some((r"C:\Proxy\clash-verge.exe".to_owned(), 0, 888))
        });
        assert!(unverified_ct.is_none());

        // 5. Verified match (win32_ct == etw_create_time) enriches missing ImageName & PPID.
        let matched = resolve_etw_start_metadata(4200, 1000, 0, None, |_| {
            Some((r"D:\EnvA\curl.exe".to_owned(), 1000, 500))
        });
        assert_eq!(matched, Some((r"D:\EnvA\curl.exe".to_owned(), 1000, 500)));

        // 6. When etw_create_time == 0, live Win32 create_time is adopted.
        let zero_etw_ct = resolve_etw_start_metadata(4200, 0, 500, None, |_| {
            Some((r"D:\EnvA\curl.exe".to_owned(), 1000, 999))
        });
        assert_eq!(
            zero_etw_ct,
            Some((r"D:\EnvA\curl.exe".to_owned(), 1000, 500))
        );
    }

    #[test]
    fn dos_device_mapping_respects_prefix_boundaries_and_longest_match() {
        let mut mappings = vec![
            (r"\Device\HarddiskVolume1".to_owned(), 'C'),
            (r"\Device\HarddiskVolume10".to_owned(), 'D'),
            (r"\Device\HarddiskVolume1\Sub".to_owned(), 'X'),
        ];
        mappings.sort_by(|a, b| b.0.len().cmp(&a.0.len()));

        // Volume10 must not be mis-matched by Volume1 prefix.
        assert_eq!(
            match_dos_device_mapping(&mappings, r"\Device\HarddiskVolume10\Tools\app.exe"),
            Some(r"D:\Tools\app.exe".to_owned())
        );
        // Longest prefix wins when nested.
        assert_eq!(
            match_dos_device_mapping(&mappings, r"\Device\HarddiskVolume1\Sub\bin\run.exe"),
            Some(r"X:\bin\run.exe".to_owned())
        );
        // Case-insensitive match.
        assert_eq!(
            match_dos_device_mapping(&mappings, r"\device\harddiskvolume1\Windows\curl.exe"),
            Some(r"C:\Windows\curl.exe".to_owned())
        );
        // Unknown device returns None.
        assert_eq!(
            match_dos_device_mapping(&mappings, r"\Device\Mup\server\share\app.exe"),
            None
        );
    }

    #[test]
    fn concurrent_gc_exited_and_mark_exited_never_drop_reused_pid_indices() {
        use std::sync::Arc;
        use std::thread;

        let cache = Arc::new(ProcessCache::new());
        cache.set_etw_active(true);

        let pids: Vec<u32> = (4000..4016).collect();
        let rounds = 400u64;
        let done = Arc::new(AtomicBool::new(false));

        let mut gc_handles = Vec::new();
        for _ in 0..2 {
            let c = Arc::clone(&cache);
            let d = Arc::clone(&done);
            gc_handles.push(thread::spawn(move || {
                while !d.load(Ordering::Acquire) {
                    let _ = c.gc_exited(Duration::ZERO);
                    thread::yield_now();
                }
            }));
        }

        // Simulate high-speed PID reuse: old incarnation exits while a new incarnation starts on
        // the same PID and GC concurrently prunes exited entries.
        for &pid in &pids {
            cache.record_etw_start(ProcessInfo::new(
                pid,
                4,
                1,
                format!(r"C:\Apps\proc_{pid}_1.exe"),
            ));
        }

        for r in 2..=rounds {
            for &pid in &pids {
                cache.mark_exited(pid, r - 1);
                cache.record_etw_start(ProcessInfo::new(
                    pid,
                    4,
                    r,
                    format!(r"C:\Apps\proc_{pid}_{r}.exe"),
                ));
            }
        }

        done.store(true, Ordering::Release);
        for h in gc_handles {
            h.join().unwrap();
        }

        // Final sweep should reclaim any remaining exited records while keeping every active latest
        // incarnation intact across `records`, `active_pid`, and `pid_history`.
        let _ = cache.gc_exited(Duration::ZERO);
        for &pid in &pids {
            let active = cache
                .get_active(pid)
                .unwrap_or_else(|| panic!("active_pid lost for reused PID {pid}"));
            assert_eq!(active.create_time, rounds);

            let by_conn = cache
                .get_for_connection(pid, rounds + 10)
                .unwrap_or_else(|| panic!("get_for_connection lost for reused PID {pid}"));
            assert_eq!(by_conn.create_time, rounds);

            let history = cache
                .pid_history
                .get(&pid)
                .unwrap_or_else(|| panic!("pid_history lost for reused PID {pid}"));
            assert_eq!(*history, vec![rounds]);
        }
        assert_eq!(cache.len(), pids.len());
        assert_eq!(cache.stats().active_pids, pids.len());
    }

    #[cfg(unix)]
    #[test]
    fn canonicalize_expands_symlinks_to_real_target() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!(
            "hairpin_proxy_symlink_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let real_file = base.join("real_python.exe");
        let link_file = base.join("link_python.exe");
        std::fs::write(&real_file, b"dummy").unwrap();
        symlink(&real_file, &link_file).unwrap();

        let resolved_link = canonicalize_windows_path(&link_file.to_string_lossy());
        let resolved_real = canonicalize_windows_path(&real_file.to_string_lossy());
        assert_eq!(resolved_link, resolved_real);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn canonicalize_expands_symlink_ancestor_for_nonexistent_target() {
        let base = std::env::temp_dir().join(format!(
            "hairpin_proxy_symlink_ancestor_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let real_dir = base.join("real_dir");
        let link_dir = base.join("link_dir");
        std::fs::create_dir_all(&real_dir).unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        #[cfg(windows)]
        if std::os::windows::fs::symlink_dir(&real_dir, &link_dir).is_err() {
            // On Windows without Developer Mode or Administrator privileges, symlink_dir fails with
            // ERROR_PRIVILEGE_NOT_HELD; skip symlink assertions rather than failing the test suite.
            let _ = std::fs::remove_dir_all(&base);
            return;
        }

        // 1. Single-level nonexistent file under a symlinked directory (e.g. D:\LinkDir\python.exe).
        let link_exe = link_dir.join("python.exe");
        let real_exe = real_dir.join("python.exe");
        let before_single = canonicalize_windows_path(&link_exe.to_string_lossy());
        std::fs::write(&real_exe, b"dummy").unwrap();
        let after_single = canonicalize_windows_path(&link_exe.to_string_lossy());
        assert_eq!(before_single, after_single);

        // 2. Multi-level nonexistent nested path (e.g. newly created venv under D:\LinkDir).
        let link_nested = link_dir.join("venv").join("Scripts").join("python.exe");
        let real_nested = real_dir.join("venv").join("Scripts").join("python.exe");
        let before_nested = canonicalize_windows_path(&link_nested.to_string_lossy());
        std::fs::create_dir_all(real_nested.parent().unwrap()).unwrap();
        std::fs::write(&real_nested, b"dummy").unwrap();
        let after_nested = canonicalize_windows_path(&link_nested.to_string_lossy());
        assert_eq!(before_nested, after_nested);

        // 3. Regular file (or file symlink) in an intermediate segment must not be treated as a
        //    directory prefix; canonicalization continues up to the enclosing real directory.
        let other_file = base.join("other_target.txt");
        std::fs::write(&other_file, b"other").unwrap();
        let file_link = real_dir.join("not_a_dir");
        #[cfg(unix)]
        let file_link_ok = {
            std::os::unix::fs::symlink(&other_file, &file_link).unwrap();
            true
        };
        #[cfg(windows)]
        let file_link_ok = std::os::windows::fs::symlink_file(&other_file, &file_link).is_ok();
        if file_link_ok {
            let under_file = link_dir.join("not_a_dir").join("python.exe");
            let expected_under_real = format!(
                r"{}\not_a_dir\python.exe",
                canonicalize_windows_path(&real_dir.to_string_lossy())
            );
            assert_eq!(
                canonicalize_windows_path(&under_file.to_string_lossy()),
                expected_under_real
            );
        }

        // 4. End-to-end ProcessRule match on Windows when target is created after rule parsing.
        #[cfg(windows)]
        {
            use crate::process::ProcessRule;
            let future_link = link_dir.join("future_venv").join("python.exe");
            let future_real = real_dir.join("future_venv").join("python.exe");
            let rule = ProcessRule::parse(&future_link.to_string_lossy()).unwrap();
            std::fs::create_dir_all(future_real.parent().unwrap()).unwrap();
            std::fs::write(&future_real, b"dummy").unwrap();
            assert!(rule.matches_path_str(&future_real.to_string_lossy()));
            assert!(rule.matches_path_str(&future_link.to_string_lossy()));
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
