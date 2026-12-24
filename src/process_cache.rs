use dashmap::DashMap;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Maximum ancestor hops walked during process-tree evaluation.
pub const MAX_TREE_DEPTH: usize = 32;

/// Normalized metadata for a running (or recently exited) process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    /// Windows FILETIME (100ns ticks since 1601-01-01), or 0 when unavailable.
    /// Used alongside `pid` to prevent PID reuse mismatches in process-tree checks.
    pub create_time: u64,
    /// Normalized full Win32 path (or executable name fallback when full path is inaccessible).
    pub image_path: String,
    /// Pre-lowercased path with `/` normalized to `\`.
    pub image_path_lower: String,
    /// Pre-lowercased executable filename (basename after the last `\`).
    pub exe_name_lower: String,
    /// Set when ETW `ProcessStop` is observed; kept briefly for parent-chain lookups before GC.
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
            exited_at: None,
        }
    }
}

/// Normalizes a Windows path: trims surrounding whitespace, strips extended-length `\\?\` prefix,
/// and converts forward slashes `/` to backslashes `\`.
pub fn normalize_windows_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let replaced = trimmed.replace('/', "\\");
    if let Some(stripped) = replaced.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        replaced
    }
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
    pub etw_starts: u64,
    pub etw_stops: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
}

/// L3 process metadata cache hydrated by an initial ToolHelp snapshot and kept fresh
/// in real time by ETW (`Microsoft-Windows-Kernel-Process`).
pub struct ProcessCache {
    entries: DashMap<u32, ProcessInfo>,
    etw_starts: AtomicU64,
    etw_stops: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
}

impl Default for ProcessCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessCache {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
            etw_starts: AtomicU64::new(0),
            etw_stops: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
        }
    }

    pub fn upsert(&self, info: ProcessInfo) {
        if let Some(existing) = self.entries.get(&info.pid) {
            // Avoid overwriting a newer active process incarnation with an older out-of-order event.
            if existing.exited_at.is_none()
                && existing.create_time != 0
                && info.create_time != 0
                && info.create_time < existing.create_time
            {
                return;
            }
        }
        self.entries.insert(info.pid, info);
    }

    pub fn record_etw_start(&self, info: ProcessInfo) {
        self.etw_starts.fetch_add(1, Ordering::Relaxed);
        self.upsert(info);
    }

    /// Marks `pid` as exited unless the cached record belongs to a newer process incarnation.
    pub fn mark_exited(&self, pid: u32, create_time: u64) {
        self.etw_stops.fetch_add(1, Ordering::Relaxed);
        if let Some(mut entry) = self.entries.get_mut(&pid) {
            if entry.create_time != 0 && create_time != 0 && entry.create_time != create_time {
                // Delayed ProcessStop for an older incarnation after PID reuse; ignore.
                return;
            }
            if entry.exited_at.is_none() {
                entry.exited_at = Some(Instant::now());
            }
        }
    }

    /// Returns metadata for an active (non-exited) process, updating hit/miss counters.
    pub fn get_active(&self, pid: u32) -> Option<ProcessInfo> {
        if let Some(entry) = self.entries.get(&pid) {
            if entry.exited_at.is_none() {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(entry.clone());
            }
        }
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Returns metadata regardless of exited status (used for walking ancestor chains
    /// when a short-lived launcher parent has already exited).
    pub fn get_any(&self, pid: u32) -> Option<ProcessInfo> {
        self.entries.get(&pid).map(|e| e.clone())
    }

    /// Walks `[self, parent, grandparent, ...]` starting from `start_info`, guarding against
    /// cycles, excessive depth, and PID reuse (`parent.create_time > child.create_time`).
    pub fn collect_lineage_from(&self, start_info: ProcessInfo, max_depth: usize) -> Vec<ProcessInfo> {
        let limit = max_depth.max(1);
        let mut chain = Vec::with_capacity(limit.min(8));
        let mut seen = HashSet::with_capacity(limit.min(8));
        seen.insert(start_info.pid);
        chain.push(start_info);

        while chain.len() < limit {
            let child = chain.last().unwrap();
            let ppid = child.ppid;
            if ppid == 0 || ppid == child.pid || !seen.insert(ppid) {
                break;
            }
            let Some(parent) = self.get_any(ppid) else {
                break;
            };
            // PID reuse check: a genuine parent cannot have been created after its child.
            if parent.create_time != 0
                && child.create_time != 0
                && parent.create_time > child.create_time
            {
                break;
            }
            chain.push(parent);
        }

        chain
    }

    /// Reclaims exited process records older than `grace` to keep cache memory bounded.
    pub fn gc_exited(&self, grace: Duration) -> usize {
        let now = Instant::now();
        let before = self.entries.len();
        self.entries.retain(|_, info| match info.exited_at {
            Some(exited_at) => now.saturating_duration_since(exited_at) < grace,
            None => true,
        });
        before.saturating_sub(self.entries.len())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn stats(&self) -> ProcessCacheStats {
        ProcessCacheStats {
            entries: self.entries.len(),
            etw_starts: self.etw_starts.load(Ordering::Relaxed),
            etw_stops: self.etw_stops.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
        }
    }
}

#[cfg(windows)]
mod win_etw {
    use super::{ProcessCache, ProcessInfo};
    use anyhow::{anyhow, Context, Result};
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};
    use tracing::{debug, info, warn};
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, FILETIME, HANDLE,
    };
    use windows::Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
        CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
        EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
        EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
        PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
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

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    /// Queries full Win32 image path and creation FILETIME for `pid`.
    pub fn query_process_image_path_and_time(pid: u32) -> Option<(String, u64)> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()? };
        let _guard = HandleGuard(handle);

        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let path_ok = unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
            .is_ok()
        };
        if !path_ok {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);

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

        Some((path, create_time))
    }

    /// Populates `cache` with all currently running processes via `CreateToolhelp32Snapshot`.
    pub fn hydrate_from_snapshot(cache: &ProcessCache) -> Result<usize> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .context("CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) failed")?;
        let _guard = HandleGuard(snap);

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut count = 0usize;
        if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;
                if pid != 0 {
                    let (image_path, create_time) = query_process_image_path_and_time(pid)
                        .unwrap_or_else(|| {
                            let nul = entry
                                .szExeFile
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(entry.szExeFile.len());
                            (String::from_utf16_lossy(&entry.szExeFile[..nul]), 0)
                        });
                    cache.upsert(ProcessInfo::new(pid, ppid, create_time, image_path));
                    count += 1;
                }
                if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        Ok(count)
    }

    fn encode_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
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
        let cache = unsafe { &*(rec.UserContext as *const ProcessCache) };
        let event_id = rec.EventHeader.EventDescriptor.Id;
        let data = if rec.UserData.is_null() || rec.UserDataLength == 0 {
            &[][..]
        } else {
            unsafe {
                std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize)
            }
        };

        match event_id {
            EVENT_ID_PROCESS_START if data.len() >= 16 => {
                let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                let etw_create_time = u64::from_le_bytes([
                    data[4], data[5], data[6], data[7], data[8], data[9], data[10], data[11],
                ]);
                let ppid = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
                if pid == 0 {
                    return;
                }
                if let Some((path, win32_create_time)) = query_process_image_path_and_time(pid) {
                    let create_time = if etw_create_time != 0 {
                        etw_create_time
                    } else {
                        win32_create_time
                    };
                    cache.record_etw_start(ProcessInfo::new(pid, ppid, create_time, path));
                }
            }
            EVENT_ID_PROCESS_STOP if data.len() >= 12 => {
                let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                let create_time = u64::from_le_bytes([
                    data[4], data[5], data[6], data[7], data[8], data[9], data[10], data[11],
                ]);
                if pid != 0 {
                    cache.mark_exited(pid, create_time);
                }
            }
            _ => {}
        }
    }

    /// Manages a real-time ETW consumer session for `Microsoft-Windows-Kernel-Process`.
    pub struct EtwProcessMonitor {
        session_wide: Vec<u16>,
        trace_handle: PROCESSTRACE_HANDLE,
        worker: Option<JoinHandle<()>>,
    }

    impl EtwProcessMonitor {
        pub fn start(cache: Arc<ProcessCache>) -> Result<Self> {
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
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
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

            let ctx_ptr = Arc::into_raw(cache);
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

            let ctx_addr = ctx_ptr as usize;
            let worker = thread::Builder::new()
                .name("l3-etw-process-cache".to_owned())
                .spawn(move || {
                    let handles = [trace_handle];
                    let res = unsafe { ProcessTrace(&handles, None, None) };
                    if res != ERROR_SUCCESS {
                        debug!("ETW ProcessTrace exited with WIN32_ERROR({})", res.0);
                    }
                    // Reclaim the Arc passed via EVENT_TRACE_LOGFILEW.Context once callbacks cease.
                    unsafe {
                        let _ = Arc::from_raw(ctx_addr as *const ProcessCache);
                    }
                })
                .map_err(|err| {
                    unsafe {
                        let _ = CloseTrace(trace_handle);
                        let _ = Arc::from_raw(ctx_ptr);
                    }
                    stop_session_by_name(&session_wide);
                    anyhow!("failed to spawn ETW consumer thread: {err}")
                })?;

            info!("L3 ETW process cache active (session='{SESSION_NAME}')");
            Ok(Self {
                session_wide,
                trace_handle,
                worker: Some(worker),
            })
        }

        pub fn shutdown(&mut self) {
            if self.worker.is_none() {
                return;
            }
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
}

#[cfg(windows)]
pub use win_etw::{hydrate_from_snapshot, query_process_image_path_and_time, EtwProcessMonitor};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_path_handles_slashes_and_extended_prefix() {
        assert_eq!(
            normalize_windows_path(r"\\?\C:/Program Files/App/curl.exe"),
            r"C:\Program Files\App\curl.exe"
        );
        assert_eq!(
            extract_exe_name(r"c:\program files\app\curl.exe"),
            "curl.exe"
        );
    }

    #[test]
    fn lineage_walks_parent_chain_and_stops_on_pid_reuse() {
        let cache = ProcessCache::new();
        cache.upsert(ProcessInfo::new(
            100,
            4,
            1000,
            r"C:\Apps\launcher.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            200,
            100,
            2000,
            r"C:\Apps\worker.exe".to_owned(),
        ));
        cache.upsert(ProcessInfo::new(
            300,
            200,
            3000,
            r"C:\Tools\curl.exe".to_owned(),
        ));

        let child = cache.get_active(300).unwrap();
        let chain = cache.collect_lineage_from(child, MAX_TREE_DEPTH);
        let pids: Vec<u32> = chain.iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![300, 200, 100]);

        // Simulate PID 100 being reused AFTER PID 200 started (create_time 9999 > 2000).
        cache.upsert(ProcessInfo::new(
            100,
            4,
            9999,
            r"C:\Apps\unrelated.exe".to_owned(),
        ));
        let child2 = cache.get_active(300).unwrap();
        let chain2 = cache.collect_lineage_from(child2, MAX_TREE_DEPTH);
        let pids2: Vec<u32> = chain2.iter().map(|p| p.pid).collect();
        assert_eq!(pids2, vec![300, 200]);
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
    fn delayed_process_stop_does_not_mark_reused_pid_exited() {
        let cache = ProcessCache::new();
        cache.record_etw_start(ProcessInfo::new(
            500,
            100,
            5000,
            r"C:\Apps\new_app.exe".to_owned(),
        ));
        // Delayed stop from older incarnation (create_time = 1000) must be ignored.
        cache.mark_exited(500, 1000);
        assert!(cache.get_active(500).is_some());

        // Matching incarnation stop marks exited, while get_any still sees it for tree checks.
        cache.mark_exited(500, 5000);
        assert!(cache.get_active(500).is_none());
        assert!(cache.get_any(500).is_some());

        // Zero grace GC reclaims the exited entry.
        assert_eq!(cache.gc_exited(Duration::ZERO), 1);
        assert!(cache.get_any(500).is_none());
    }
}
