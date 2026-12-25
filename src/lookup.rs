use crate::process::{
    ProcessTableProvider, Proto, RuleMatcher, SocketOwner, TcpTableSnapshot, UdpTableSnapshot,
};
use crate::process_cache::{ProcessCache, MAX_TREE_DEPTH};
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct LookupConfig {
    pub base_port: u16,
    pub shards: u16,
    pub max_queue_len: usize,
    pub max_batch: usize,
    pub max_retries: u8,
    /// Backoff delay before retrying a transient L2 socket-table miss via `Condvar::wait_timeout`.
    pub retry_backoff: Duration,
    pub max_pending_age: Duration,
}

impl LookupConfig {
    pub fn new(base_port: u16, shards: u16) -> Self {
        Self {
            base_port,
            shards: shards.max(1),
            max_queue_len: 2048,
            max_batch: 512,
            max_retries: 1,
            retry_backoff: Duration::from_millis(2),
            max_pending_age: Duration::from_millis(200),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LookupRequest {
    pub slot_id: usize,
    pub generation: u64,
    pub proto: Proto,
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub enqueued_at: Instant,
    pub retries: u8,
}

#[derive(Debug, Clone, Copy)]
struct DelayedRetry {
    retry_after: Instant,
    req: LookupRequest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveDecision {
    Proxy { proxy_port: u16 },
    Bypass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookupOutcome {
    pub slot_id: usize,
    pub generation: u64,
    pub decision: ResolveDecision,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LookupStatsSnapshot {
    pub submitted: u64,
    pub coalesced_batches: u64,
    pub tcp_snapshots: u64,
    pub udp_snapshots: u64,
    pub retries: u64,
    pub fail_open_drops: u64,
    pub pid_cache_hits: u64,
    pub etw_cache_hits: u64,
}

#[derive(Default)]
struct LookupStats {
    submitted: AtomicU64,
    coalesced_batches: AtomicU64,
    tcp_snapshots: AtomicU64,
    udp_snapshots: AtomicU64,
    retries: AtomicU64,
    fail_open_drops: AtomicU64,
    pid_cache_hits: AtomicU64,
    etw_cache_hits: AtomicU64,
}

impl LookupStats {
    fn snapshot(&self) -> LookupStatsSnapshot {
        LookupStatsSnapshot {
            submitted: self.submitted.load(Ordering::Relaxed),
            coalesced_batches: self.coalesced_batches.load(Ordering::Relaxed),
            tcp_snapshots: self.tcp_snapshots.load(Ordering::Relaxed),
            udp_snapshots: self.udp_snapshots.load(Ordering::Relaxed),
            retries: self.retries.load(Ordering::Relaxed),
            fail_open_drops: self.fail_open_drops.load(Ordering::Relaxed),
            pid_cache_hits: self.pid_cache_hits.load(Ordering::Relaxed),
            etw_cache_hits: self.etw_cache_hits.load(Ordering::Relaxed),
        }
    }
}

struct PendingState {
    queue: VecDeque<LookupRequest>,
    shutdown: bool,
}

struct LookupShared {
    pending: Mutex<PendingState>,
    cv: Condvar,
    ready: Mutex<VecDeque<LookupOutcome>>,
    has_ready: AtomicBool,
    stats: LookupStats,
}

/// L2 Deferred + Coalesced process ownership lookup engine.
///
/// Runs on a dedicated blocking OS thread (never starving Tokio workers) and drains
/// all queued requests into a single `GetExtendedTcpTable` / `GetExtendedUdpTable`
/// snapshot per burst, resolves `(PID, CreateTime)` precomputed rule decisions via
/// the L3 ETW `ProcessCache` (or verified short-TTL queries when ETW is inactive),
/// pushes `ResolveDecision` outcomes to the ready queue without mutating `NatTable`,
/// and signals the packet driver loop (the sole writer to L1 `NatTable`) to validate
/// slot generations, commit decisions, and batch-reinject deferred first packets.
pub struct CoalescedLookupEngine {
    shared: Arc<LookupShared>,
    max_queue_len: usize,
    worker: Option<JoinHandle<()>>,
}

impl CoalescedLookupEngine {
    pub fn spawn<P, W>(
        cfg: LookupConfig,
        matcher: Arc<RuleMatcher>,
        process_cache: Arc<ProcessCache>,
        provider: P,
        wake_driver: W,
    ) -> Result<Self>
    where
        P: ProcessTableProvider,
        W: Fn() + Send + 'static,
    {
        let shared = Arc::new(LookupShared {
            pending: Mutex::new(PendingState {
                queue: VecDeque::with_capacity(cfg.max_batch),
                shutdown: false,
            }),
            cv: Condvar::new(),
            ready: Mutex::new(VecDeque::with_capacity(cfg.max_batch)),
            has_ready: AtomicBool::new(false),
            stats: LookupStats::default(),
        });

        let shared_worker = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("l2-coalesced-lookup".to_owned())
            .spawn(move || {
                worker_loop(shared_worker, matcher, process_cache, cfg, provider, wake_driver);
            })
            .context("failed to spawn L2 coalesced lookup worker thread")?;

        Ok(Self {
            shared,
            max_queue_len: cfg.max_queue_len,
            worker: Some(worker),
        })
    }

    /// Non-blocking submission from the packet hot path.
    /// Returns `false` if the queue is full or shutting down (caller should fail-open).
    pub fn enqueue(&self, req: LookupRequest) -> bool {
        let was_empty = {
            let mut pending = self.shared.pending.lock().unwrap();
            if pending.shutdown {
                return false;
            }
            if pending.queue.len() >= self.max_queue_len {
                self.shared
                    .stats
                    .fail_open_drops
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            let was_empty = pending.queue.is_empty();
            pending.queue.push_back(req);
            self.shared.stats.submitted.fetch_add(1, Ordering::Relaxed);
            was_empty
        };
        if was_empty {
            self.shared.cv.notify_one();
        }
        true
    }

    pub fn has_ready(&self) -> bool {
        self.shared.has_ready.load(Ordering::Acquire)
    }

    pub fn drain_ready(&self, out: &mut Vec<LookupOutcome>, limit: usize) -> usize {
        out.clear();
        if !self.shared.has_ready.load(Ordering::Acquire) || limit == 0 {
            return 0;
        }
        let mut ready = self.shared.ready.lock().unwrap();
        let take_n = ready.len().min(limit);
        out.extend(ready.drain(..take_n));
        if ready.is_empty() {
            self.shared.has_ready.store(false, Ordering::Release);
        }
        take_n
    }

    pub fn stats(&self) -> LookupStatsSnapshot {
        self.shared.stats.snapshot()
    }

    pub fn shutdown(&mut self) {
        {
            let mut pending = self
                .shared
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            pending.shutdown = true;
        }
        self.shared.cv.notify_all();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for CoalescedLookupEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn evaluate_owner_with_cache<P: ProcessTableProvider>(
    owner: SocketOwner,
    matcher: &RuleMatcher,
    process_cache: &ProcessCache,
    provider: &P,
    fallback_pid_cache: &mut HashMap<u32, bool>,
    stats: &LookupStats,
) -> bool {
    // Priority 0 (Highest): Self PID, System (0/4), or configured/auto-excluded local proxy PIDs.
    if matcher.is_forced_excluded_pid(owner.pid) {
        return false;
    }
    if !matcher.has_any_rules() {
        return true;
    }

    if process_cache.is_etw_active() {
        // O(1) L3 ProcessMap lookup keyed by `(PID, ProcessCreationTime)` with precomputed decision.
        if let Some(cached) = process_cache.get_for_connection(owner.pid, owner.create_time) {
            stats.etw_cache_hits.fetch_add(1, Ordering::Relaxed);
            if let Some(decision) = cached.decision {
                return decision.should_proxy;
            }
            return process_cache
                .precompute_for_key(cached.key(), matcher)
                .is_some_and(|d| d.should_proxy);
        }

        // Per-batch dedup for on-demand OS fallback queries when L3 ETW cache missed.
        if let Some(&cached) = fallback_pid_cache.get(&owner.pid) {
            stats.pid_cache_hits.fetch_add(1, Ordering::Relaxed);
            return cached;
        }

        let decision = if let Some(queried) = provider.query_process_info(owner.pid) {
            process_cache
                .upsert_and_precompute(queried, matcher)
                .should_proxy
        } else {
            false
        };
        fallback_pid_cache.insert(owner.pid, decision);
        return decision;
    }

    // Degraded non-ETW mode (--no-etw or ETW session failed/stopped):
    // Never rely on unverified long-lived L3 records so PID reuse cannot cause proxy loops
    // and missing ProcessStop events cannot leak memory.
    if let Some(&cached) = fallback_pid_cache.get(&owner.pid) {
        stats.pid_cache_hits.fetch_add(1, Ordering::Relaxed);
        return cached;
    }

    let decision = evaluate_owner_without_etw(owner.pid, matcher, process_cache, provider, stats);
    fallback_pid_cache.insert(owner.pid, decision);
    decision
}

fn evaluate_owner_without_etw<P: ProcessTableProvider>(
    pid: u32,
    matcher: &RuleMatcher,
    process_cache: &ProcessCache,
    provider: &P,
    stats: &LookupStats,
) -> bool {
    if let Some(cached) =
        process_cache.get_verified_for_non_etw(pid, |p| provider.query_process_create_time(p))
    {
        if let Some(decision) = cached.decision {
            stats.etw_cache_hits.fetch_add(1, Ordering::Relaxed);
            return decision.should_proxy;
        }
    }

    let Some(current) = provider.query_process_info(pid) else {
        process_cache.evict_pid(pid);
        return false;
    };

    let mut chain = vec![current];
    let mut parent_base_decision = None;

    if matcher.needs_process_tree() {
        let mut seen_pids = HashSet::with_capacity(8);
        seen_pids.insert(pid);

        while chain.len() < MAX_TREE_DEPTH {
            let child = chain.last().unwrap();
            let ppid = child.ppid;
            let child_ct = child.create_time;
            // Stop at System Idle (0), System (4), self-parent, or cycles to avoid useless OpenProcess(4) calls.
            if ppid == 0 || ppid == 4 || ppid == child.pid || !seen_pids.insert(ppid) {
                break;
            }

            if let Some(cached_parent) = process_cache
                .get_verified_for_non_etw(ppid, |p| provider.query_process_create_time(p))
            {
                if cached_parent.create_time != 0
                    && child_ct != 0
                    && cached_parent.create_time > child_ct
                {
                    // Parent PID was reused after child started; do not inherit from unrelated process.
                    break;
                }
                if let Some(dec) = cached_parent.decision {
                    parent_base_decision = Some(dec);
                    break;
                }
                chain.push(cached_parent);
                continue;
            }

            let Some(live_parent) = provider.query_process_info(ppid) else {
                break;
            };
            if live_parent.create_time != 0
                && child_ct != 0
                && live_parent.create_time > child_ct
            {
                // Parent PID was reused after child started; do not inherit from unrelated process.
                break;
            }
            chain.push(live_parent);
        }
    }

    let mut upstream_dec = parent_base_decision;
    for mut info in chain.into_iter().rev() {
        let dec = matcher.evaluate_with_parent(&info, upstream_dec);
        info.decision = Some(dec);
        process_cache.upsert_ephemeral(info);
        upstream_dec = Some(dec);
    }

    upstream_dec.is_some_and(|d| d.should_proxy)
}

fn worker_loop<P, W>(
    shared: Arc<LookupShared>,
    matcher: Arc<RuleMatcher>,
    process_cache: Arc<ProcessCache>,
    cfg: LookupConfig,
    mut provider: P,
    wake_driver: W,
) where
    P: ProcessTableProvider,
    W: Fn() + Send + 'static,
{
    let mut batch: Vec<LookupRequest> = Vec::with_capacity(cfg.max_batch);
    let mut tcp_snap = TcpTableSnapshot::default();
    let mut udp_snap = UdpTableSnapshot::default();
    let mut fallback_pid_cache: HashMap<u32, bool> = HashMap::with_capacity(64);
    let mut resolved: Vec<LookupOutcome> = Vec::with_capacity(cfg.max_batch);
    let mut retry_items: Vec<LookupRequest> = Vec::new();
    let mut delayed_retries: VecDeque<DelayedRetry> = VecDeque::new();

    loop {
        batch.clear();

        // Drain any due delayed retries first so aged requests are not starved by fresh bursts.
        let now = Instant::now();
        while batch.len() < cfg.max_batch {
            match delayed_retries.front() {
                Some(front) if front.retry_after <= now => {
                    batch.push(delayed_retries.pop_front().unwrap().req);
                }
                _ => break,
            }
        }

        {
            let mut pending = shared.pending.lock().unwrap();
            loop {
                if pending.shutdown {
                    break;
                }
                if !pending.queue.is_empty() && batch.len() < cfg.max_batch {
                    let take_n = pending.queue.len().min(cfg.max_batch - batch.len());
                    batch.extend(pending.queue.drain(..take_n));
                }
                if !batch.is_empty() {
                    break;
                }

                if let Some(front) = delayed_retries.front() {
                    let now = Instant::now();
                    if front.retry_after <= now {
                        while batch.len() < cfg.max_batch {
                            match delayed_retries.front() {
                                Some(f) if f.retry_after <= now => {
                                    batch.push(delayed_retries.pop_front().unwrap().req);
                                }
                                _ => break,
                            }
                        }
                        break;
                    }
                    let wait_dur = front.retry_after.saturating_duration_since(now);
                    let (guard, _) = shared.cv.wait_timeout(pending, wait_dur).unwrap();
                    pending = guard;
                } else {
                    pending = shared.cv.wait(pending).unwrap();
                }
            }
            if pending.shutdown {
                break;
            }
        }

        let mut need_tcp = false;
        let mut need_udp = false;
        for req in &batch {
            if req.enqueued_at.elapsed() >= cfg.max_pending_age {
                continue;
            }
            match req.proto {
                Proto::Tcp => need_tcp = true,
                Proto::Udp => need_udp = true,
            }
        }

        let tcp_ok = if need_tcp {
            shared.stats.tcp_snapshots.fetch_add(1, Ordering::Relaxed);
            provider.refresh_tcp(&mut tcp_snap)
        } else {
            false
        };
        let udp_ok = if need_udp {
            shared.stats.udp_snapshots.fetch_add(1, Ordering::Relaxed);
            provider.refresh_udp(&mut udp_snap)
        } else {
            false
        };
        if need_tcp || need_udp {
            shared
                .stats
                .coalesced_batches
                .fetch_add(1, Ordering::Relaxed);
        }

        fallback_pid_cache.clear();
        resolved.clear();
        retry_items.clear();

        for mut req in batch.drain(..) {
            // Skip resolving expired items; driver pool may already have failed them open.
            if req.enqueued_at.elapsed() >= cfg.max_pending_age {
                resolved.push(LookupOutcome {
                    slot_id: req.slot_id,
                    generation: req.generation,
                    decision: ResolveDecision::Bypass,
                });
                continue;
            }

            let owner = match req.proto {
                Proto::Tcp if tcp_ok => tcp_snap.lookup_owner(
                    req.local_ip,
                    req.local_port,
                    req.remote_ip,
                    req.remote_port,
                ),
                Proto::Udp if udp_ok => udp_snap.lookup_owner(req.local_ip, req.local_port),
                _ => None,
            };

            let Some(owner) = owner else {
                let fits_pending_budget = req
                    .enqueued_at
                    .elapsed()
                    .saturating_add(cfg.retry_backoff)
                    < cfg.max_pending_age;
                if req.retries < cfg.max_retries && fits_pending_budget {
                    req.retries += 1;
                    shared.stats.retries.fetch_add(1, Ordering::Relaxed);
                    retry_items.push(req);
                    continue;
                }
                resolved.push(LookupOutcome {
                    slot_id: req.slot_id,
                    generation: req.generation,
                    decision: ResolveDecision::Bypass,
                });
                continue;
            };

            let should_proxy = evaluate_owner_with_cache(
                owner,
                &matcher,
                &process_cache,
                &provider,
                &mut fallback_pid_cache,
                &shared.stats,
            );

            let decision = if should_proxy {
                let shard = req.local_port % cfg.shards.max(1);
                let proxy_port = cfg.base_port + shard;
                ResolveDecision::Proxy { proxy_port }
            } else {
                ResolveDecision::Bypass
            };

            resolved.push(LookupOutcome {
                slot_id: req.slot_id,
                generation: req.generation,
                decision,
            });
        }

        if !resolved.is_empty() {
            {
                let mut ready = shared.ready.lock().unwrap();
                ready.extend(resolved.drain(..));
                shared.has_ready.store(true, Ordering::Release);
            }
            wake_driver();
        }

        if !retry_items.is_empty() {
            // Schedule delayed retries in the worker-local queue with an explicit backoff so:
            // 1. Kernel socket tables have time to catch up without spinning CPU via `yield_now`.
            // 2. `pending.queue` only holds immediately runnable work, so newly arriving requests
            //    or `shutdown()` wake `cv.wait_timeout` immediately without waiting for retry backoff.
            let retry_after = Instant::now() + cfg.retry_backoff;
            for item in retry_items.drain(..) {
                delayed_retries.push_back(DelayedRetry {
                    retry_after,
                    req: item,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::RuleSetConfig;
    use crate::process_cache::ProcessInfo;
    use std::sync::atomic::AtomicUsize;

    struct MockProvider {
        tcp_calls: Arc<AtomicUsize>,
        udp_calls: Arc<AtomicUsize>,
        path_calls: Arc<AtomicUsize>,
        /// Optional barrier so tests can deterministically queue N items before the first snapshot
        gate: Option<Arc<(Mutex<bool>, Condvar)>>,
        tcp_rows_by_call: Vec<Vec<(Ipv4Addr, u16, Ipv4Addr, u16, u32, u64)>>,
        udp_rows: Vec<(Ipv4Addr, u16, u32, u64)>,
        paths: HashMap<u32, String>,
    }

    impl ProcessTableProvider for MockProvider {
        fn refresh_tcp(&mut self, out: &mut TcpTableSnapshot) -> bool {
            if let Some(gate) = self.gate.take() {
                let (lock, cv) = &*gate;
                let mut open = lock.lock().unwrap();
                while !*open {
                    open = cv.wait(open).unwrap();
                }
            }
            let call_idx = self.tcp_calls.fetch_add(1, Ordering::SeqCst);
            out.clear();
            let rows = self
                .tcp_rows_by_call
                .get(call_idx)
                .or_else(|| self.tcp_rows_by_call.last());
            if let Some(rows) = rows {
                for &(lip, lport, rip, rport, pid, ct) in rows {
                    out.insert_row_with_time(lip, lport, rip, rport, pid, ct);
                }
            }
            true
        }

        fn refresh_udp(&mut self, out: &mut UdpTableSnapshot) -> bool {
            self.udp_calls.fetch_add(1, Ordering::SeqCst);
            out.clear();
            for &(lip, lport, pid, ct) in &self.udp_rows {
                out.insert_row_with_time(lip, lport, pid, ct);
            }
            true
        }

        fn query_image_path(&self, pid: u32) -> Option<String> {
            self.path_calls.fetch_add(1, Ordering::SeqCst);
            self.paths.get(&pid).cloned()
        }
    }

    struct DynamicProcessState {
        tcp_rows: Vec<(Ipv4Addr, u16, Ipv4Addr, u16, u32, u64)>,
        procs: HashMap<u32, ProcessInfo>,
    }

    struct DynamicMockProvider {
        state: Arc<Mutex<DynamicProcessState>>,
        info_calls: Arc<AtomicUsize>,
        create_time_calls: Arc<AtomicUsize>,
    }

    impl ProcessTableProvider for DynamicMockProvider {
        fn refresh_tcp(&mut self, out: &mut TcpTableSnapshot) -> bool {
            out.clear();
            let guard = self.state.lock().unwrap();
            for &(lip, lport, rip, rport, pid, ct) in &guard.tcp_rows {
                out.insert_row_with_time(lip, lport, rip, rport, pid, ct);
            }
            true
        }

        fn refresh_udp(&mut self, out: &mut UdpTableSnapshot) -> bool {
            out.clear();
            true
        }

        fn query_image_path(&self, pid: u32) -> Option<String> {
            self.state
                .lock()
                .unwrap()
                .procs
                .get(&pid)
                .map(|p| p.image_path.clone())
        }

        fn query_process_create_time(&self, pid: u32) -> Option<u64> {
            self.create_time_calls.fetch_add(1, Ordering::SeqCst);
            self.state
                .lock()
                .unwrap()
                .procs
                .get(&pid)
                .map(|p| p.create_time)
                .filter(|&ct| ct != 0)
        }

        fn query_process_info(&self, pid: u32) -> Option<ProcessInfo> {
            self.info_calls.fetch_add(1, Ordering::SeqCst);
            self.state.lock().unwrap().procs.get(&pid).cloned()
        }
    }

    fn wait_for_outcomes(
        engine: &CoalescedLookupEngine,
        expected: usize,
    ) -> Vec<LookupOutcome> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut all = Vec::with_capacity(expected);
        let mut chunk = Vec::new();
        while all.len() < expected && Instant::now() < deadline {
            if engine.drain_ready(&mut chunk, expected) > 0 {
                all.extend_from_slice(&chunk);
            } else {
                thread::sleep(Duration::from_millis(2));
            }
        }
        all
    }

    #[test]
    fn coalesces_500_concurrent_syns_into_single_snapshot() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let count = 500usize;

        let mut rows = Vec::with_capacity(count);
        for i in 0..count {
            let port = 40000 + i as u16;
            // Even ports belong to proxied PID 1001, odd ports belong to bypassed PID 2002
            let pid = if i % 2 == 0 { 1001 } else { 2002 };
            rows.push((local_ip, port, remote_ip, 443, pid, 0));
        }

        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let tcp_calls = Arc::new(AtomicUsize::new(0));
        let udp_calls = Arc::new(AtomicUsize::new(0));
        let path_calls = Arc::new(AtomicUsize::new(0));
        let wake_count = Arc::new(AtomicUsize::new(0));

        let mut paths = HashMap::new();
        paths.insert(1001, "C:\\Apps\\curl.exe".to_owned());
        paths.insert(2002, "C:\\Apps\\browser.exe".to_owned());

        let provider = MockProvider {
            tcp_calls: Arc::clone(&tcp_calls),
            udp_calls: Arc::clone(&udp_calls),
            path_calls: Arc::clone(&path_calls),
            gate: Some(Arc::clone(&gate)),
            tcp_rows_by_call: vec![rows],
            udp_rows: vec![],
            paths,
        };

        let matcher = Arc::new(RuleMatcher::with_self_pid(
            9999,
            vec!["curl.exe".into()],
            vec![],
        ));
        let process_cache = Arc::new(ProcessCache::new());
        let cfg = LookupConfig::new(18080, 4);
        let wake_cloned = Arc::clone(&wake_count);
        let mut engine = CoalescedLookupEngine::spawn(
            cfg,
            matcher,
            process_cache,
            provider,
            move || {
                wake_cloned.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();

        // First request triggers the worker and pauses at gate; remaining 499 coalesce in PendingQueue.
        let now = Instant::now();
        for i in 0..count {
            assert!(engine.enqueue(LookupRequest {
                slot_id: i,
                generation: i as u64 + 1,
                proto: Proto::Tcp,
                local_ip,
                local_port: 40000 + i as u16,
                remote_ip,
                remote_port: 443,
                enqueued_at: now,
                retries: 0,
            }));
        }

        // Open gate after all 500 requests are queued.
        {
            let (lock, cv) = &*gate;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }

        let outcomes = wait_for_outcomes(&engine, count);
        assert_eq!(outcomes.len(), count);
        // At most 2 snapshots (1 for the first item that woke the thread before gate, 1 coalesced for the remaining 499)
        let snaps = tcp_calls.load(Ordering::SeqCst);
        assert!(snaps <= 2, "expected <= 2 TCP snapshots for 500 SYNs, got {snaps}");
        assert_eq!(udp_calls.load(Ordering::SeqCst), 0);
        // Per-batch dedup avoids 500 OpenProcess/QueryFullProcessImageNameW calls (<= 2 PIDs * 2 batches)
        assert!(path_calls.load(Ordering::SeqCst) <= 4);
        assert!(wake_count.load(Ordering::SeqCst) >= 1);

        let mut proxied = 0;
        let mut bypassed = 0;
        for out in outcomes {
            let port = 40000 + out.slot_id as u16;
            if out.slot_id % 2 == 0 {
                proxied += 1;
                assert_eq!(
                    out.decision,
                    ResolveDecision::Proxy {
                        proxy_port: 18080 + (port % 4)
                    }
                );
            } else {
                bypassed += 1;
                assert_eq!(out.decision, ResolveDecision::Bypass);
            }
        }
        assert_eq!(proxied, 250);
        assert_eq!(bypassed, 250);
        engine.shutdown();
    }

    #[test]
    fn warm_etw_cache_resolves_precomputed_process_tree_without_os_path_queries() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let path_calls = Arc::new(AtomicUsize::new(0));

        let matcher = Arc::new(RuleMatcher::from_config_with_self_pid(
            9999,
            RuleSetConfig {
                include_exe: vec![r"D:\WorkTools\**".into()],
                ..Default::default()
            },
        ));
        let process_cache = Arc::new(ProcessCache::new());
        process_cache.set_etw_active(true);
        process_cache.record_etw_start_precompute(
            ProcessInfo::new(1000, 4, 100, r"D:\WorkTools\sub\launcher.exe".to_owned()),
            &matcher,
        );
        process_cache.record_etw_start_precompute(
            ProcessInfo::new(1001, 1000, 200, r"C:\Tools\python.exe".to_owned()),
            &matcher,
        );

        let provider = MockProvider {
            tcp_calls: Arc::new(AtomicUsize::new(0)),
            udp_calls: Arc::new(AtomicUsize::new(0)),
            path_calls: Arc::clone(&path_calls),
            gate: None,
            tcp_rows_by_call: vec![vec![(local_ip, 45000, remote_ip, 443, 1001, 250)]],
            udp_rows: vec![],
            paths: HashMap::new(),
        };

        let mut engine = CoalescedLookupEngine::spawn(
            LookupConfig::new(18080, 4),
            matcher,
            process_cache,
            provider,
            || {},
        )
        .unwrap();

        assert!(engine.enqueue(LookupRequest {
            slot_id: 0,
            generation: 1,
            proto: Proto::Tcp,
            local_ip,
            local_port: 45000,
            remote_ip,
            remote_port: 443,
            enqueued_at: Instant::now(),
            retries: 0,
        }));

        let outcomes = wait_for_outcomes(&engine, 1);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(
            outcomes[0].decision,
            ResolveDecision::Proxy {
                proxy_port: 18080 + (45000 % 4)
            }
        );
        // Zero OS image path queries because L3 ETW cache had precomputed decisions!
        assert_eq!(path_calls.load(Ordering::SeqCst), 0);
        assert_eq!(engine.stats().etw_cache_hits, 1);
        engine.shutdown();
    }

    #[test]
    fn pid_reuse_disambiguates_short_lived_curl_via_socket_timestamp() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let path_calls = Arc::new(AtomicUsize::new(0));

        let matcher = Arc::new(RuleMatcher::from_config_with_self_pid(
            9999,
            RuleSetConfig {
                include_exe: vec![r"D:\EnvA\curl.exe".into()],
                exclude_pid: vec![8888],
                ..Default::default()
            },
        ));
        let process_cache = Arc::new(ProcessCache::new());
        process_cache.set_etw_active(true);

        // Short-lived curl.exe (PID 4200, T=1000) starts, opens socket at T=1050, then exits.
        process_cache.record_etw_start_precompute(
            ProcessInfo::new(4200, 4, 1000, r"D:\EnvA\curl.exe".to_owned()),
            &matcher,
        );
        process_cache.mark_exited(4200, 1000);

        // Windows immediately reuses PID 4200 for non-proxied notepad.exe at T=2000.
        process_cache.record_etw_start_precompute(
            ProcessInfo::new(4200, 4, 2000, r"C:\Windows\System32\notepad.exe".to_owned()),
            &matcher,
        );

        let provider = MockProvider {
            tcp_calls: Arc::new(AtomicUsize::new(0)),
            udp_calls: Arc::new(AtomicUsize::new(0)),
            path_calls: Arc::clone(&path_calls),
            gate: None,
            tcp_rows_by_call: vec![vec![
                // Socket created by old EnvA\curl.exe at T=1050
                (local_ip, 46001, remote_ip, 443, 4200, 1050),
                // Socket created by reused PID 4200 (notepad.exe) at T=2050
                (local_ip, 46002, remote_ip, 443, 4200, 2050),
                // Socket owned by forced-excluded local proxy client PID 8888
                (local_ip, 46003, remote_ip, 443, 8888, 2100),
            ]],
            udp_rows: vec![],
            paths: HashMap::new(),
        };

        let mut engine = CoalescedLookupEngine::spawn(
            LookupConfig::new(18080, 4),
            matcher,
            process_cache,
            provider,
            || {},
        )
        .unwrap();

        let now = Instant::now();
        for (slot_id, port) in [(0, 46001u16), (1, 46002), (2, 46003)] {
            assert!(engine.enqueue(LookupRequest {
                slot_id,
                generation: slot_id as u64 + 1,
                proto: Proto::Tcp,
                local_ip,
                local_port: port,
                remote_ip,
                remote_port: 443,
                enqueued_at: now,
                retries: 0,
            }));
        }

        let outcomes = wait_for_outcomes(&engine, 3);
        assert_eq!(outcomes.len(), 3);
        let by_slot: HashMap<usize, ResolveDecision> =
            outcomes.into_iter().map(|o| (o.slot_id, o.decision)).collect();

        assert_eq!(
            by_slot[&0],
            ResolveDecision::Proxy {
                proxy_port: 18080 + (46001 % 4)
            }
        );
        assert_eq!(by_slot[&1], ResolveDecision::Bypass);
        assert_eq!(by_slot[&2], ResolveDecision::Bypass);
        assert_eq!(path_calls.load(Ordering::SeqCst), 0);
        engine.shutdown();
    }

    #[test]
    fn non_etw_pid_reuse_within_short_ttl_does_not_loop_proxy_client() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);

        let matcher = Arc::new(RuleMatcher::from_config_with_self_pid(
            9999,
            RuleSetConfig {
                include_exe: vec![r"D:\EnvA\curl.exe".into()],
                exclude_exe: vec!["clash-verge.exe".into()],
                ..Default::default()
            },
        ));
        let process_cache = Arc::new(ProcessCache::with_no_etw_ttl(Duration::from_secs(2)));
        assert!(!process_cache.is_etw_active());

        let mut initial_procs = HashMap::new();
        initial_procs.insert(
            4200,
            ProcessInfo::new(4200, 4, 1000, r"D:\EnvA\curl.exe".to_owned()),
        );
        let state = Arc::new(Mutex::new(DynamicProcessState {
            tcp_rows: vec![(local_ip, 47001, remote_ip, 443, 4200, 1050)],
            procs: initial_procs,
        }));
        let info_calls = Arc::new(AtomicUsize::new(0));
        let create_time_calls = Arc::new(AtomicUsize::new(0));

        let provider = DynamicMockProvider {
            state: Arc::clone(&state),
            info_calls: Arc::clone(&info_calls),
            create_time_calls: Arc::clone(&create_time_calls),
        };

        let mut engine = CoalescedLookupEngine::spawn(
            LookupConfig::new(18080, 4),
            matcher,
            Arc::clone(&process_cache),
            provider,
            || {},
        )
        .unwrap();

        // 1. First connection from curl.exe (PID 4200, T=1000) -> queried live and proxied.
        assert!(engine.enqueue(LookupRequest {
            slot_id: 0,
            generation: 1,
            proto: Proto::Tcp,
            local_ip,
            local_port: 47001,
            remote_ip,
            remote_port: 443,
            enqueued_at: Instant::now(),
            retries: 0,
        }));
        let out1 = wait_for_outcomes(&engine, 1);
        assert_eq!(
            out1[0].decision,
            ResolveDecision::Proxy {
                proxy_port: 18080 + (47001 % 4)
            }
        );
        assert_eq!(info_calls.load(Ordering::SeqCst), 1);

        // 2. Second connection from the SAME curl.exe within 2s TTL -> hits verified cache
        //    via lightweight create_time check without calling query_process_info again.
        {
            let mut guard = state.lock().unwrap();
            guard
                .tcp_rows
                .push((local_ip, 47002, remote_ip, 443, 4200, 1100));
        }
        assert!(engine.enqueue(LookupRequest {
            slot_id: 1,
            generation: 2,
            proto: Proto::Tcp,
            local_ip,
            local_port: 47002,
            remote_ip,
            remote_port: 443,
            enqueued_at: Instant::now(),
            retries: 0,
        }));
        let out2 = wait_for_outcomes(&engine, 1);
        assert_eq!(
            out2[0].decision,
            ResolveDecision::Proxy {
                proxy_port: 18080 + (47002 % 4)
            }
        );
        assert_eq!(info_calls.load(Ordering::SeqCst), 1);
        assert_eq!(create_time_calls.load(Ordering::SeqCst), 1);

        // 3. curl.exe exits WITHOUT any ETW mark_exited, and clash-verge.exe reuses PID 4200
        //    at T=2000 still inside the 2s TTL window. Verification detects create_time mismatch
        //    (2000 != 1000), evicts stale entry, re-queries clash-verge.exe, and returns Bypass!
        {
            let mut guard = state.lock().unwrap();
            guard.procs.insert(
                4200,
                ProcessInfo::new(4200, 4, 2000, r"C:\Proxy\clash-verge.exe".to_owned()),
            );
            guard.tcp_rows = vec![(local_ip, 47003, remote_ip, 443, 4200, 2050)];
        }
        assert!(engine.enqueue(LookupRequest {
            slot_id: 2,
            generation: 3,
            proto: Proto::Tcp,
            local_ip,
            local_port: 47003,
            remote_ip,
            remote_port: 443,
            enqueued_at: Instant::now(),
            retries: 0,
        }));
        let out3 = wait_for_outcomes(&engine, 1);
        assert_eq!(out3[0].decision, ResolveDecision::Bypass);
        assert_eq!(info_calls.load(Ordering::SeqCst), 2);
        assert_eq!(process_cache.len(), 1);
        assert_eq!(process_cache.get_active(4200).unwrap().create_time, 2000);

        engine.shutdown();
    }

    #[test]
    fn non_etw_live_parent_tree_inherits_proxy_and_rejects_reused_parent_pid() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);

        let matcher = Arc::new(RuleMatcher::from_config_with_self_pid(
            9999,
            RuleSetConfig {
                include_dir: vec![r"D:\WorkTools".into()],
                inherit_children: true,
                ..Default::default()
            },
        ));
        let process_cache = Arc::new(ProcessCache::with_no_etw_ttl(Duration::from_secs(2)));

        let mut procs = HashMap::new();
        // Genuine parent (create_time 1000 <= child 2000)
        procs.insert(
            100,
            ProcessInfo::new(100, 4, 1000, r"D:\WorkTools\launcher.exe".to_owned()),
        );
        procs.insert(
            200,
            ProcessInfo::new(200, 100, 2000, r"C:\Tools\python.exe".to_owned()),
        );
        // Reused parent PID 101 (create_time 3000 > child 1500) -> must NOT inherit Proxy
        procs.insert(
            101,
            ProcessInfo::new(101, 4, 3000, r"D:\WorkTools\reused.exe".to_owned()),
        );
        procs.insert(
            300,
            ProcessInfo::new(300, 101, 1500, r"C:\Tools\helper.exe".to_owned()),
        );

        let state = Arc::new(Mutex::new(DynamicProcessState {
            tcp_rows: vec![
                (local_ip, 48001, remote_ip, 443, 200, 2100),
                (local_ip, 48002, remote_ip, 443, 300, 1600),
            ],
            procs,
        }));
        let provider = DynamicMockProvider {
            state,
            info_calls: Arc::new(AtomicUsize::new(0)),
            create_time_calls: Arc::new(AtomicUsize::new(0)),
        };

        let mut engine = CoalescedLookupEngine::spawn(
            LookupConfig::new(18080, 4),
            matcher,
            process_cache,
            provider,
            || {},
        )
        .unwrap();

        let now = Instant::now();
        assert!(engine.enqueue(LookupRequest {
            slot_id: 0,
            generation: 1,
            proto: Proto::Tcp,
            local_ip,
            local_port: 48001,
            remote_ip,
            remote_port: 443,
            enqueued_at: now,
            retries: 0,
        }));
        assert!(engine.enqueue(LookupRequest {
            slot_id: 1,
            generation: 2,
            proto: Proto::Tcp,
            local_ip,
            local_port: 48002,
            remote_ip,
            remote_port: 443,
            enqueued_at: now,
            retries: 0,
        }));

        let outcomes = wait_for_outcomes(&engine, 2);
        let by_slot: HashMap<usize, ResolveDecision> =
            outcomes.into_iter().map(|o| (o.slot_id, o.decision)).collect();
        assert_eq!(
            by_slot[&0],
            ResolveDecision::Proxy {
                proxy_port: 18080 + (48001 % 4)
            }
        );
        assert_eq!(by_slot[&1], ResolveDecision::Bypass);
        engine.shutdown();
    }

    #[test]
    fn coalesces_mixed_tcp_and_udp_in_single_batch() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);
        let tcp_calls = Arc::new(AtomicUsize::new(0));
        let udp_calls = Arc::new(AtomicUsize::new(0));
        let path_calls = Arc::new(AtomicUsize::new(0));

        let mut paths = HashMap::new();
        paths.insert(3001, "C:\\Apps\\app.exe".to_owned());

        let provider = MockProvider {
            tcp_calls: Arc::clone(&tcp_calls),
            udp_calls: Arc::clone(&udp_calls),
            path_calls,
            gate: None,
            tcp_rows_by_call: vec![vec![(local_ip, 50001, remote_ip, 443, 3001, 0)]],
            udp_rows: vec![(local_ip, 50002, 3001, 0)],
            paths,
        };

        let matcher = Arc::new(RuleMatcher::with_self_pid(
            9999,
            vec!["app.exe".into()],
            vec![],
        ));
        let process_cache = Arc::new(ProcessCache::new());
        let mut engine = CoalescedLookupEngine::spawn(
            LookupConfig::new(18080, 4),
            matcher,
            process_cache,
            provider,
            || {},
        )
        .unwrap();

        let now = Instant::now();
        assert!(engine.enqueue(LookupRequest {
            slot_id: 0,
            generation: 1,
            proto: Proto::Tcp,
            local_ip,
            local_port: 50001,
            remote_ip,
            remote_port: 443,
            enqueued_at: now,
            retries: 0,
        }));
        assert!(engine.enqueue(LookupRequest {
            slot_id: 1,
            generation: 2,
            proto: Proto::Udp,
            local_ip,
            local_port: 50002,
            remote_ip,
            remote_port: 53,
            enqueued_at: now,
            retries: 0,
        }));

        let outcomes = wait_for_outcomes(&engine, 2);
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes
            .iter()
            .all(|o| matches!(o.decision, ResolveDecision::Proxy { .. })));
        assert_eq!(tcp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(udp_calls.load(Ordering::SeqCst), 1);
        engine.shutdown();
    }

    #[test]
    fn retries_once_on_transient_miss_then_resolves() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let tcp_calls = Arc::new(AtomicUsize::new(0));

        let mut paths = HashMap::new();
        paths.insert(4001, "C:\\Apps\\curl.exe".to_owned());

        // First snapshot returns empty table (simulating kernel visibility race); second contains row.
        let provider = MockProvider {
            tcp_calls: Arc::clone(&tcp_calls),
            udp_calls: Arc::new(AtomicUsize::new(0)),
            path_calls: Arc::new(AtomicUsize::new(0)),
            gate: None,
            tcp_rows_by_call: vec![vec![], vec![(local_ip, 55555, remote_ip, 443, 4001, 0)]],
            udp_rows: vec![],
            paths,
        };

        let matcher = Arc::new(RuleMatcher::with_self_pid(
            9999,
            vec!["curl.exe".into()],
            vec![],
        ));
        let process_cache = Arc::new(ProcessCache::new());
        let mut engine = CoalescedLookupEngine::spawn(
            LookupConfig::new(18080, 4),
            matcher,
            process_cache,
            provider,
            || {},
        )
        .unwrap();

        assert!(engine.enqueue(LookupRequest {
            slot_id: 7,
            generation: 1,
            proto: Proto::Tcp,
            local_ip,
            local_port: 55555,
            remote_ip,
            remote_port: 443,
            enqueued_at: Instant::now(),
            retries: 0,
        }));

        let outcomes = wait_for_outcomes(&engine, 1);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(
            outcomes[0].decision,
            ResolveDecision::Proxy {
                proxy_port: 18080 + (55555 % 4)
            }
        );
        assert_eq!(tcp_calls.load(Ordering::SeqCst), 2);
        assert_eq!(engine.stats().retries, 1);
        engine.shutdown();
    }

    #[test]
    fn fail_open_bypass_on_persistent_miss() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);

        let provider = MockProvider {
            tcp_calls: Arc::new(AtomicUsize::new(0)),
            udp_calls: Arc::new(AtomicUsize::new(0)),
            path_calls: Arc::new(AtomicUsize::new(0)),
            gate: None,
            tcp_rows_by_call: vec![vec![]],
            udp_rows: vec![],
            paths: HashMap::new(),
        };

        let matcher = Arc::new(RuleMatcher::with_self_pid(
            9999,
            vec!["curl.exe".into()],
            vec![],
        ));
        let process_cache = Arc::new(ProcessCache::new());
        let mut engine = CoalescedLookupEngine::spawn(
            LookupConfig::new(18080, 4),
            matcher,
            process_cache,
            provider,
            || {},
        )
        .unwrap();

        assert!(engine.enqueue(LookupRequest {
            slot_id: 9,
            generation: 1,
            proto: Proto::Tcp,
            local_ip,
            local_port: 55556,
            remote_ip,
            remote_port: 443,
            enqueued_at: Instant::now(),
            retries: 0,
        }));

        let outcomes = wait_for_outcomes(&engine, 1);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].decision, ResolveDecision::Bypass);
        engine.shutdown();
    }

    #[test]
    fn expired_request_returns_bypass_without_snapshot() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let tcp_calls = Arc::new(AtomicUsize::new(0));
        let udp_calls = Arc::new(AtomicUsize::new(0));

        let provider = MockProvider {
            tcp_calls: Arc::clone(&tcp_calls),
            udp_calls: Arc::clone(&udp_calls),
            path_calls: Arc::new(AtomicUsize::new(0)),
            gate: None,
            tcp_rows_by_call: vec![vec![(local_ip, 55557, remote_ip, 443, 4001, 0)]],
            udp_rows: vec![],
            paths: HashMap::new(),
        };

        let matcher = Arc::new(RuleMatcher::with_self_pid(9999, vec![], vec![]));
        let process_cache = Arc::new(ProcessCache::new());
        let cfg = LookupConfig {
            max_pending_age: Duration::ZERO,
            ..LookupConfig::new(18080, 4)
        };
        let mut engine =
            CoalescedLookupEngine::spawn(cfg, matcher, process_cache, provider, || {}).unwrap();

        assert!(engine.enqueue(LookupRequest {
            slot_id: 11,
            generation: 3,
            proto: Proto::Tcp,
            local_ip,
            local_port: 55557,
            remote_ip,
            remote_port: 443,
            enqueued_at: Instant::now(),
            retries: 0,
        }));

        let outcomes = wait_for_outcomes(&engine, 1);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].slot_id, 11);
        assert_eq!(outcomes[0].generation, 3);
        assert_eq!(outcomes[0].decision, ResolveDecision::Bypass);
        assert_eq!(tcp_calls.load(Ordering::SeqCst), 0);
        assert_eq!(udp_calls.load(Ordering::SeqCst), 0);
        engine.shutdown();
    }

    #[test]
    fn repeated_immediate_shutdown_never_deadlocks() {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            for _ in 0..64 {
                let provider = MockProvider {
                    tcp_calls: Arc::new(AtomicUsize::new(0)),
                    udp_calls: Arc::new(AtomicUsize::new(0)),
                    path_calls: Arc::new(AtomicUsize::new(0)),
                    gate: None,
                    tcp_rows_by_call: vec![],
                    udp_rows: vec![],
                    paths: HashMap::new(),
                };
                let matcher = Arc::new(RuleMatcher::with_self_pid(9999, vec![], vec![]));
                let process_cache = Arc::new(ProcessCache::new());
                let mut engine = CoalescedLookupEngine::spawn(
                    LookupConfig::new(18080, 4),
                    matcher,
                    process_cache,
                    provider,
                    || {},
                )
                .unwrap();
                // Immediately shut down while worker may be entering Condvar::wait
                engine.shutdown();
            }

            // Also verify shutdown is idempotent and cleanly rejects subsequent enqueues.
            let provider = MockProvider {
                tcp_calls: Arc::new(AtomicUsize::new(0)),
                udp_calls: Arc::new(AtomicUsize::new(0)),
                path_calls: Arc::new(AtomicUsize::new(0)),
                gate: None,
                tcp_rows_by_call: vec![],
                udp_rows: vec![],
                paths: HashMap::new(),
            };
            let matcher = Arc::new(RuleMatcher::with_self_pid(9999, vec![], vec![]));
            let process_cache = Arc::new(ProcessCache::new());
            let mut engine = CoalescedLookupEngine::spawn(
                LookupConfig::new(18080, 4),
                matcher,
                process_cache,
                provider,
                || {},
            )
            .unwrap();
            engine.shutdown();
            engine.shutdown();
            assert!(!engine.enqueue(LookupRequest {
                slot_id: 0,
                generation: 1,
                proto: Proto::Tcp,
                local_ip: Ipv4Addr::new(192, 168, 1, 10),
                local_port: 40000,
                remote_ip: Ipv4Addr::new(93, 184, 216, 34),
                remote_port: 443,
                enqueued_at: Instant::now(),
                retries: 0,
            }));
            assert_eq!(engine.stats().fail_open_drops, 0);

            let _ = done_tx.send(());
        });

        done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("CoalescedLookupEngine::shutdown deadlocked (lost Condvar wakeup)");
    }

    #[test]
    fn retry_backoff_delays_transient_miss_and_avoids_spin() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let tcp_calls = Arc::new(AtomicUsize::new(0));

        let mut paths = HashMap::new();
        paths.insert(4001, "C:\\Apps\\curl.exe".to_owned());

        // Miss twice, then appear on the 3rd snapshot.
        let provider = MockProvider {
            tcp_calls: Arc::clone(&tcp_calls),
            udp_calls: Arc::new(AtomicUsize::new(0)),
            path_calls: Arc::new(AtomicUsize::new(0)),
            gate: None,
            tcp_rows_by_call: vec![
                vec![],
                vec![],
                vec![(local_ip, 56000, remote_ip, 443, 4001, 0)],
            ],
            udp_rows: vec![],
            paths,
        };

        let matcher = Arc::new(RuleMatcher::with_self_pid(
            9999,
            vec!["curl.exe".into()],
            vec![],
        ));
        let process_cache = Arc::new(ProcessCache::new());
        let cfg = LookupConfig {
            max_retries: 2,
            retry_backoff: Duration::from_millis(20),
            max_pending_age: Duration::from_secs(2),
            ..LookupConfig::new(18080, 4)
        };
        let mut engine =
            CoalescedLookupEngine::spawn(cfg, matcher, process_cache, provider, || {}).unwrap();

        let started = Instant::now();
        assert!(engine.enqueue(LookupRequest {
            slot_id: 21,
            generation: 1,
            proto: Proto::Tcp,
            local_ip,
            local_port: 56000,
            remote_ip,
            remote_port: 443,
            enqueued_at: started,
            retries: 0,
        }));

        let outcomes = wait_for_outcomes(&engine, 1);
        let elapsed = started.elapsed();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(
            outcomes[0].decision,
            ResolveDecision::Proxy {
                proxy_port: 18080 + (56000 % 4)
            }
        );
        assert_eq!(tcp_calls.load(Ordering::SeqCst), 3);
        assert_eq!(engine.stats().retries, 2);
        // Two 20ms backoffs must elapse rather than spinning immediately via yield_now.
        assert!(
            elapsed >= Duration::from_millis(30),
            "expected >= 30ms across two 20ms backoffs, got {elapsed:?}"
        );
        engine.shutdown();
    }

    #[test]
    fn delayed_retry_does_not_block_fresh_arrivals_or_shutdown() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let tcp_calls = Arc::new(AtomicUsize::new(0));

        let mut paths = HashMap::new();
        paths.insert(4001, "C:\\Apps\\curl.exe".to_owned());

        // Port 56100 misses (enters delayed_retries); port 56101 hits immediately.
        let provider = MockProvider {
            tcp_calls: Arc::clone(&tcp_calls),
            udp_calls: Arc::new(AtomicUsize::new(0)),
            path_calls: Arc::new(AtomicUsize::new(0)),
            gate: None,
            tcp_rows_by_call: vec![vec![(local_ip, 56101, remote_ip, 443, 4001, 0)]],
            udp_rows: vec![],
            paths,
        };

        let matcher = Arc::new(RuleMatcher::with_self_pid(
            9999,
            vec!["curl.exe".into()],
            vec![],
        ));
        let process_cache = Arc::new(ProcessCache::new());
        let cfg = LookupConfig {
            max_retries: 1,
            retry_backoff: Duration::from_millis(400),
            max_pending_age: Duration::from_secs(2),
            ..LookupConfig::new(18080, 4)
        };
        let mut engine =
            CoalescedLookupEngine::spawn(cfg, matcher, process_cache, provider, || {}).unwrap();

        // Enqueue the missing flow first so the worker enters `cv.wait_timeout(400ms)`.
        assert!(engine.enqueue(LookupRequest {
            slot_id: 30,
            generation: 1,
            proto: Proto::Tcp,
            local_ip,
            local_port: 56100,
            remote_ip,
            remote_port: 443,
            enqueued_at: Instant::now(),
            retries: 0,
        }));

        let wait_deadline = Instant::now() + Duration::from_secs(1);
        while tcp_calls.load(Ordering::SeqCst) == 0 && Instant::now() < wait_deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(tcp_calls.load(Ordering::SeqCst), 1);

        // Enqueue a fresh flow while slot 30 is sleeping in `delayed_retries`: it must wake
        // `cv.wait_timeout` immediately and resolve well before the 400ms retry backoff expires.
        let fresh_start = Instant::now();
        assert!(engine.enqueue(LookupRequest {
            slot_id: 31,
            generation: 2,
            proto: Proto::Tcp,
            local_ip,
            local_port: 56101,
            remote_ip,
            remote_port: 443,
            enqueued_at: fresh_start,
            retries: 0,
        }));

        let outcomes = wait_for_outcomes(&engine, 1);
        let fresh_elapsed = fresh_start.elapsed();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].slot_id, 31);
        assert_eq!(
            outcomes[0].decision,
            ResolveDecision::Proxy {
                proxy_port: 18080 + (56101 % 4)
            }
        );
        assert!(
            fresh_elapsed < Duration::from_millis(250),
            "fresh arrival was stalled by delayed retry backoff: {fresh_elapsed:?}"
        );
        // Slot 30 was NOT prematurely retried while resolving slot 31.
        assert_eq!(tcp_calls.load(Ordering::SeqCst), 2);
        assert_eq!(engine.stats().retries, 1);

        // Shutdown must also wake `cv.wait_timeout` immediately without waiting for slot 30's backoff.
        let shutdown_start = Instant::now();
        engine.shutdown();
        let shutdown_elapsed = shutdown_start.elapsed();
        assert!(
            shutdown_elapsed < Duration::from_millis(250),
            "shutdown was stalled by delayed retry backoff: {shutdown_elapsed:?}"
        );
    }

    #[test]
    fn transient_miss_skips_retry_when_backoff_would_exceed_max_pending_age() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let tcp_calls = Arc::new(AtomicUsize::new(0));

        let provider = MockProvider {
            tcp_calls: Arc::clone(&tcp_calls),
            udp_calls: Arc::new(AtomicUsize::new(0)),
            path_calls: Arc::new(AtomicUsize::new(0)),
            gate: None,
            tcp_rows_by_call: vec![vec![]],
            udp_rows: vec![],
            paths: HashMap::new(),
        };

        let matcher = Arc::new(RuleMatcher::with_self_pid(
            9999,
            vec!["curl.exe".into()],
            vec![],
        ));
        let process_cache = Arc::new(ProcessCache::new());
        let cfg = LookupConfig {
            max_retries: 2,
            retry_backoff: Duration::from_millis(100),
            max_pending_age: Duration::from_millis(50),
            ..LookupConfig::new(18080, 4)
        };
        let mut engine =
            CoalescedLookupEngine::spawn(cfg, matcher, process_cache, provider, || {}).unwrap();

        assert!(engine.enqueue(LookupRequest {
            slot_id: 40,
            generation: 1,
            proto: Proto::Tcp,
            local_ip,
            local_port: 56200,
            remote_ip,
            remote_port: 443,
            enqueued_at: Instant::now(),
            retries: 0,
        }));

        let outcomes = wait_for_outcomes(&engine, 1);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].decision, ResolveDecision::Bypass);
        assert_eq!(tcp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(engine.stats().retries, 0);
        engine.shutdown();
    }
}
