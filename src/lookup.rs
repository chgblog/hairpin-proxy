use crate::nat::{NatKey, NatTable};
use crate::process::{
    ProcessTableProvider, Proto, RuleMatcher, SocketOwner, TcpTableSnapshot, UdpTableSnapshot,
};
use crate::process_cache::ProcessCache;
use anyhow::{Context, Result};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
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
    pub max_pending_age: Duration,
    pub bypass_ttl: Duration,
}

impl LookupConfig {
    pub fn new(base_port: u16, shards: u16) -> Self {
        Self {
            base_port,
            shards: shards.max(1),
            max_queue_len: 2048,
            max_batch: 512,
            max_retries: 1,
            max_pending_age: Duration::from_millis(200),
            bypass_ttl: Duration::from_secs(15),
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

struct LookupShared {
    pending: Mutex<VecDeque<LookupRequest>>,
    cv: Condvar,
    ready: Mutex<VecDeque<LookupOutcome>>,
    has_ready: AtomicBool,
    shutdown: AtomicBool,
    stats: LookupStats,
}

/// L2 Deferred + Coalesced process ownership lookup engine.
///
/// Runs on a dedicated blocking OS thread (never starving Tokio workers) and drains
/// all queued requests into a single `GetExtendedTcpTable` / `GetExtendedUdpTable`
/// snapshot per burst, resolves `(PID, CreateTime)` precomputed rule decisions via
/// the L3 ETW `ProcessCache` (falling back to on-demand queries on cache miss), writes
/// decisions to the L1 `NatTable`, and signals the packet driver loop to batch-reinject
/// deferred first packets.
pub struct CoalescedLookupEngine {
    shared: Arc<LookupShared>,
    max_queue_len: usize,
    worker: Option<JoinHandle<()>>,
}

impl CoalescedLookupEngine {
    pub fn spawn<P, W>(
        cfg: LookupConfig,
        nat: Arc<NatTable>,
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
            pending: Mutex::new(VecDeque::with_capacity(cfg.max_batch)),
            cv: Condvar::new(),
            ready: Mutex::new(VecDeque::with_capacity(cfg.max_batch)),
            has_ready: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            stats: LookupStats::default(),
        });

        let shared_worker = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("l2-coalesced-lookup".to_owned())
            .spawn(move || {
                worker_loop(
                    shared_worker,
                    nat,
                    matcher,
                    process_cache,
                    cfg,
                    provider,
                    wake_driver,
                );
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
        if self.shared.shutdown.load(Ordering::Acquire) {
            return false;
        }
        let mut q = self.shared.pending.lock().unwrap();
        if q.len() >= self.max_queue_len || self.shared.shutdown.load(Ordering::Acquire) {
            self.shared
                .stats
                .fail_open_drops
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let was_empty = q.is_empty();
        q.push_back(req);
        self.shared.stats.submitted.fetch_add(1, Ordering::Relaxed);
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
        self.shared.shutdown.store(true, Ordering::Release);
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
    // Priority 0 (Highest): Self PID, System (0/4), or configured local proxy client PIDs.
    if matcher.is_forced_excluded_pid(owner.pid) {
        return false;
    }
    if !matcher.has_any_rules() {
        return true;
    }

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

    // Per-batch dedup for on-demand OS fallback queries when L3 cache missed (e.g. --no-etw).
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
    decision
}

fn worker_loop<P, W>(
    shared: Arc<LookupShared>,
    nat: Arc<NatTable>,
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

    loop {
        batch.clear();
        {
            let mut q = shared.pending.lock().unwrap();
            while q.is_empty() && !shared.shutdown.load(Ordering::Acquire) {
                q = shared.cv.wait(q).unwrap();
            }
            if shared.shutdown.load(Ordering::Acquire) {
                break;
            }
            let take_n = q.len().min(cfg.max_batch);
            batch.extend(q.drain(..take_n));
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
            // Skip writing L1 for expired items; driver pool may already have failed them open.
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
                if req.retries < cfg.max_retries {
                    req.retries += 1;
                    shared.stats.retries.fetch_add(1, Ordering::Relaxed);
                    retry_items.push(req);
                    continue;
                }
                let key = NatKey {
                    local_ip: req.local_ip,
                    app_port: req.local_port,
                };
                let orig_dst = SocketAddrV4::new(req.remote_ip, req.remote_port);
                nat.insert_bypass(key, orig_dst, cfg.bypass_ttl);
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

            let key = NatKey {
                local_ip: req.local_ip,
                app_port: req.local_port,
            };
            let orig_dst = SocketAddrV4::new(req.remote_ip, req.remote_port);

            let decision = if should_proxy {
                let shard = req.local_port % cfg.shards.max(1);
                let proxy_port = cfg.base_port + shard;
                if nat.insert_from_l2(key, orig_dst, proxy_port) {
                    ResolveDecision::Proxy { proxy_port }
                } else {
                    ResolveDecision::Bypass
                }
            } else {
                nat.insert_bypass(key, orig_dst, cfg.bypass_ttl);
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
            if shared.shutdown.load(Ordering::Acquire) {
                break;
            }
            // Brief yield so kernel table visibility can catch up without introducing 15ms timer sleeps.
            thread::yield_now();
            let mut q = shared.pending.lock().unwrap();
            // Retry items already hold driver slots (bounded by pool capacity), so never drop them.
            for item in retry_items.drain(..) {
                q.push_back(item);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::L1Decision;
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

        let nat = Arc::new(NatTable::new());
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
            Arc::clone(&nat),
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
        // L3 ProcessCache + precomputation avoids 500 OpenProcess/QueryFullProcessImageNameW calls
        assert!(path_calls.load(Ordering::SeqCst) <= 2);
        assert!(wake_count.load(Ordering::SeqCst) >= 1);

        let mut proxied = 0;
        let mut bypassed = 0;
        for out in outcomes {
            let port = 40000 + out.slot_id as u16;
            let key = NatKey {
                local_ip,
                app_port: port,
            };
            let dst = SocketAddrV4::new(remote_ip, 443);
            if out.slot_id % 2 == 0 {
                proxied += 1;
                assert_eq!(
                    out.decision,
                    ResolveDecision::Proxy {
                        proxy_port: 18080 + (port % 4)
                    }
                );
                assert!(matches!(
                    nat.lookup_outbound(&key, dst, true),
                    L1Decision::Proxy(_)
                ));
            } else {
                bypassed += 1;
                assert_eq!(out.decision, ResolveDecision::Bypass);
                assert_eq!(nat.lookup_outbound(&key, dst, true), L1Decision::Bypass);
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

        let nat = Arc::new(NatTable::new());
        let mut engine = CoalescedLookupEngine::spawn(
            LookupConfig::new(18080, 4),
            nat,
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

        let nat = Arc::new(NatTable::new());
        let mut engine = CoalescedLookupEngine::spawn(
            LookupConfig::new(18080, 4),
            nat,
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

        let nat = Arc::new(NatTable::new());
        let matcher = Arc::new(RuleMatcher::with_self_pid(
            9999,
            vec!["app.exe".into()],
            vec![],
        ));
        let process_cache = Arc::new(ProcessCache::new());
        let mut engine = CoalescedLookupEngine::spawn(
            LookupConfig::new(18080, 4),
            nat,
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

        let nat = Arc::new(NatTable::new());
        let matcher = Arc::new(RuleMatcher::with_self_pid(
            9999,
            vec!["curl.exe".into()],
            vec![],
        ));
        let process_cache = Arc::new(ProcessCache::new());
        let mut engine = CoalescedLookupEngine::spawn(
            LookupConfig::new(18080, 4),
            nat,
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
    fn fail_open_bypass_and_l1_negative_cache_on_persistent_miss() {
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

        let nat = Arc::new(NatTable::new());
        let matcher = Arc::new(RuleMatcher::with_self_pid(
            9999,
            vec!["curl.exe".into()],
            vec![],
        ));
        let process_cache = Arc::new(ProcessCache::new());
        let mut engine = CoalescedLookupEngine::spawn(
            LookupConfig::new(18080, 4),
            Arc::clone(&nat),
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

        let key = NatKey {
            local_ip,
            app_port: 55556,
        };
        assert_eq!(
            nat.lookup_outbound(&key, SocketAddrV4::new(remote_ip, 443), true),
            L1Decision::Bypass
        );
        engine.shutdown();
    }
}
