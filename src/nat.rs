use dashmap::DashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NatKey {
    pub local_ip: Ipv4Addr,
    pub remote_ip: Ipv4Addr,
    pub app_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatSnapshot {
    pub flow_id: u64,
    pub orig_dst: SocketAddrV4,
    pub proxy_port: u16,
    pub closed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L1Decision {
    Proxy(NatSnapshot),
    Bypass,
    Miss,
}

struct NatEntry {
    flow_id: u64,
    orig_dst: SocketAddrV4,
    proxy_port: u16,
    /// Milliseconds since `NatTable::epoch`
    last_active_ms: AtomicU64,
    accepted: AtomicBool,
    /// 0 means still open; non-zero is ms since `NatTable::epoch` when closed
    closed_at_ms: AtomicU64,
}

struct BypassEntry {
    orig_dst: SocketAddrV4,
    /// Milliseconds since `NatTable::epoch` when this negative cache entry expires
    expires_at_ms: AtomicU64,
}

pub struct NatTable {
    epoch: Instant,
    next_flow_id: AtomicU64,
    map: DashMap<NatKey, NatEntry>,
    bypass: DashMap<NatKey, BypassEntry>,
}

impl Default for NatTable {
    fn default() -> Self {
        Self::new()
    }
}

impl NatTable {
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            next_flow_id: AtomicU64::new(1),
            map: DashMap::new(),
            bypass: DashMap::new(),
        }
    }

    fn now_ms(&self) -> u64 {
        // Never return 0 so 0 can act as the sentinel for "not closed".
        (self.epoch.elapsed().as_millis() as u64).max(1)
    }

    pub fn insert(&self, key: NatKey, orig_dst: SocketAddrV4, proxy_port: u16) -> u64 {
        debug_assert_eq!(key.remote_ip, *orig_dst.ip());
        let now = self.now_ms();
        let flow_id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        self.bypass.remove(&key);
        self.map.insert(
            key,
            NatEntry {
                flow_id,
                orig_dst,
                proxy_port,
                last_active_ms: AtomicU64::new(now),
                accepted: AtomicBool::new(false),
                closed_at_ms: AtomicU64::new(0),
            },
        );
        flow_id
    }

    /// Inserts an L2-resolved proxy entry without clobbering a newer active flow
    /// bound to a different destination on the same `(local_ip, remote_ip, app_port)`.
    pub fn insert_from_l2(&self, key: NatKey, orig_dst: SocketAddrV4, proxy_port: u16) -> bool {
        debug_assert_eq!(key.remote_ip, *orig_dst.ip());
        if let Some(existing) = self.map.get(&key) {
            let is_open = existing.closed_at_ms.load(Ordering::Acquire) == 0;
            if is_open && existing.orig_dst != orig_dst {
                return false;
            }
        }
        self.insert(key, orig_dst, proxy_port);
        true
    }

    /// Writes a short-TTL negative cache entry so retransmitted SYNs for non-proxied
    /// flows do not repeatedly trigger L2 kernel table snapshots.
    pub fn insert_bypass(&self, key: NatKey, orig_dst: SocketAddrV4, ttl: Duration) {
        debug_assert_eq!(key.remote_ip, *orig_dst.ip());
        if let Some(existing) = self.map.get(&key) {
            let is_open = existing.closed_at_ms.load(Ordering::Acquire) == 0;
            if is_open && existing.orig_dst != orig_dst {
                return;
            }
        }
        let expires_at = self.now_ms().saturating_add(ttl.as_millis() as u64);
        self.bypass.insert(
            key,
            BypassEntry {
                orig_dst,
                expires_at_ms: AtomicU64::new(expires_at),
            },
        );
    }

    /// Hot-path lookup: only acquires a shared read lock on the DashMap shard.
    pub fn get_and_touch(&self, key: &NatKey) -> Option<NatSnapshot> {
        let entry = self.map.get(key)?;
        entry.last_active_ms.store(self.now_ms(), Ordering::Relaxed);
        Some(NatSnapshot {
            flow_id: entry.flow_id,
            orig_dst: entry.orig_dst,
            proxy_port: entry.proxy_port,
            closed: entry.closed_at_ms.load(Ordering::Acquire) != 0,
        })
    }

    /// Hot-path L1 decision for outbound application packets.
    /// Non-SYN packets never trigger an L2 lookup (`Miss` is only returned for `is_syn_only`).
    pub fn lookup_outbound(
        &self,
        key: &NatKey,
        dst: SocketAddrV4,
        is_syn_only: bool,
    ) -> L1Decision {
        let now = self.now_ms();
        let mut evict_nat = false;

        if let Some(entry) = self.map.get(key) {
            let same_dst = entry.orig_dst == dst;
            let closed = entry.closed_at_ms.load(Ordering::Acquire) != 0;
            if is_syn_only {
                if !closed && same_dst {
                    entry.last_active_ms.store(now, Ordering::Relaxed);
                    return L1Decision::Proxy(NatSnapshot {
                        flow_id: entry.flow_id,
                        orig_dst: entry.orig_dst,
                        proxy_port: entry.proxy_port,
                        closed: false,
                    });
                }
                // Port reused after close or for a different destination: evict stale entry.
                evict_nat = true;
            } else if same_dst {
                entry.last_active_ms.store(now, Ordering::Relaxed);
                return L1Decision::Proxy(NatSnapshot {
                    flow_id: entry.flow_id,
                    orig_dst: entry.orig_dst,
                    proxy_port: entry.proxy_port,
                    closed,
                });
            } else {
                return L1Decision::Bypass;
            }
        }

        if evict_nat {
            self.map.remove(key);
        }

        if !is_syn_only {
            return L1Decision::Bypass;
        }

        let mut evict_bypass = false;
        if let Some(entry) = self.bypass.get(key) {
            let expired = now >= entry.expires_at_ms.load(Ordering::Acquire);
            if !expired && entry.orig_dst == dst {
                return L1Decision::Bypass;
            }
            evict_bypass = true;
        }
        if evict_bypass {
            self.bypass.remove(key);
        }

        L1Decision::Miss
    }

    pub fn mark_accepted(&self, key: &NatKey) -> Option<NatSnapshot> {
        let entry = self.map.get(key)?;
        entry.accepted.store(true, Ordering::Release);
        entry.last_active_ms.store(self.now_ms(), Ordering::Relaxed);
        Some(NatSnapshot {
            flow_id: entry.flow_id,
            orig_dst: entry.orig_dst,
            proxy_port: entry.proxy_port,
            closed: entry.closed_at_ms.load(Ordering::Acquire) != 0,
        })
    }

    /// Marks the NAT entry as closed only if it still belongs to `flow_id`.
    /// Prevents a delayed `NatCloseGuard::drop` from an older flow on a reused port
    /// from closing and prematurely GC-evicting a newer active connection.
    pub fn mark_closed(&self, key: &NatKey, flow_id: u64) -> bool {
        if let Some(entry) = self.map.get(key) {
            if entry.flow_id != flow_id {
                return false;
            }
            return entry
                .closed_at_ms
                .compare_exchange(0, self.now_ms(), Ordering::Release, Ordering::Relaxed)
                .is_ok();
        }
        false
    }

    /// Reclaims stale entries across three lifecycle stages and expired L1 bypass entries:
    /// - `unaccepted_ttl`: SYN was rewritten but local listener never accepted (e.g. firewall drop)
    /// - `active_idle_ttl`: safety upper bound for long-idle accepted flows (kept refreshed by proxy TCP keepalive)
    /// - `closed_grace`: short grace period after proxy relay closes so trailing FIN-ACK/RST still reverse-NAT
    pub fn gc(
        &self,
        unaccepted_ttl: Duration,
        active_idle_ttl: Duration,
        closed_grace: Duration,
    ) -> usize {
        let now = self.now_ms();
        let unaccepted_ms = unaccepted_ttl.as_millis() as u64;
        let active_ms = active_idle_ttl.as_millis() as u64;
        let grace_ms = closed_grace.as_millis() as u64;

        let mut removed = 0usize;
        self.map.retain(|_, v| {
            let keep = {
                let closed_at = v.closed_at_ms.load(Ordering::Acquire);
                if closed_at != 0 {
                    now.saturating_sub(closed_at) < grace_ms
                } else {
                    let idle = now.saturating_sub(v.last_active_ms.load(Ordering::Relaxed));
                    if v.accepted.load(Ordering::Acquire) {
                        idle < active_ms
                    } else {
                        idle < unaccepted_ms
                    }
                }
            };
            if !keep {
                removed += 1;
            }
            keep
        });
        self.bypass.retain(|_, v| {
            let keep = now < v.expires_at_ms.load(Ordering::Acquire);
            if !keep {
                removed += 1;
            }
            keep
        });

        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_lifecycle_and_gc() {
        let table = NatTable::new();
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let key = NatKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 10),
            remote_ip,
            app_port: 54321,
        };
        let dst = SocketAddrV4::new(remote_ip, 443);

        let flow_id = table.insert(key, dst, 18080);
        let snap = table.mark_accepted(&key).unwrap();
        assert_eq!(snap.flow_id, flow_id);
        assert_eq!(snap.orig_dst, dst);
        assert!(!snap.closed);

        assert!(table.mark_closed(&key, snap.flow_id));
        let closed_snap = table.get_and_touch(&key).unwrap();
        assert!(closed_snap.closed);

        // Zero grace period should reclaim closed entry immediately
        assert_eq!(
            table.gc(
                Duration::from_secs(30),
                Duration::from_secs(600),
                Duration::ZERO
            ),
            1
        );
        assert!(table.get_and_touch(&key).is_none());
    }

    #[test]
    fn bypass_negative_cache_and_port_reuse() {
        let table = NatTable::new();
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip1 = Ipv4Addr::new(1, 1, 1, 1);
        let remote_ip2 = Ipv4Addr::new(8, 8, 8, 8);
        let key1 = NatKey {
            local_ip,
            remote_ip: remote_ip1,
            app_port: 50000,
        };
        let key2 = NatKey {
            local_ip,
            remote_ip: remote_ip2,
            app_port: 50000,
        };
        let dst1_443 = SocketAddrV4::new(remote_ip1, 443);
        let dst1_80 = SocketAddrV4::new(remote_ip1, 80);
        let dst2_443 = SocketAddrV4::new(remote_ip2, 443);

        // Fresh SYN misses L1; non-SYN bypasses without L2 lookup
        assert_eq!(table.lookup_outbound(&key1, dst1_443, true), L1Decision::Miss);
        assert_eq!(table.lookup_outbound(&key1, dst1_443, false), L1Decision::Bypass);

        // Negative cache hit on same destination SYN retransmission
        table.insert_bypass(key1, dst1_443, Duration::from_secs(15));
        assert_eq!(table.lookup_outbound(&key1, dst1_443, true), L1Decision::Bypass);

        // Same ephemeral port toward a different remote IP is isolated under its own NatKey
        assert_eq!(table.lookup_outbound(&key2, dst2_443, true), L1Decision::Miss);
        // Existing bypass entry for remote_ip1 remains intact
        assert_eq!(table.lookup_outbound(&key1, dst1_443, true), L1Decision::Bypass);

        // Ephemeral port reused for a different destination port on the same remote IP must miss
        assert_eq!(table.lookup_outbound(&key1, dst1_80, true), L1Decision::Miss);

        // Zero-TTL bypass entry should be reclaimed by GC
        table.insert_bypass(key1, dst1_80, Duration::ZERO);
        assert_eq!(
            table.gc(
                Duration::from_secs(30),
                Duration::from_secs(600),
                Duration::from_secs(15)
            ),
            1
        );
    }

    #[test]
    fn l2_insert_does_not_clobber_active_different_dst() {
        let table = NatTable::new();
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let key = NatKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 10),
            remote_ip,
            app_port: 51111,
        };
        let active_dst = SocketAddrV4::new(remote_ip, 443);
        let stale_dst = SocketAddrV4::new(remote_ip, 80);

        table.insert(key, active_dst, 18080);
        assert!(!table.insert_from_l2(key, stale_dst, 18081));
        assert_eq!(table.get_and_touch(&key).unwrap().orig_dst, active_dst);
    }

    #[test]
    fn stale_mark_closed_does_not_close_reused_port_flow() {
        let table = NatTable::new();
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let key = NatKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 10),
            remote_ip,
            app_port: 54321,
        };
        let dst_a = SocketAddrV4::new(remote_ip, 80);
        let dst_b = SocketAddrV4::new(remote_ip, 443);

        // Flow A is inserted and accepted by the proxy task
        let flow_a = table.insert(key, dst_a, 18080);
        let snap_a = table.mark_accepted(&key).unwrap();
        assert_eq!(snap_a.flow_id, flow_a);

        // App closes its side of Flow A and immediately reuses the port for Flow B
        assert_eq!(table.lookup_outbound(&key, dst_b, true), L1Decision::Miss);
        let flow_b = table.insert(key, dst_b, 18080);
        assert!(flow_b > flow_a);
        let snap_b = table.mark_accepted(&key).unwrap();
        assert_eq!(snap_b.flow_id, flow_b);
        assert!(!snap_b.closed);

        // Flow A's Tokio task exits later and drops its NatCloseGuard -> must NOT close Flow B
        assert!(!table.mark_closed(&key, flow_a));
        let after_stale = table.get_and_touch(&key).unwrap();
        assert_eq!(after_stale.flow_id, flow_b);
        assert_eq!(after_stale.orig_dst, dst_b);
        assert!(!after_stale.closed);

        // GC with zero closed grace must not evict active Flow B
        assert_eq!(
            table.gc(
                Duration::from_secs(30),
                Duration::from_secs(600),
                Duration::ZERO
            ),
            0
        );
        assert!(table.get_and_touch(&key).is_some());

        // Closing with Flow B's own flow_id works normally
        assert!(table.mark_closed(&key, flow_b));
        assert!(table.get_and_touch(&key).unwrap().closed);
    }

    #[test]
    fn same_app_port_different_remote_ips_are_isolated() {
        let table = NatTable::new();
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_a = Ipv4Addr::new(93, 184, 216, 34);
        let remote_b = Ipv4Addr::new(1, 1, 1, 1);
        let key_a = NatKey {
            local_ip,
            remote_ip: remote_a,
            app_port: 54321,
        };
        let key_b = NatKey {
            local_ip,
            remote_ip: remote_b,
            app_port: 54321,
        };
        let dst_a = SocketAddrV4::new(remote_a, 443);
        let dst_b = SocketAddrV4::new(remote_b, 443);

        let flow_a = table.insert(key_a, dst_a, 18080);
        let _ = table.mark_accepted(&key_a).unwrap();

        // New flow on the same local port to a different remote IP does not evict Flow A
        assert_eq!(table.lookup_outbound(&key_b, dst_b, true), L1Decision::Miss);
        let flow_b = table.insert(key_b, dst_b, 18080);
        let _ = table.mark_accepted(&key_b).unwrap();

        // Both entries coexist cleanly
        assert_eq!(table.get_and_touch(&key_a).unwrap().flow_id, flow_a);
        assert_eq!(table.get_and_touch(&key_b).unwrap().flow_id, flow_b);

        // Closing Flow A keeps its TIME_WAIT entry alive while Flow B remains open
        assert!(table.mark_closed(&key_a, flow_a));
        assert!(table.get_and_touch(&key_a).unwrap().closed);
        assert!(!table.get_and_touch(&key_b).unwrap().closed);
        assert!(matches!(
            table.lookup_outbound(&key_a, dst_a, false),
            L1Decision::Proxy(s) if s.closed && s.flow_id == flow_a
        ));

        // GC reclaims only closed Flow A; active Flow B stays intact
        assert_eq!(
            table.gc(
                Duration::from_secs(30),
                Duration::from_secs(600),
                Duration::ZERO
            ),
            1
        );
        assert!(table.get_and_touch(&key_a).is_none());
        let still_b = table.get_and_touch(&key_b).unwrap();
        assert_eq!(still_b.flow_id, flow_b);
        assert!(!still_b.closed);
    }

    #[test]
    fn gc_counts_removals_across_closed_unaccepted_and_bypass_entries() {
        let table = NatTable::new();
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let dst = SocketAddrV4::new(remote_ip, 443);

        let k_active = NatKey {
            local_ip,
            remote_ip,
            app_port: 40001,
        };
        let k_closed = NatKey {
            local_ip,
            remote_ip,
            app_port: 40002,
        };
        let k_unaccepted = NatKey {
            local_ip,
            remote_ip,
            app_port: 40003,
        };
        let k_bypass_expired = NatKey {
            local_ip,
            remote_ip,
            app_port: 40004,
        };
        let k_bypass_live = NatKey {
            local_ip,
            remote_ip,
            app_port: 40005,
        };

        table.insert(k_active, dst, 18080);
        table.mark_accepted(&k_active).unwrap();

        let closed_id = table.insert(k_closed, dst, 18080);
        table.mark_accepted(&k_closed).unwrap();
        assert!(table.mark_closed(&k_closed, closed_id));

        table.insert(k_unaccepted, dst, 18080);
        table.insert_bypass(k_bypass_expired, dst, Duration::ZERO);
        table.insert_bypass(k_bypass_live, dst, Duration::from_secs(60));

        assert_eq!(
            table.gc(Duration::ZERO, Duration::from_secs(3600), Duration::ZERO),
            3
        );
        assert!(table.get_and_touch(&k_active).is_some());
        assert!(table.get_and_touch(&k_closed).is_none());
        assert!(table.get_and_touch(&k_unaccepted).is_none());
        assert_eq!(table.lookup_outbound(&k_bypass_expired, dst, true), L1Decision::Miss);
        assert_eq!(table.lookup_outbound(&k_bypass_live, dst, true), L1Decision::Bypass);
    }
}
