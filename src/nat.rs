use dashmap::DashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NatKey {
    pub local_ip: Ipv4Addr,
    pub app_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatSnapshot {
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
            map: DashMap::new(),
            bypass: DashMap::new(),
        }
    }

    fn now_ms(&self) -> u64 {
        // Never return 0 so 0 can act as the sentinel for "not closed".
        (self.epoch.elapsed().as_millis() as u64).max(1)
    }

    pub fn insert(&self, key: NatKey, orig_dst: SocketAddrV4, proxy_port: u16) {
        let now = self.now_ms();
        self.bypass.remove(&key);
        self.map.insert(
            key,
            NatEntry {
                orig_dst,
                proxy_port,
                last_active_ms: AtomicU64::new(now),
                accepted: AtomicBool::new(false),
                closed_at_ms: AtomicU64::new(0),
            },
        );
    }

    /// Inserts an L2-resolved proxy entry without clobbering a newer active flow
    /// bound to a different destination on the same `(local_ip, app_port)`.
    pub fn insert_from_l2(&self, key: NatKey, orig_dst: SocketAddrV4, proxy_port: u16) -> bool {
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
            orig_dst: entry.orig_dst,
            proxy_port: entry.proxy_port,
            closed: entry.closed_at_ms.load(Ordering::Acquire) != 0,
        })
    }

    pub fn mark_closed(&self, key: &NatKey) {
        if let Some(entry) = self.map.get(key) {
            let _ = entry.closed_at_ms.compare_exchange(
                0,
                self.now_ms(),
                Ordering::Release,
                Ordering::Relaxed,
            );
        }
    }

    /// Reclaims stale entries across three lifecycle stages and expired L1 bypass entries:
    /// - `unaccepted_ttl`: SYN was rewritten but local listener never accepted (e.g. firewall drop)
    /// - `active_idle_ttl`: safety upper bound for long-idle accepted flows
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

        let before = self.map.len() + self.bypass.len();
        self.map.retain(|_, v| {
            let closed_at = v.closed_at_ms.load(Ordering::Acquire);
            if closed_at != 0 {
                return now.saturating_sub(closed_at) < grace_ms;
            }
            let idle = now.saturating_sub(v.last_active_ms.load(Ordering::Relaxed));
            if v.accepted.load(Ordering::Acquire) {
                idle < active_ms
            } else {
                idle < unaccepted_ms
            }
        });
        self.bypass
            .retain(|_, v| now < v.expires_at_ms.load(Ordering::Acquire));

        let after = self.map.len() + self.bypass.len();
        before.saturating_sub(after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_lifecycle_and_gc() {
        let table = NatTable::new();
        let key = NatKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 10),
            app_port: 54321,
        };
        let dst = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443);

        table.insert(key, dst, 18080);
        let snap = table.mark_accepted(&key).unwrap();
        assert_eq!(snap.orig_dst, dst);
        assert!(!snap.closed);

        table.mark_closed(&key);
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
        let key = NatKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 10),
            app_port: 50000,
        };
        let dst1 = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443);
        let dst2 = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 443);

        // Fresh SYN misses L1; non-SYN bypasses without L2 lookup
        assert_eq!(table.lookup_outbound(&key, dst1, true), L1Decision::Miss);
        assert_eq!(table.lookup_outbound(&key, dst1, false), L1Decision::Bypass);

        // Negative cache hit on same destination SYN retransmission
        table.insert_bypass(key, dst1, Duration::from_secs(15));
        assert_eq!(table.lookup_outbound(&key, dst1, true), L1Decision::Bypass);

        // Ephemeral port reused for a different destination must miss and re-evaluate
        assert_eq!(table.lookup_outbound(&key, dst2, true), L1Decision::Miss);

        // Zero-TTL bypass entry should be reclaimed by GC
        table.insert_bypass(key, dst2, Duration::ZERO);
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
        let key = NatKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 10),
            app_port: 51111,
        };
        let active_dst = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443);
        let stale_dst = SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 80);

        table.insert(key, active_dst, 18080);
        assert!(!table.insert_from_l2(key, stale_dst, 18081));
        assert_eq!(table.get_and_touch(&key).unwrap().orig_dst, active_dst);
    }
}
