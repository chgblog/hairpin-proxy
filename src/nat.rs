use dashmap::DashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NatKey {
    pub local_ip: Ipv4Addr,
    pub app_port: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct NatSnapshot {
    pub orig_dst: SocketAddrV4,
    pub proxy_port: u16,
    pub closed: bool,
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

pub struct NatTable {
    epoch: Instant,
    map: DashMap<NatKey, NatEntry>,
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
        }
    }

    fn now_ms(&self) -> u64 {
        // Never return 0 so 0 can act as the sentinel for "not closed".
        (self.epoch.elapsed().as_millis() as u64).max(1)
    }

    pub fn insert(&self, key: NatKey, orig_dst: SocketAddrV4, proxy_port: u16) {
        let now = self.now_ms();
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

    pub fn remove(&self, key: &NatKey) {
        self.map.remove(key);
    }

    /// Reclaims stale entries across three lifecycle stages:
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

        let before = self.map.len();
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
        before.saturating_sub(self.map.len())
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
}
