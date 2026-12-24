#![cfg(windows)]

use crate::lookup::{
    CoalescedLookupEngine, LookupConfig, LookupOutcome, LookupRequest, ResolveDecision,
};
use crate::nat::{L1Decision, NatKey, NatTable};
use crate::packet::{
    parse_ipv4_tcp, rewrite_forward_hairpin, rewrite_reverse_hairpin, ParseResult, TcpPacketMeta,
};
use crate::process::{Proto, RuleMatcher, WindowsProcessTableProvider};
use crate::process_cache::ProcessCache;
use anyhow::{anyhow, Result};
use ndisapi::{
    DirectionFlags, FilterFlags, IntermediateBuffer, IntermediateBufferArrayMut, Ndisapi,
};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent, WaitForSingleObject};

const BATCH_SIZE: usize = 64;
const PENDING_CAPACITY: usize = 2048;
const PENDING_TIMEOUT: Duration = Duration::from_millis(200);
const EXPIRED_SWEEP_INTERVAL: Duration = Duration::from_millis(25);

pub struct DriverConfig {
    pub adapter_index: usize,
    pub base_port: u16,
    pub shards: u16,
    pub upstream_socks5: Option<SocketAddrV4>,
    pub force: bool,
}

pub fn list_adapters() -> Result<()> {
    let driver = Ndisapi::new("NDISRD")
        .map_err(|e| anyhow!("failed to open WinpkFilter driver (NDISRD): {e}"))?;
    let adapters = driver.get_tcpip_bound_adapters_info()?;
    for (idx, adapter) in adapters.iter().enumerate() {
        let friendly = Ndisapi::get_friendly_adapter_name(adapter.get_name())
            .unwrap_or_else(|_| adapter.get_name().to_owned());
        println!("[{idx}] {friendly} ({})", adapter.get_name());
    }
    Ok(())
}

struct AdapterModeGuard<'a> {
    driver: &'a Ndisapi,
    adapter_handle: HANDLE,
    event: HANDLE,
    event_alive: Arc<AtomicBool>,
}

impl Drop for AdapterModeGuard<'_> {
    fn drop(&mut self) {
        self.event_alive.store(false, Ordering::SeqCst);
        let _ = self
            .driver
            .set_adapter_mode(self.adapter_handle, FilterFlags::default());
        let _ = self
            .driver
            .set_packet_event(self.adapter_handle, HANDLE::default());
        unsafe {
            let _ = CloseHandle(self.event);
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum PacketAction {
    ToMstcp,
    ToAdapter,
    /// First packet swapped into `PendingSlotPool` awaiting L2 coalesced lookup
    Deferred,
    /// Duplicate SYN for a flow already pending in L2; drop without re-enqueuing
    DropDuplicate,
}

struct PendingSlotMeta {
    generation: u64,
    key: NatKey,
    tcp: TcpPacketMeta,
    enqueued_at: Instant,
}

/// Thread-local zero-copy pool holding deferred `IntermediateBuffer`s on the packet thread.
/// Keeps non-Send `IntermediateBuffer` / `HANDLE` strictly confined to the WinpkFilter thread.
struct PendingSlotPool {
    buffers: Vec<IntermediateBuffer>,
    meta: Vec<Option<PendingSlotMeta>>,
    free_ids: Vec<usize>,
    in_flight: HashMap<NatKey, (usize, SocketAddrV4)>,
    next_gen: u64,
}

impl PendingSlotPool {
    fn new(capacity: usize) -> Self {
        Self {
            buffers: (0..capacity)
                .map(|_| IntermediateBuffer::default())
                .collect(),
            meta: (0..capacity).map(|_| None).collect(),
            free_ids: (0..capacity).rev().collect(),
            in_flight: HashMap::with_capacity(capacity / 2),
            next_gen: 0,
        }
    }

    fn is_in_flight_same_dst(&self, key: &NatKey, dst: SocketAddrV4) -> bool {
        matches!(self.in_flight.get(key), Some((_, existing_dst)) if *existing_dst == dst)
    }

    fn has_in_flight_key(&self, key: &NatKey) -> bool {
        self.in_flight.contains_key(key)
    }

    fn in_flight_len(&self) -> usize {
        self.in_flight.len()
    }

    fn defer(
        &mut self,
        pkt: &mut IntermediateBuffer,
        key: NatKey,
        tcp: TcpPacketMeta,
        now: Instant,
    ) -> Option<(usize, u64)> {
        let slot_id = self.free_ids.pop()?;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        let generation = self.next_gen;

        std::mem::swap(pkt, &mut self.buffers[slot_id]);
        let orig_dst = SocketAddrV4::new(tcp.dst_ip, tcp.dst_port);
        self.meta[slot_id] = Some(PendingSlotMeta {
            generation,
            key,
            tcp,
            enqueued_at: now,
        });
        self.in_flight.insert(key, (slot_id, orig_dst));
        Some((slot_id, generation))
    }

    fn cancel_defer(&mut self, pkt: &mut IntermediateBuffer, slot_id: usize) {
        std::mem::swap(pkt, &mut self.buffers[slot_id]);
        if let Some(m) = self.meta[slot_id].take() {
            if self.in_flight.get(&m.key).map(|(id, _)| *id) == Some(slot_id) {
                self.in_flight.remove(&m.key);
            }
        }
        self.free_ids.push(slot_id);
    }

    fn matches_generation(&self, slot_id: usize, generation: u64) -> Option<TcpPacketMeta> {
        let m = self.meta.get(slot_id)?.as_ref()?;
        if m.generation == generation {
            Some(m.tcp)
        } else {
            None
        }
    }

    fn release(&mut self, slot_id: usize) {
        if let Some(m) = self.meta[slot_id].take() {
            if self.in_flight.get(&m.key).map(|(id, _)| *id) == Some(slot_id) {
                self.in_flight.remove(&m.key);
            }
            self.free_ids.push(slot_id);
        }
    }

    fn collect_expired(&self, now: Instant, max_age: Duration, out: &mut Vec<usize>, limit: usize) {
        out.clear();
        if self.in_flight.is_empty() || limit == 0 {
            return;
        }
        for (slot_id, slot) in self.meta.iter().enumerate() {
            if let Some(m) = slot {
                if now.saturating_duration_since(m.enqueued_at) >= max_age {
                    out.push(slot_id);
                    if out.len() >= limit {
                        break;
                    }
                }
            }
        }
    }

    fn collect_all(&self, out: &mut Vec<usize>, limit: usize) {
        out.clear();
        if self.in_flight.is_empty() || limit == 0 {
            return;
        }
        for (slot_id, slot) in self.meta.iter().enumerate() {
            if slot.is_some() {
                out.push(slot_id);
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
}

pub fn run_packet_loop(
    cfg: DriverConfig,
    nat: Arc<NatTable>,
    matcher: Arc<RuleMatcher>,
    process_cache: Arc<ProcessCache>,
    running: Arc<AtomicBool>,
) -> Result<()> {
    let driver = Ndisapi::new("NDISRD")
        .map_err(|e| anyhow!("failed to open WinpkFilter driver (NDISRD): {e}"))?;
    let adapters = driver.get_tcpip_bound_adapters_info()?;
    let adapter = adapters.get(cfg.adapter_index).ok_or_else(|| {
        anyhow!(
            "adapter index {} out of range (0..{})",
            cfg.adapter_index,
            adapters.len()
        )
    })?;
    let adapter_handle = adapter.get_handle();

    let current_mode = driver.get_adapter_mode(adapter_handle)?;
    if !current_mode.is_empty() && !cfg.force {
        return Err(anyhow!(
            "adapter [{}] is already being filtered (mode={current_mode:?}); stop the other WinpkFilter app or pass --force",
            cfg.adapter_index
        ));
    }

    let friendly = Ndisapi::get_friendly_adapter_name(adapter.get_name())
        .unwrap_or_else(|_| adapter.get_name().to_owned());
    info!(
        "attaching WinpkFilter outbound tunnel on adapter [{}]: {friendly}",
        cfg.adapter_index
    );

    let event = unsafe { CreateEventW(None, true, false, PCWSTR::null())? };
    let event_alive = Arc::new(AtomicBool::new(true));
    // IMPORTANT: `_guard` MUST be declared before `lookup` so Rust's reverse drop order
    // joins the L2 lookup thread before `CloseHandle(event)` executes.
    let _guard = AdapterModeGuard {
        driver: &driver,
        adapter_handle,
        event,
        event_alive: Arc::clone(&event_alive),
    };

    // Hairpin NAT only needs outbound (OnSend) interception; inbound traffic stays in kernel space.
    driver.set_packet_event(adapter_handle, event)?;
    driver.set_adapter_mode(adapter_handle, FilterFlags::MSTCP_FLAG_SENT_TUNNEL)?;

    let event_raw = event.0 as usize;
    let running_ctrlc = Arc::clone(&running);
    let event_alive_ctrlc = Arc::clone(&event_alive);
    let _ = ctrlc::set_handler(move || {
        running_ctrlc.store(false, Ordering::SeqCst);
        if event_alive_ctrlc.load(Ordering::SeqCst) {
            unsafe {
                let _ = SetEvent(HANDLE(event_raw as *mut core::ffi::c_void));
            }
        }
    });

    let lookup_cfg = LookupConfig {
        max_queue_len: PENDING_CAPACITY,
        max_pending_age: PENDING_TIMEOUT,
        ..LookupConfig::new(cfg.base_port, cfg.shards)
    };
    let mut lookup = CoalescedLookupEngine::spawn(
        lookup_cfg,
        Arc::clone(&nat),
        matcher,
        Arc::clone(&process_cache),
        WindowsProcessTableProvider::default(),
        move || unsafe {
            let _ = SetEvent(HANDLE(event_raw as *mut core::ffi::c_void));
        },
    )?;

    let mut pool = PendingSlotPool::new(PENDING_CAPACITY);
    let mut packets: Vec<IntermediateBuffer> = (0..BATCH_SIZE)
        .map(|_| IntermediateBuffer::default())
        .collect();
    let mut actions = [PacketAction::ToAdapter; BATCH_SIZE];
    let mut ready_buf: Vec<LookupOutcome> = Vec::with_capacity(BATCH_SIZE);
    let mut mstcp_slots: Vec<usize> = Vec::with_capacity(BATCH_SIZE);
    let mut adapter_slots: Vec<usize> = Vec::with_capacity(BATCH_SIZE);
    let mut expired_slots: Vec<usize> = Vec::with_capacity(BATCH_SIZE);
    let mut last_sweep = Instant::now();
    let mut warned_lso = false;

    while running.load(Ordering::Relaxed) {
        flush_ready_packets(
            &driver,
            &lookup,
            &mut pool,
            &mut ready_buf,
            &mut mstcp_slots,
            &mut adapter_slots,
        );
        if last_sweep.elapsed() >= EXPIRED_SWEEP_INTERVAL {
            flush_expired_packets(&driver, &mut pool, &mut expired_slots);
            last_sweep = Instant::now();
        }

        if !lookup.has_ready() {
            let _ = unsafe { WaitForSingleObject(event, 20) };
        }
        if !running.load(Ordering::Relaxed) {
            break;
        }

        // ResetEvent MUST happen before draining ReadyQueue and NIC packets to guarantee zero lost wakeups.
        unsafe {
            let _ = ResetEvent(event);
        }

        flush_ready_packets(
            &driver,
            &lookup,
            &mut pool,
            &mut ready_buf,
            &mut mstcp_slots,
            &mut adapter_slots,
        );

        loop {
            let to_read = IntermediateBufferArrayMut::new(packets.iter_mut());
            let read_n = driver
                .read_packets_unsorted::<BATCH_SIZE>(&to_read.into())
                .unwrap_or(0);
            if read_n == 0 {
                break;
            }

            // Pass 1: classify & rewrite in place, or defer unknown SYN packets without blocking
            for (pkt, action) in packets[..read_n]
                .iter_mut()
                .zip(actions[..read_n].iter_mut())
            {
                if !pkt
                    .get_device_flags()
                    .contains(DirectionFlags::PACKET_FLAG_ON_SEND)
                {
                    *action = PacketAction::ToMstcp;
                    continue;
                }

                *action = process_outbound_packet(
                    pkt,
                    &cfg,
                    &nat,
                    &lookup,
                    &mut pool,
                    &mut warned_lso,
                );
            }

            // Pass 2: batch-reinject non-deferred packets into MSTCP or physical adapter
            let mut to_mstcp: [Option<&IntermediateBuffer>; BATCH_SIZE] = [None; BATCH_SIZE];
            let mut to_mstcp_n = 0usize;
            let mut to_adapter: [Option<&IntermediateBuffer>; BATCH_SIZE] = [None; BATCH_SIZE];
            let mut to_adapter_n = 0usize;

            for (pkt, &action) in packets[..read_n].iter().zip(&actions[..read_n]) {
                match action {
                    PacketAction::ToMstcp => {
                        to_mstcp[to_mstcp_n] = Some(pkt);
                        to_mstcp_n += 1;
                    }
                    PacketAction::ToAdapter => {
                        to_adapter[to_adapter_n] = Some(pkt);
                        to_adapter_n += 1;
                    }
                    PacketAction::Deferred | PacketAction::DropDuplicate => {}
                }
            }

            if to_mstcp_n > 0 {
                if let Err(err) =
                    driver.send_packets_to_mstcp_unsorted::<BATCH_SIZE>(&to_mstcp, to_mstcp_n)
                {
                    warn!("send_packets_to_mstcp_unsorted failed: {err}");
                }
            }
            if to_adapter_n > 0 {
                if let Err(err) =
                    driver.send_packets_to_adapters_unsorted::<BATCH_SIZE>(&to_adapter, to_adapter_n)
                {
                    warn!("send_packets_to_adapters_unsorted failed: {err}");
                }
            }

            if lookup.has_ready() {
                flush_ready_packets(
                    &driver,
                    &lookup,
                    &mut pool,
                    &mut ready_buf,
                    &mut mstcp_slots,
                    &mut adapter_slots,
                );
            }
        }
    }

    // Stop L2 lookup thread first, then fail-open any remaining deferred packets before detaching.
    let stats = lookup.stats();
    lookup.shutdown();
    drain_all_pending_to_adapter(&driver, &mut pool, &mut expired_slots);

    let pstats = process_cache.stats();
    let avg_coalesce = if stats.coalesced_batches > 0 {
        stats.submitted as f64 / stats.coalesced_batches as f64
    } else {
        0.0
    };
    info!(
        "packet loop stopped (L2: submitted={}, batches={}, avg_batch={avg_coalesce:.2}, tcp_snapshots={}, udp_snapshots={}, retries={}, pid_batch_hits={}, etw_cache_hits={}, fail_open_drops={}; L3: records={}, active_pids={}, precomputed={}, etw_starts={}, etw_stops={})",
        stats.submitted,
        stats.coalesced_batches,
        stats.tcp_snapshots,
        stats.udp_snapshots,
        stats.retries,
        stats.pid_cache_hits,
        stats.etw_cache_hits,
        stats.fail_open_drops,
        pstats.entries,
        pstats.active_pids,
        pstats.precomputed_decisions,
        pstats.etw_starts,
        pstats.etw_stops
    );
    Ok(())
}

fn process_outbound_packet(
    pkt: &mut IntermediateBuffer,
    cfg: &DriverConfig,
    nat: &NatTable,
    lookup: &CoalescedLookupEngine,
    pool: &mut PendingSlotPool,
    warned_lso: &mut bool,
) -> PacketAction {
    let frame = pkt.get_data_mut();
    let meta = match parse_ipv4_tcp(frame) {
        ParseResult::Tcp(meta) => meta,
        ParseResult::PossibleLso => {
            if !*warned_lso {
                *warned_lso = true;
                warn!(
                    "detected IPv4 TCP packet with total_len=0 (likely NIC LSO/TSO offload); consider disabling LSO on this adapter if connections stall"
                );
            }
            return PacketAction::ToAdapter;
        }
        ParseResult::NotTarget => return PacketAction::ToAdapter,
    };

    if let Some(upstream) = cfg.upstream_socks5 {
        if meta.dst_ip == *upstream.ip() && meta.dst_port == upstream.port() {
            return PacketAction::ToAdapter;
        }
    }

    if should_bypass_ip(meta.dst_ip) {
        return PacketAction::ToAdapter;
    }

    // Path A: reply from local transparent listener (LocalIP:ProxyPort -> Remote:AppPort)
    let port_end = cfg.base_port.saturating_add(cfg.shards);
    if meta.src_port >= cfg.base_port && meta.src_port < port_end {
        let key = NatKey {
            local_ip: meta.src_ip,
            app_port: meta.dst_port,
        };
        if let Some(entry) = nat.get_and_touch(&key) {
            if entry.proxy_port == meta.src_port && *entry.orig_dst.ip() == meta.dst_ip {
                rewrite_reverse_hairpin(frame, &meta, entry.orig_dst.port());
                return PacketAction::ToMstcp;
            }
        }
        return PacketAction::ToAdapter;
    }

    // Path B: outbound packet from application (LocalIP:AppPort -> Remote:OrigDstPort)
    let key = NatKey {
        local_ip: meta.src_ip,
        app_port: meta.src_port,
    };
    let dst = SocketAddrV4::new(meta.dst_ip, meta.dst_port);

    match nat.lookup_outbound(&key, dst, meta.is_syn_only) {
        L1Decision::Proxy(entry) => {
            rewrite_forward_hairpin(frame, &meta, entry.proxy_port);
            return PacketAction::ToMstcp;
        }
        L1Decision::Bypass => return PacketAction::ToAdapter,
        L1Decision::Miss => {}
    }

    // L1 Miss (only reached for TCP SYN-only): defer to L2 coalesced lookup without blocking.
    if pool.is_in_flight_same_dst(&key, dst) {
        return PacketAction::DropDuplicate;
    }
    if pool.has_in_flight_key(&key) {
        // Rare immediate port reuse while previous destination is still resolving: fail open.
        return PacketAction::ToAdapter;
    }

    let now = Instant::now();
    let Some((slot_id, generation)) = pool.defer(pkt, key, meta, now) else {
        // PendingSlotPool exhausted: fail-open to NIC instead of blocking hot path.
        return PacketAction::ToAdapter;
    };

    let req = LookupRequest {
        slot_id,
        generation,
        proto: Proto::Tcp,
        local_ip: meta.src_ip,
        local_port: meta.src_port,
        remote_ip: meta.dst_ip,
        remote_port: meta.dst_port,
        enqueued_at: now,
        retries: 0,
    };

    if lookup.enqueue(req) {
        PacketAction::Deferred
    } else {
        pool.cancel_defer(pkt, slot_id);
        PacketAction::ToAdapter
    }
}

fn flush_ready_packets(
    driver: &Ndisapi,
    lookup: &CoalescedLookupEngine,
    pool: &mut PendingSlotPool,
    ready_buf: &mut Vec<LookupOutcome>,
    mstcp_slots: &mut Vec<usize>,
    adapter_slots: &mut Vec<usize>,
) {
    while lookup.drain_ready(ready_buf, BATCH_SIZE) > 0 {
        mstcp_slots.clear();
        adapter_slots.clear();

        for &outcome in ready_buf.iter() {
            let Some(tcp_meta) = pool.matches_generation(outcome.slot_id, outcome.generation) else {
                // Slot was already expired and reclaimed; ignore stale outcome.
                continue;
            };
            match outcome.decision {
                ResolveDecision::Proxy { proxy_port } => {
                    rewrite_forward_hairpin(
                        pool.buffers[outcome.slot_id].get_data_mut(),
                        &tcp_meta,
                        proxy_port,
                    );
                    mstcp_slots.push(outcome.slot_id);
                }
                ResolveDecision::Bypass => {
                    adapter_slots.push(outcome.slot_id);
                }
            }
        }

        if !mstcp_slots.is_empty() {
            let mut to_mstcp: [Option<&IntermediateBuffer>; BATCH_SIZE] = [None; BATCH_SIZE];
            for (idx, &slot_id) in mstcp_slots.iter().enumerate() {
                to_mstcp[idx] = Some(&pool.buffers[slot_id]);
            }
            if let Err(err) =
                driver.send_packets_to_mstcp_unsorted::<BATCH_SIZE>(&to_mstcp, mstcp_slots.len())
            {
                warn!("deferred send_packets_to_mstcp_unsorted failed: {err}");
            }
        }

        if !adapter_slots.is_empty() {
            let mut to_adapter: [Option<&IntermediateBuffer>; BATCH_SIZE] = [None; BATCH_SIZE];
            for (idx, &slot_id) in adapter_slots.iter().enumerate() {
                to_adapter[idx] = Some(&pool.buffers[slot_id]);
            }
            if let Err(err) = driver
                .send_packets_to_adapters_unsorted::<BATCH_SIZE>(&to_adapter, adapter_slots.len())
            {
                warn!("deferred send_packets_to_adapters_unsorted failed: {err}");
            }
        }

        for &slot_id in mstcp_slots.iter().chain(adapter_slots.iter()) {
            pool.release(slot_id);
        }
    }
}

fn flush_expired_packets(
    driver: &Ndisapi,
    pool: &mut PendingSlotPool,
    expired_slots: &mut Vec<usize>,
) {
    if pool.in_flight_len() == 0 {
        return;
    }
    let now = Instant::now();
    loop {
        pool.collect_expired(now, PENDING_TIMEOUT, expired_slots, BATCH_SIZE);
        if expired_slots.is_empty() {
            break;
        }
        let mut to_adapter: [Option<&IntermediateBuffer>; BATCH_SIZE] = [None; BATCH_SIZE];
        for (idx, &slot_id) in expired_slots.iter().enumerate() {
            to_adapter[idx] = Some(&pool.buffers[slot_id]);
        }
        if let Err(err) = driver
            .send_packets_to_adapters_unsorted::<BATCH_SIZE>(&to_adapter, expired_slots.len())
        {
            warn!("expired fail-open send_packets_to_adapters_unsorted failed: {err}");
        }
        for &slot_id in expired_slots.iter() {
            pool.release(slot_id);
        }
    }
}

fn drain_all_pending_to_adapter(
    driver: &Ndisapi,
    pool: &mut PendingSlotPool,
    slots: &mut Vec<usize>,
) {
    loop {
        pool.collect_all(slots, BATCH_SIZE);
        if slots.is_empty() {
            break;
        }
        let mut to_adapter: [Option<&IntermediateBuffer>; BATCH_SIZE] = [None; BATCH_SIZE];
        for (idx, &slot_id) in slots.iter().enumerate() {
            to_adapter[idx] = Some(&pool.buffers[slot_id]);
        }
        let _ = driver.send_packets_to_adapters_unsorted::<BATCH_SIZE>(&to_adapter, slots.len());
        for &slot_id in slots.iter() {
            pool.release(slot_id);
        }
    }
}

fn should_bypass_ip(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
        || ip.is_unspecified()
}
