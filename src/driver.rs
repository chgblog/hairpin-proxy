#![cfg(windows)]

use crate::adapter::{
    compute_reconcile_plan, enumerate_adapters, select_target_adapters, AdapterDescriptor,
    AdapterSelection, NetworkChangeMonitor, TopologyDebouncer,
};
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
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent, WaitForSingleObject};

const BATCH_SIZE: usize = 64;
/// Upper bound on consecutive NIC read batches before yielding back to the outer loop,
/// preventing sustained traffic from starving outer-loop maintenance (e.g. fallback topology poll).
const MAX_INNER_BATCHES: usize = 32;
const PENDING_CAPACITY: usize = 2048;
const PENDING_TIMEOUT: Duration = Duration::from_millis(200);
const EXPIRED_SWEEP_INTERVAL: Duration = Duration::from_millis(25);
const BYPASS_TTL: Duration = Duration::from_secs(15);
/// Quiet debounce window coalescing bursty Windows interface / DHCP events.
const TOPOLOGY_DEBOUNCE: Duration = Duration::from_millis(300);
/// Upper bound ensuring continuous interface flapping can never starve topology reconciliation.
const TOPOLOGY_MAX_DEFER: Duration = Duration::from_millis(1500);
/// Fallback poll interval only used when Windows IP Helper change notifications fail to register.
const TOPOLOGY_FALLBACK_POLL: Duration = Duration::from_secs(5);

pub struct DriverConfig {
    pub adapter_selection: AdapterSelection,
    pub base_port: u16,
    pub shards: u16,
    pub upstream_socks5: Option<SocketAddrV4>,
    pub force: bool,
}

pub fn list_adapters() -> Result<()> {
    let driver = Ndisapi::new("NDISRD")
        .map_err(|e| anyhow!("failed to open WinpkFilter driver (NDISRD): {e}"))?;
    let adapters = enumerate_adapters(&driver)?;
    if adapters.is_empty() {
        println!("(no TCP/IP bound WinpkFilter adapters found)");
        return Ok(());
    }
    for adapter in &adapters {
        println!("{}", adapter.format_summary());
    }
    Ok(())
}

/// `Send` wrapper around a Win32 Event `HANDLE` (`HANDLE(*mut c_void)` is `!Send` in `windows` 0.62).
#[derive(Clone, Copy)]
struct SendHandle(HANDLE);

// SAFETY: Win32 Event handles are process-wide kernel handles; signaling (`SetEvent`) and closing
// (`CloseHandle`) from different threads are safe when serialized by `SharedEventHandle`'s `Mutex`.
unsafe impl Send for SendHandle {}

/// Mutex-guarded, close-once wrapper around a Win32 Event `HANDLE`.
///
/// Serializes `SetEvent` (`signal`) and `CloseHandle` (`close`) under the same
/// `Mutex<Option<SendHandle>>`, eliminating the TOCTOU Use-After-Close race where a `ctrlc`
/// handler (or background wake callback) could pass an `AtomicBool` liveness check and then call
/// `SetEvent` after `MultiAdapterGuard::drop` has closed (or the OS has recycled) the handle.
struct SharedEventHandle {
    inner: Mutex<Option<SendHandle>>,
}

impl SharedEventHandle {
    fn new(handle: HANDLE) -> Self {
        Self {
            inner: Mutex::new(Some(SendHandle(handle))),
        }
    }

    fn signal_checked(&self) -> Option<windows::core::Result<()>> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let handle = (*guard)?;
        Some(unsafe { SetEvent(handle.0) })
    }

    /// Signals the event if it is still open. Returns `true` if `SetEvent` was invoked.
    fn signal(&self) -> bool {
        self.signal_checked().is_some()
    }

    /// Closes the underlying `HANDLE` at most once under the lock.
    fn close(&self) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(handle) = guard.take() {
            unsafe {
                let _ = CloseHandle(handle.0);
            }
            true
        } else {
            false
        }
    }
}

impl Drop for SharedEventHandle {
    fn drop(&mut self) {
        self.close();
    }
}

struct AttachedAdapter {
    handle: HANDLE,
    friendly_name: String,
    device_name: String,
}

struct MultiAdapterGuard<'a> {
    driver: &'a Ndisapi,
    attached: HashMap<usize, AttachedAdapter>,
    warned_conflicts: HashSet<usize>,
    /// Raw event handle valid for the entire lifetime of this guard (closed only in `Drop`
    /// after every attached adapter has detached its packet event).
    event_raw: HANDLE,
    /// Shared mutex-guarded owner synchronized with `ctrlc`, L2 lookup, and network monitor.
    event: Arc<SharedEventHandle>,
}

impl<'a> MultiAdapterGuard<'a> {
    fn new(driver: &'a Ndisapi, event_raw: HANDLE, event: Arc<SharedEventHandle>) -> Self {
        Self {
            driver,
            attached: HashMap::new(),
            warned_conflicts: HashSet::new(),
            event_raw,
            event,
        }
    }

    fn attached_count(&self) -> usize {
        self.attached.len()
    }

    fn detach_handle(&mut self, handle_raw: usize) {
        if let Some(info) = self.attached.remove(&handle_raw) {
            let _ = self
                .driver
                .set_adapter_mode(info.handle, FilterFlags::default());
            let _ = self
                .driver
                .set_packet_event(info.handle, HANDLE::default());
            info!(
                "detached WinpkFilter adapter: {} ({})",
                info.friendly_name, info.device_name
            );
        }
    }

    /// Reconciles active WinpkFilter outbound tunnel attachments against current Windows network topology.
    /// In `Auto` mode, occupied or transient-error adapters are warned once & skipped;
    /// in `Manual` mode, conflicts fail fast.
    fn reconcile(&mut self, selection: &AdapterSelection, force: bool) -> Result<()> {
        let all = enumerate_adapters(self.driver)?;
        let desired: Vec<&AdapterDescriptor> =
            select_target_adapters(&all, selection).map_err(|msg| anyhow!(msg))?;

        let desired_handles: HashSet<usize> = desired.iter().map(|a| a.handle_raw).collect();
        self.warned_conflicts
            .retain(|h| desired_handles.contains(h));

        let current_keys: HashSet<usize> = self.attached.keys().copied().collect();
        let plan = compute_reconcile_plan(&current_keys, &desired);

        for handle_raw in plan.to_detach {
            self.detach_handle(handle_raw);
        }

        for pos in plan.to_attach_indices {
            let target = desired[pos];
            let handle = HANDLE(target.handle_raw as *mut core::ffi::c_void);
            let current_mode = match self.driver.get_adapter_mode(handle) {
                Ok(mode) => mode,
                Err(err) => {
                    if selection.is_auto() {
                        if self.warned_conflicts.insert(target.handle_raw) {
                            warn!(
                                "skipping adapter [{}] {} (get_adapter_mode failed: {err})",
                                target.index, target.friendly_name
                            );
                        }
                        continue;
                    }
                    return Err(anyhow!(
                        "get_adapter_mode failed for adapter [{}] {}: {err}",
                        target.index,
                        target.friendly_name
                    ));
                }
            };

            if !current_mode.is_empty() && !force {
                if selection.is_auto() {
                    if self.warned_conflicts.insert(target.handle_raw) {
                        warn!(
                            "skipping adapter [{}] {}: already filtered by another WinpkFilter app (mode={current_mode:?}); pass --force to override",
                            target.index, target.friendly_name
                        );
                    }
                    continue;
                }
                return Err(anyhow!(
                    "adapter [{}] {} is already being filtered (mode={current_mode:?}); stop the other WinpkFilter app or pass --force",
                    target.index,
                    target.friendly_name
                ));
            }

            // Hairpin NAT only needs outbound (OnSend) interception; inbound traffic stays in kernel space.
            if let Err(err) = self.driver.set_packet_event(handle, self.event_raw) {
                if selection.is_auto() {
                    if self.warned_conflicts.insert(target.handle_raw) {
                        warn!(
                            "skipping adapter [{}] {} (set_packet_event failed: {err})",
                            target.index, target.friendly_name
                        );
                    }
                    continue;
                }
                return Err(anyhow!(
                    "set_packet_event failed on adapter [{}] {}: {err}",
                    target.index,
                    target.friendly_name
                ));
            }

            if let Err(err) = self
                .driver
                .set_adapter_mode(handle, FilterFlags::MSTCP_FLAG_SENT_TUNNEL)
            {
                let _ = self.driver.set_packet_event(handle, HANDLE::default());
                if selection.is_auto() {
                    if self.warned_conflicts.insert(target.handle_raw) {
                        warn!(
                            "skipping adapter [{}] {} (set_adapter_mode failed: {err})",
                            target.index, target.friendly_name
                        );
                    }
                    continue;
                }
                return Err(anyhow!(
                    "set_adapter_mode failed on adapter [{}] {}: {err}",
                    target.index,
                    target.friendly_name
                ));
            }

            self.warned_conflicts.remove(&target.handle_raw);
            info!(
                "attached WinpkFilter outbound tunnel: {}",
                target.format_summary()
            );
            self.attached.insert(
                target.handle_raw,
                AttachedAdapter {
                    handle,
                    friendly_name: target.friendly_name.clone(),
                    device_name: target.device_name.clone(),
                },
            );
        }

        Ok(())
    }
}

impl Drop for MultiAdapterGuard<'_> {
    fn drop(&mut self) {
        let handles: Vec<usize> = self.attached.keys().copied().collect();
        for h in handles {
            self.detach_handle(h);
        }
        self.event.close();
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InnerLoopExit {
    /// NIC kernel queue drained (`read_packets_unsorted` returned 0).
    Drained,
    /// Yielded back to outer loop before the queue drained (batch budget reached or topology event);
    /// caller should run outer-loop maintenance and skip `WaitForSingleObject` on the next round.
    Yielded,
    /// `running` became `false`; caller should stop the packet loop immediately.
    Stopped,
}

fn drain_nic_batches<FRead, FNeedTopologyYield>(
    running: &AtomicBool,
    max_batches: usize,
    mut process_next_batch: FRead,
    mut needs_topology_yield: FNeedTopologyYield,
) -> InnerLoopExit
where
    FRead: FnMut() -> usize,
    FNeedTopologyYield: FnMut() -> bool,
{
    let budget = max_batches.max(1);
    let mut batches = 0usize;

    loop {
        if !running.load(Ordering::Acquire) {
            return InnerLoopExit::Stopped;
        }
        let read_n = process_next_batch();
        if read_n == 0 {
            return InnerLoopExit::Drained;
        }
        batches += 1;
        if !running.load(Ordering::Acquire) {
            return InnerLoopExit::Stopped;
        }
        if batches >= budget || needs_topology_yield() {
            return InnerLoopExit::Yielded;
        }
    }
}

trait PacketFrame {
    fn frame_data_mut(&mut self) -> &mut [u8];
}

impl PacketFrame for IntermediateBuffer {
    fn frame_data_mut(&mut self) -> &mut [u8] {
        self.get_data_mut()
    }
}

#[cfg(test)]
impl PacketFrame for Vec<u8> {
    fn frame_data_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

struct PendingSlotMeta {
    generation: u64,
    key: NatKey,
    tcp: TcpPacketMeta,
    enqueued_at: Instant,
}

/// Thread-local zero-copy pool holding deferred `IntermediateBuffer`s on the packet thread.
/// Keeps non-Send `IntermediateBuffer` / `HANDLE` strictly confined to the WinpkFilter thread.
struct PendingSlotPool<B = IntermediateBuffer> {
    buffers: Vec<B>,
    meta: Vec<Option<PendingSlotMeta>>,
    free_ids: Vec<usize>,
    in_flight: HashMap<NatKey, (usize, SocketAddrV4)>,
    next_gen: u64,
}

impl<B: Default> PendingSlotPool<B> {
    fn new(capacity: usize) -> Self {
        Self {
            buffers: (0..capacity).map(|_| B::default()).collect(),
            meta: (0..capacity).map(|_| None).collect(),
            free_ids: (0..capacity).rev().collect(),
            in_flight: HashMap::with_capacity(capacity / 2),
            next_gen: 0,
        }
    }
}

impl<B> PendingSlotPool<B> {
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
        pkt: &mut B,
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

    fn cancel_defer(&mut self, pkt: &mut B, slot_id: usize) {
        std::mem::swap(pkt, &mut self.buffers[slot_id]);
        if let Some(m) = self.meta[slot_id].take() {
            if self.in_flight.get(&m.key).map(|(id, _)| *id) == Some(slot_id) {
                self.in_flight.remove(&m.key);
            }
        }
        self.free_ids.push(slot_id);
    }

    fn matches_generation(&self, slot_id: usize, generation: u64) -> Option<(NatKey, TcpPacketMeta)> {
        let m = self.meta.get(slot_id)?.as_ref()?;
        if m.generation == generation {
            Some((m.key, m.tcp))
        } else {
            None
        }
    }

    fn release(&mut self, slot_id: usize) -> Option<PendingSlotMeta> {
        let m = self.meta[slot_id].take()?;
        if self.in_flight.get(&m.key).map(|(id, _)| *id) == Some(slot_id) {
            self.in_flight.remove(&m.key);
        }
        self.free_ids.push(slot_id);
        Some(m)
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

    let event = unsafe { CreateEventW(None, true, false, PCWSTR::null())? };
    let shared_event = Arc::new(SharedEventHandle::new(event));

    // IMPORTANT: Rust drops locals in reverse declaration order:
    // 1. `lookup` joins the L2 lookup thread
    // 2. `_net_monitor` cancels Windows IP Helper change notifications and waits for callbacks
    // 3. `guard` detaches all adapters and atomically closes `shared_event` under its mutex,
    //    preventing any concurrent or late `ctrlc` / callback from invoking `SetEvent` on a
    //    closed (or OS-recycled) HANDLE.
    let mut guard = MultiAdapterGuard::new(&driver, event, Arc::clone(&shared_event));

    guard.reconcile(&cfg.adapter_selection, cfg.force)?;
    if guard.attached_count() == 0 {
        if cfg.adapter_selection.is_auto() {
            warn!(
                "no active physical IPv4 adapters available right now; standing by for network connection"
            );
        } else {
            return Err(anyhow!("no matching adapters could be attached"));
        }
    }

    let topology_dirty = Arc::new(AtomicBool::new(false));
    let _net_monitor = if cfg.adapter_selection.is_auto() {
        let wake_net = Arc::clone(&shared_event);
        match NetworkChangeMonitor::start(Arc::clone(&topology_dirty), move || {
            wake_net.signal();
        }) {
            Ok(mon) => {
                info!(
                    "dynamic multi-adapter hot-switch monitor active (NotifyIpInterfaceChange + NotifyUnicastIpAddressChange)"
                );
                Some(mon)
            }
            Err(err) => {
                warn!(
                    "Windows network change monitor unavailable ({err:#}); falling back to {}s periodic topology poll",
                    TOPOLOGY_FALLBACK_POLL.as_secs()
                );
                None
            }
        }
    } else {
        None
    };

    let running_ctrlc = Arc::clone(&running);
    let wake_ctrlc = Arc::clone(&shared_event);
    let _ = ctrlc::set_handler(move || {
        running_ctrlc.store(false, Ordering::SeqCst);
        wake_ctrlc.signal();
    });

    let lookup_cfg = LookupConfig {
        max_queue_len: PENDING_CAPACITY,
        max_pending_age: PENDING_TIMEOUT,
        ..LookupConfig::new(cfg.base_port, cfg.shards)
    };
    let wake_lookup = Arc::clone(&shared_event);
    let mut lookup = CoalescedLookupEngine::spawn(
        lookup_cfg,
        matcher,
        Arc::clone(&process_cache),
        WindowsProcessTableProvider::default(),
        move || {
            wake_lookup.signal();
        },
    )?;

    let mut pool = PendingSlotPool::<IntermediateBuffer>::new(PENDING_CAPACITY);
    let mut packets: Vec<IntermediateBuffer> = (0..BATCH_SIZE)
        .map(|_| IntermediateBuffer::default())
        .collect();
    let mut actions = [PacketAction::ToAdapter; BATCH_SIZE];
    let mut ready_buf: Vec<LookupOutcome> = Vec::with_capacity(BATCH_SIZE);
    let mut mstcp_slots: Vec<usize> = Vec::with_capacity(BATCH_SIZE);
    let mut adapter_slots: Vec<usize> = Vec::with_capacity(BATCH_SIZE);
    let mut expired_slots: Vec<usize> = Vec::with_capacity(BATCH_SIZE);
    let mut last_sweep = Instant::now();
    let mut debouncer = TopologyDebouncer::new(TOPOLOGY_DEBOUNCE, TOPOLOGY_MAX_DEFER);
    let mut last_fallback_poll = Instant::now();
    let mut warned_lso = false;
    let mut has_more_packets = false;

    while running.load(Ordering::Acquire) {
        if cfg.adapter_selection.is_auto() {
            let now = Instant::now();
            if topology_dirty.swap(false, Ordering::AcqRel) {
                debouncer.mark_dirty(now);
            } else if _net_monitor.is_none()
                && last_fallback_poll.elapsed() >= TOPOLOGY_FALLBACK_POLL
            {
                debouncer.mark_dirty(now);
                last_fallback_poll = now;
            }

            if debouncer.take_if_due(now) {
                let prev_count = guard.attached_count();
                if let Err(err) = guard.reconcile(&cfg.adapter_selection, cfg.force) {
                    warn!("adapter topology reconcile failed: {err:#}");
                } else if guard.attached_count() == 0 && prev_count > 0 {
                    warn!("all physical IPv4 adapters went offline; standing by for reconnect");
                }
            }
        }

        flush_ready_packets(
            &driver,
            &nat,
            &lookup,
            &mut pool,
            &mut ready_buf,
            &mut mstcp_slots,
            &mut adapter_slots,
        );
        if last_sweep.elapsed() >= EXPIRED_SWEEP_INTERVAL {
            flush_expired_packets(&driver, &nat, &mut pool, &mut expired_slots);
            last_sweep = Instant::now();
        }

        if guard.attached_count() == 0 {
            has_more_packets = false;
        }
        if !running.load(Ordering::Acquire) {
            break;
        }

        if !has_more_packets && !lookup.has_ready() && !topology_dirty.load(Ordering::Acquire) {
            let wait_ms = if guard.attached_count() == 0
                && pool.in_flight_len() == 0
                && !debouncer.is_pending()
            {
                100
            } else {
                20
            };
            let _ = unsafe { WaitForSingleObject(event, wait_ms) };
        }
        if !running.load(Ordering::Acquire) {
            break;
        }

        // ResetEvent MUST happen before draining ReadyQueue and NIC packets to guarantee zero lost wakeups.
        unsafe {
            let _ = ResetEvent(event);
        }

        flush_ready_packets(
            &driver,
            &nat,
            &lookup,
            &mut pool,
            &mut ready_buf,
            &mut mstcp_slots,
            &mut adapter_slots,
        );

        if guard.attached_count() == 0 {
            has_more_packets = false;
            continue;
        }

        let exit = drain_nic_batches(
            &running,
            MAX_INNER_BATCHES,
            || {
                let to_read = IntermediateBufferArrayMut::new(packets.iter_mut());
                let read_n = driver
                    .read_packets_unsorted::<BATCH_SIZE>(&to_read.into())
                    .unwrap_or(0);
                if read_n == 0 {
                    return 0;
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
                    if let Err(err) = driver
                        .send_packets_to_adapters_unsorted::<BATCH_SIZE>(&to_adapter, to_adapter_n)
                    {
                        warn!("send_packets_to_adapters_unsorted failed: {err}");
                    }
                }

                if lookup.has_ready() {
                    flush_ready_packets(
                        &driver,
                        &nat,
                        &lookup,
                        &mut pool,
                        &mut ready_buf,
                        &mut mstcp_slots,
                        &mut adapter_slots,
                    );
                }
                if last_sweep.elapsed() >= EXPIRED_SWEEP_INTERVAL {
                    flush_expired_packets(&driver, &nat, &mut pool, &mut expired_slots);
                    last_sweep = Instant::now();
                }

                read_n
            },
            || {
                cfg.adapter_selection.is_auto()
                    && (topology_dirty.load(Ordering::Acquire) || debouncer.is_due(Instant::now()))
            },
        );

        has_more_packets = matches!(exit, InnerLoopExit::Yielded);
        if exit == InnerLoopExit::Stopped {
            break;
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

/// Checks whether `port` falls within `[base_port, base_port + shards)` using `u32` arithmetic
/// so ranges reaching port `65535` (e.g. `base_port = 65532, shards = 4`) are not truncated by `u16` saturation.
#[inline]
fn is_proxy_listener_port(port: u16, base_port: u16, shards: u16) -> bool {
    let start = u32::from(base_port);
    let end = start + u32::from(shards);
    let p = u32::from(port);
    p >= start && p < end
}

fn process_outbound_packet(
    pkt: &mut IntermediateBuffer,
    cfg: &DriverConfig,
    nat: &NatTable,
    lookup: &CoalescedLookupEngine,
    pool: &mut PendingSlotPool<IntermediateBuffer>,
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
    if is_proxy_listener_port(meta.src_port, cfg.base_port, cfg.shards) {
        let key = NatKey {
            local_ip: meta.src_ip,
            remote_ip: meta.dst_ip,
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
        remote_ip: meta.dst_ip,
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
        // PendingSlotPool exhausted: fail-open to NIC and cache bypass so SYN retries stay direct.
        nat.insert_bypass(key, dst, BYPASS_TTL);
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
        nat.insert_bypass(key, dst, BYPASS_TTL);
        PacketAction::ToAdapter
    }
}

/// Validates slot generation before committing any L2 decision to `NatTable`.
///
/// The packet thread is the sole writer to `NatTable`, guaranteeing that:
/// 1. Stale L2 outcomes whose slots were already expired and failed-open never leave orphan
///    `Proxy` entries in `NatTable` (preventing subsequent third-handshake ACKs from being
///    redirected to the local listener and killed with RST).
/// 2. Valid `Proxy` entries are always committed before the rewritten SYN is injected into MSTCP,
///    so `proxy.rs`'s `accept()` can never outrace NAT insertion.
fn apply_lookup_outcome<B: PacketFrame>(
    outcome: LookupOutcome,
    nat: &NatTable,
    pool: &mut PendingSlotPool<B>,
    bypass_ttl: Duration,
    mstcp_slots: &mut Vec<usize>,
    adapter_slots: &mut Vec<usize>,
) {
    let Some((key, tcp_meta)) = pool.matches_generation(outcome.slot_id, outcome.generation) else {
        // Slot was already expired and reclaimed; ignore stale outcome without touching NatTable.
        return;
    };
    let orig_dst = SocketAddrV4::new(tcp_meta.dst_ip, tcp_meta.dst_port);
    match outcome.decision {
        ResolveDecision::Proxy { proxy_port } => {
            if nat.insert_from_l2(key, orig_dst, proxy_port) {
                rewrite_forward_hairpin(
                    pool.buffers[outcome.slot_id].frame_data_mut(),
                    &tcp_meta,
                    proxy_port,
                );
                mstcp_slots.push(outcome.slot_id);
            } else {
                // Another active flow already owns this `(local_ip, remote_ip, app_port)`; fail open.
                adapter_slots.push(outcome.slot_id);
            }
        }
        ResolveDecision::Bypass => {
            nat.insert_bypass(key, orig_dst, bypass_ttl);
            adapter_slots.push(outcome.slot_id);
        }
    }
}

fn expire_pending_slot<B>(
    slot_id: usize,
    nat: &NatTable,
    pool: &mut PendingSlotPool<B>,
    bypass_ttl: Duration,
) {
    if let Some(m) = pool.release(slot_id) {
        // Record a short bypass negative-cache entry so SYN retransmissions for this already
        // failed-open 4-tuple stay direct instead of splitting the handshake with the proxy.
        let orig_dst = SocketAddrV4::new(m.tcp.dst_ip, m.tcp.dst_port);
        nat.insert_bypass(m.key, orig_dst, bypass_ttl);
    }
}

fn flush_ready_packets(
    driver: &Ndisapi,
    nat: &NatTable,
    lookup: &CoalescedLookupEngine,
    pool: &mut PendingSlotPool<IntermediateBuffer>,
    ready_buf: &mut Vec<LookupOutcome>,
    mstcp_slots: &mut Vec<usize>,
    adapter_slots: &mut Vec<usize>,
) {
    while lookup.drain_ready(ready_buf, BATCH_SIZE) > 0 {
        mstcp_slots.clear();
        adapter_slots.clear();

        for &outcome in ready_buf.iter() {
            apply_lookup_outcome(
                outcome,
                nat,
                pool,
                BYPASS_TTL,
                mstcp_slots,
                adapter_slots,
            );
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
            let _ = pool.release(slot_id);
        }
    }
}

fn flush_expired_packets(
    driver: &Ndisapi,
    nat: &NatTable,
    pool: &mut PendingSlotPool<IntermediateBuffer>,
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
            expire_pending_slot(slot_id, nat, pool, BYPASS_TTL);
        }
    }
}

fn drain_all_pending_to_adapter(
    driver: &Ndisapi,
    pool: &mut PendingSlotPool<IntermediateBuffer>,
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
            let _ = pool.release(slot_id);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::ETH_HDR_LEN;
    use std::cell::Cell;

    fn build_syn_frame(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> Vec<u8> {
        let mut frame = vec![0u8; 60];
        frame[0..6].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        frame[6..12].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

        let ip = &mut frame[ETH_HDR_LEN..ETH_HDR_LEN + 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&40u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 6; // TCP
        ip[12..16].copy_from_slice(&src_ip.octets());
        ip[16..20].copy_from_slice(&dst_ip.octets());

        let tcp = &mut frame[ETH_HDR_LEN + 20..ETH_HDR_LEN + 40];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x02; // SYN
        frame
    }

    #[test]
    fn proxy_listener_port_range_includes_65535_without_u16_saturation() {
        // base_port = 65532, shards = 4 -> valid ports are 65532, 65533, 65534, 65535.
        assert!(!is_proxy_listener_port(65531, 65532, 4));
        assert!(is_proxy_listener_port(65532, 65532, 4));
        assert!(is_proxy_listener_port(65533, 65532, 4));
        assert!(is_proxy_listener_port(65534, 65532, 4));
        assert!(is_proxy_listener_port(65535, 65532, 4));

        // Single-shard boundary at u16::MAX.
        assert!(!is_proxy_listener_port(65534, 65535, 1));
        assert!(is_proxy_listener_port(65535, 65535, 1));

        // Normal range and empty range.
        assert!(!is_proxy_listener_port(18079, 18080, 4));
        assert!(is_proxy_listener_port(18080, 18080, 4));
        assert!(is_proxy_listener_port(18083, 18080, 4));
        assert!(!is_proxy_listener_port(18084, 18080, 4));
        assert!(!is_proxy_listener_port(18080, 18080, 0));
    }

    #[test]
    fn stale_proxy_outcome_after_timeout_fail_open_does_not_poison_nat() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let app_port = 54321;
        let dst_port = 443;
        let key = NatKey {
            local_ip,
            remote_ip,
            app_port,
        };
        let dst = SocketAddrV4::new(remote_ip, dst_port);

        let nat = NatTable::new();
        let mut pool = PendingSlotPool::<Vec<u8>>::new(8);

        let mut syn_frame = build_syn_frame(local_ip, app_port, remote_ip, dst_port);
        let ParseResult::Tcp(meta) = parse_ipv4_tcp(&syn_frame) else {
            panic!("expected valid TCP SYN");
        };
        let (slot_id, generation) = pool
            .defer(&mut syn_frame, key, meta, Instant::now())
            .expect("pool has free slot");

        // Driver sweeps the expired slot (>200ms) and fails the original SYN open to the NIC.
        expire_pending_slot(slot_id, &nat, &mut pool, BYPASS_TTL);

        // L2 finishes late and pushes a Proxy outcome for the expired (slot_id, generation).
        let mut mstcp_slots = Vec::new();
        let mut adapter_slots = Vec::new();
        apply_lookup_outcome(
            LookupOutcome {
                slot_id,
                generation,
                decision: ResolveDecision::Proxy { proxy_port: 18080 },
            },
            &nat,
            &mut pool,
            BYPASS_TTL,
            &mut mstcp_slots,
            &mut adapter_slots,
        );

        assert!(mstcp_slots.is_empty());
        assert!(adapter_slots.is_empty());
        // No stale Proxy entry exists in NatTable: third-handshake ACK (is_syn_only = false)
        // and any SYN retransmission (is_syn_only = true) both stay Bypass.
        assert!(nat.get_and_touch(&key).is_none());
        assert_eq!(nat.lookup_outbound(&key, dst, false), L1Decision::Bypass);
        assert_eq!(nat.lookup_outbound(&key, dst, true), L1Decision::Bypass);
    }

    #[test]
    fn valid_proxy_outcome_commits_nat_and_rewrites_before_mstcp_injection() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let app_port = 54322;
        let dst_port = 443;
        let key = NatKey {
            local_ip,
            remote_ip,
            app_port,
        };
        let dst = SocketAddrV4::new(remote_ip, dst_port);

        let nat = NatTable::new();
        let mut pool = PendingSlotPool::<Vec<u8>>::new(8);

        let mut syn_frame = build_syn_frame(local_ip, app_port, remote_ip, dst_port);
        let ParseResult::Tcp(meta) = parse_ipv4_tcp(&syn_frame) else {
            panic!("expected valid TCP SYN");
        };
        let (slot_id, generation) = pool
            .defer(&mut syn_frame, key, meta, Instant::now())
            .expect("pool has free slot");

        let mut mstcp_slots = Vec::new();
        let mut adapter_slots = Vec::new();
        apply_lookup_outcome(
            LookupOutcome {
                slot_id,
                generation,
                decision: ResolveDecision::Proxy { proxy_port: 18082 },
            },
            &nat,
            &mut pool,
            BYPASS_TTL,
            &mut mstcp_slots,
            &mut adapter_slots,
        );

        assert_eq!(mstcp_slots, vec![slot_id]);
        assert!(adapter_slots.is_empty());

        // NatTable already has the Proxy entry before the SYN is injected to MSTCP.
        let snap = nat.get_and_touch(&key).expect("NAT entry committed");
        assert_eq!(snap.orig_dst, dst);
        assert_eq!(snap.proxy_port, 18082);

        // Buffered SYN was rewritten for forward hairpin NAT.
        let ParseResult::Tcp(rewritten) = parse_ipv4_tcp(&pool.buffers[slot_id]) else {
            panic!("expected valid rewritten TCP SYN");
        };
        assert_eq!(rewritten.src_ip, remote_ip);
        assert_eq!(rewritten.dst_ip, local_ip);
        assert_eq!(rewritten.src_port, app_port);
        assert_eq!(rewritten.dst_port, 18082);
    }

    #[test]
    fn reused_slot_generation_blocks_stale_outcome_aba() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 10);
        let remote1 = Ipv4Addr::new(93, 184, 216, 34);
        let remote2 = Ipv4Addr::new(1, 1, 1, 1);
        let key1 = NatKey {
            local_ip,
            remote_ip: remote1,
            app_port: 54323,
        };
        let key2 = NatKey {
            local_ip,
            remote_ip: remote2,
            app_port: 54324,
        };

        let nat = NatTable::new();
        let mut pool = PendingSlotPool::<Vec<u8>>::new(1);

        let mut syn1 = build_syn_frame(local_ip, key1.app_port, remote1, 443);
        let ParseResult::Tcp(meta1) = parse_ipv4_tcp(&syn1) else {
            panic!("expected valid SYN 1");
        };
        let (slot1, gen1) = pool.defer(&mut syn1, key1, meta1, Instant::now()).unwrap();
        expire_pending_slot(slot1, &nat, &mut pool, BYPASS_TTL);

        // Same slot_id is immediately reused by a newer connection with a higher generation.
        let mut syn2 = build_syn_frame(local_ip, key2.app_port, remote2, 80);
        let ParseResult::Tcp(meta2) = parse_ipv4_tcp(&syn2) else {
            panic!("expected valid SYN 2");
        };
        let (slot2, gen2) = pool.defer(&mut syn2, key2, meta2, Instant::now()).unwrap();
        assert_eq!(slot1, slot2);
        assert_ne!(gen1, gen2);

        // Stale Proxy outcome for gen1 must be ignored and must not corrupt slot2 or NatTable.
        let mut mstcp_slots = Vec::new();
        let mut adapter_slots = Vec::new();
        apply_lookup_outcome(
            LookupOutcome {
                slot_id: slot1,
                generation: gen1,
                decision: ResolveDecision::Proxy { proxy_port: 18080 },
            },
            &nat,
            &mut pool,
            BYPASS_TTL,
            &mut mstcp_slots,
            &mut adapter_slots,
        );

        assert!(mstcp_slots.is_empty());
        assert!(adapter_slots.is_empty());
        assert!(nat.get_and_touch(&key1).is_none());
        assert!(nat.get_and_touch(&key2).is_none());
        assert!(pool.matches_generation(slot2, gen2).is_some());
    }

    #[test]
    fn inner_loop_stops_immediately_on_running_false_under_sustained_traffic() {
        let running = AtomicBool::new(true);
        let mut batches = 0usize;

        // Simulate endless packet arrival (`read_n == BATCH_SIZE` forever) while Ctrl-C fires on batch 3.
        let exit = drain_nic_batches(
            &running,
            MAX_INNER_BATCHES,
            || {
                batches += 1;
                if batches == 3 {
                    running.store(false, Ordering::SeqCst);
                }
                BATCH_SIZE
            },
            || false,
        );

        assert_eq!(exit, InnerLoopExit::Stopped);
        assert_eq!(batches, 3);

        // If `running` is already false before entering, zero batches are read.
        let mut extra = 0usize;
        let exit_pre_stopped = drain_nic_batches(
            &running,
            MAX_INNER_BATCHES,
            || {
                extra += 1;
                BATCH_SIZE
            },
            || false,
        );
        assert_eq!(exit_pre_stopped, InnerLoopExit::Stopped);
        assert_eq!(extra, 0);
    }

    #[test]
    fn inner_loop_yields_at_max_batches_budget_under_sustained_traffic() {
        let running = AtomicBool::new(true);
        let mut batches = 0usize;

        let exit = drain_nic_batches(
            &running,
            MAX_INNER_BATCHES,
            || {
                batches += 1;
                BATCH_SIZE
            },
            || false,
        );

        assert_eq!(exit, InnerLoopExit::Yielded);
        assert_eq!(batches, MAX_INNER_BATCHES);
    }

    #[test]
    fn inner_loop_drains_cleanly_and_yields_on_topology_signal() {
        let running = AtomicBool::new(true);

        // Normal burst drains to empty (`read_n == 0`) -> Drained.
        let mut remaining = 2usize;
        let mut processed = 0usize;
        let drained = drain_nic_batches(
            &running,
            MAX_INNER_BATCHES,
            || {
                if remaining > 0 {
                    remaining -= 1;
                    processed += 1;
                    BATCH_SIZE
                } else {
                    0
                }
            },
            || false,
        );
        assert_eq!(drained, InnerLoopExit::Drained);
        assert_eq!(processed, 2);

        // Topology change signal yields early without waiting for batch budget -> Yielded.
        let topo_batches = Cell::new(0usize);
        let yielded = drain_nic_batches(
            &running,
            MAX_INNER_BATCHES,
            || {
                topo_batches.set(topo_batches.get() + 1);
                BATCH_SIZE
            },
            || topo_batches.get() >= 2,
        );
        assert_eq!(yielded, InnerLoopExit::Yielded);
        assert_eq!(topo_batches.get(), 2);
    }

    #[test]
    fn shared_event_handle_signal_before_and_after_close_is_safe_and_idempotent() {
        use windows::Win32::Foundation::WAIT_OBJECT_0;

        let raw = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .expect("CreateEventW should succeed");
        let event = Arc::new(SharedEventHandle::new(raw));

        // Initially unsignaled.
        assert_ne!(unsafe { WaitForSingleObject(raw, 0) }, WAIT_OBJECT_0);

        // Signaling while open succeeds and sets the Win32 event.
        assert_eq!(event.signal_checked().map(|r| r.is_ok()), Some(true));
        assert_eq!(unsafe { WaitForSingleObject(raw, 0) }, WAIT_OBJECT_0);

        // Closing closes the handle once; repeated closes and post-close signals are no-ops.
        assert!(event.close());
        assert!(!event.close());
        assert!(event.signal_checked().is_none());
        assert!(!event.signal());
    }

    #[test]
    fn shared_event_handle_concurrent_signal_and_close_never_uses_after_close() {
        use std::sync::Barrier;
        use std::thread;

        // Stress-test the exact race between `ctrlc::set_handler` (`signal`) and
        // `MultiAdapterGuard::drop` (`close`): every `SetEvent` call must either observe
        // `Ok(())` strictly before `CloseHandle`, or be skipped (`None`) after `close()`.
        for _ in 0..64 {
            let raw = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
                .expect("CreateEventW should succeed");
            let event = Arc::new(SharedEventHandle::new(raw));
            let barrier = Arc::new(Barrier::new(4));

            let mut workers = Vec::with_capacity(3);
            for _ in 0..3 {
                let ev = Arc::clone(&event);
                let b = Arc::clone(&barrier);
                workers.push(thread::spawn(move || {
                    b.wait();
                    for _ in 0..64 {
                        match ev.signal_checked() {
                            Some(res) => assert!(
                                res.is_ok(),
                                "SetEvent failed with closed/invalid handle: {res:?}"
                            ),
                            None => break,
                        }
                    }
                }));
            }

            barrier.wait();
            assert!(event.close());

            for w in workers {
                w.join().expect("signal worker panicked");
            }
            assert!(event.signal_checked().is_none());
        }
    }
}
