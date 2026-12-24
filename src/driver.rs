#![cfg(windows)]

use crate::nat::{NatKey, NatTable};
use crate::packet::{
    parse_ipv4_tcp, rewrite_forward_hairpin, rewrite_reverse_hairpin, ParseResult,
};
use crate::process::RuleMatcher;
use anyhow::{anyhow, Result};
use ndisapi::{
    DirectionFlags, FilterFlags, IntermediateBuffer, IntermediateBufferArrayMut, Ndisapi,
};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::{info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent, WaitForSingleObject};

const BATCH_SIZE: usize = 64;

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
}

impl Drop for AdapterModeGuard<'_> {
    fn drop(&mut self) {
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

pub fn run_packet_loop(
    cfg: DriverConfig,
    nat: Arc<NatTable>,
    matcher: Arc<RuleMatcher>,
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
    let _guard = AdapterModeGuard {
        driver: &driver,
        adapter_handle,
        event,
    };

    // Hairpin NAT only needs outbound (OnSend) interception; inbound traffic stays in kernel space.
    driver.set_packet_event(adapter_handle, event)?;
    driver.set_adapter_mode(adapter_handle, FilterFlags::MSTCP_FLAG_SENT_TUNNEL)?;

    let event_raw = event.0 as usize;
    let running_ctrlc = Arc::clone(&running);
    let _ = ctrlc::set_handler(move || {
        running_ctrlc.store(false, Ordering::SeqCst);
        unsafe {
            let _ = SetEvent(HANDLE(event_raw as *mut core::ffi::c_void));
        }
    });

    let mut packets: Vec<IntermediateBuffer> = (0..BATCH_SIZE)
        .map(|_| IntermediateBuffer::default())
        .collect();
    let mut route_to_mstcp = [false; BATCH_SIZE];
    let mut warned_lso = false;

    while running.load(Ordering::Relaxed) {
        let wait = unsafe { WaitForSingleObject(event, 100) };
        if wait != WAIT_OBJECT_0 {
            continue;
        }
        unsafe {
            let _ = ResetEvent(event);
        }

        loop {
            let to_read = IntermediateBufferArrayMut::new(packets.iter_mut());
            let read_n = driver
                .read_packets_unsorted::<BATCH_SIZE>(&to_read.into())
                .unwrap_or(0);
            if read_n == 0 {
                break;
            }

            // Pass 1: rewrite matching outbound packets in place and record injection direction
            for (pkt, dst_mstcp) in packets[..read_n]
                .iter_mut()
                .zip(route_to_mstcp[..read_n].iter_mut())
            {
                if !pkt
                    .get_device_flags()
                    .contains(DirectionFlags::PACKET_FLAG_ON_SEND)
                {
                    *dst_mstcp = true;
                    continue;
                }

                *dst_mstcp = process_outbound_packet(
                    pkt.get_data_mut(),
                    &cfg,
                    &nat,
                    &matcher,
                    &mut warned_lso,
                );
            }

            // Pass 2: batch-reinject into MSTCP or physical adapter
            let mut to_mstcp: [Option<&IntermediateBuffer>; BATCH_SIZE] = [None; BATCH_SIZE];
            let mut to_mstcp_n = 0usize;
            let mut to_adapter: [Option<&IntermediateBuffer>; BATCH_SIZE] = [None; BATCH_SIZE];
            let mut to_adapter_n = 0usize;

            for (pkt, &inject_mstcp) in packets[..read_n].iter().zip(&route_to_mstcp[..read_n]) {
                if inject_mstcp {
                    to_mstcp[to_mstcp_n] = Some(pkt);
                    to_mstcp_n += 1;
                } else {
                    to_adapter[to_adapter_n] = Some(pkt);
                    to_adapter_n += 1;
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
        }
    }

    info!("packet loop stopped, restoring adapter mode");
    Ok(())
}

/// Returns `true` if the frame was rewritten for MSTCP reinjection; `false` to pass to NIC.
fn process_outbound_packet(
    frame: &mut [u8],
    cfg: &DriverConfig,
    nat: &NatTable,
    matcher: &RuleMatcher,
    warned_lso: &mut bool,
) -> bool {
    let meta = match parse_ipv4_tcp(frame) {
        ParseResult::Tcp(meta) => meta,
        ParseResult::PossibleLso => {
            if !*warned_lso {
                *warned_lso = true;
                warn!(
                    "detected IPv4 TCP packet with total_len=0 (likely NIC LSO/TSO offload); consider disabling LSO on this adapter if connections stall"
                );
            }
            return false;
        }
        ParseResult::NotTarget => return false,
    };

    if let Some(upstream) = cfg.upstream_socks5 {
        if meta.dst_ip == *upstream.ip() && meta.dst_port == upstream.port() {
            return false;
        }
    }

    if should_bypass_ip(meta.dst_ip) {
        return false;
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
                return true;
            }
        }
        return false;
    }

    // Path B: outbound packet from application (LocalIP:AppPort -> Remote:OrigDstPort)
    let key = NatKey {
        local_ip: meta.src_ip,
        app_port: meta.src_port,
    };

    if let Some(entry) = nat.get_and_touch(&key) {
        let same_dst = *entry.orig_dst.ip() == meta.dst_ip && entry.orig_dst.port() == meta.dst_port;
        if meta.is_syn_only {
            // Active SYN retransmission for the same destination: reuse mapping without re-querying.
            if !entry.closed && same_dst {
                rewrite_forward_hairpin(frame, &meta, entry.proxy_port);
                return true;
            }
            // Port reused after close or for a different destination: evict stale entry and re-match.
            nat.remove(&key);
        } else if same_dst {
            rewrite_forward_hairpin(frame, &meta, entry.proxy_port);
            return true;
        }
    }

    if meta.is_syn_only
        && matcher.should_proxy_tcp(meta.src_ip, meta.src_port, meta.dst_ip, meta.dst_port)
    {
        let shard = meta.src_port % cfg.shards.max(1);
        let proxy_port = cfg.base_port + shard;
        nat.insert(
            key,
            SocketAddrV4::new(meta.dst_ip, meta.dst_port),
            proxy_port,
        );
        rewrite_forward_hairpin(frame, &meta, proxy_port);
        return true;
    }

    false
}

fn should_bypass_ip(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
        || ip.is_unspecified()
}
