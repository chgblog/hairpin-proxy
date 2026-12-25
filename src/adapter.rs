use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
pub const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
pub const IF_TYPE_PROP_VIRTUAL: u32 = 53;
pub const IF_TYPE_IEEE80211: u32 = 71;
pub const IF_TYPE_TUNNEL: u32 = 131;

/// `NdisMedium802_3` (standard 14-byte Ethernet frame required by `packet.rs`).
pub const NDIS_MEDIUM_802_3: u32 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterSelection {
    /// Automatically attach all active physical Ethernet-frame IPv4 adapters and follow topology changes.
    Auto,
    /// Pin user-specified adapters (by index, friendly-name substring, or GUID).
    Manual(Vec<String>),
}

impl AdapterSelection {
    pub fn from_cli(raw: Vec<String>) -> Self {
        let cleaned: Vec<String> = raw
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        if cleaned.is_empty()
            || (cleaned.len() == 1
                && (cleaned[0].eq_ignore_ascii_case("auto")
                    || cleaned[0].eq_ignore_ascii_case("all")))
        {
            Self::Auto
        } else {
            Self::Manual(cleaned)
        }
    }

    pub fn is_auto(&self) -> bool {
        matches!(self, Self::Auto)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysicalMediumKind {
    Ethernet,
    Wifi,
    Other,
}

/// Unified snapshot of a WinpkFilter-bound adapter enriched with Windows IP Helper metadata.
#[derive(Debug, Clone)]
pub struct AdapterDescriptor {
    pub index: usize,
    /// Raw WinpkFilter adapter handle (`HANDLE.0 as usize`), synthetic in non-Windows unit tests.
    pub handle_raw: usize,
    pub device_name: String,
    pub guid: Option<String>,
    pub friendly_name: String,
    pub description: String,
    pub mac: [u8; 6],
    pub ndis_medium: u32,
    pub if_index: Option<u32>,
    pub if_type: u32,
    pub physical_medium: PhysicalMediumKind,
    pub hardware_interface: bool,
    pub filter_interface: bool,
    pub oper_up: bool,
    pub media_connected: bool,
    pub ipv4_addrs: Vec<Ipv4Addr>,
    pub ipv4_gateways: Vec<Ipv4Addr>,
    pub ipv4_metric: u32,
    pub is_default_route: bool,
}

impl AdapterDescriptor {
    pub fn usable_ipv4_addrs(&self) -> Vec<Ipv4Addr> {
        self.ipv4_addrs
            .iter()
            .copied()
            .filter(|ip| !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified())
            .collect()
    }

    /// Returns `true` if this adapter is an active physical Ethernet-frame IPv4 adapter
    /// suitable for automatic multi-adapter Hairpin NAT attachment.
    pub fn is_auto_attach_candidate(&self) -> bool {
        if self.ndis_medium != NDIS_MEDIUM_802_3 {
            return false;
        }
        if matches!(
            self.if_type,
            IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL
        ) {
            return false;
        }
        if !self.hardware_interface || self.filter_interface {
            return false;
        }
        if !self.oper_up || !self.media_connected {
            return false;
        }
        !self.usable_ipv4_addrs().is_empty()
    }

    pub fn kind_tag(&self) -> &'static str {
        if self.if_type == IF_TYPE_SOFTWARE_LOOPBACK {
            return "LOOPBACK";
        }
        if self.if_type == IF_TYPE_TUNNEL {
            return "TUNNEL";
        }
        if !self.hardware_interface || self.filter_interface || self.if_type == IF_TYPE_PROP_VIRTUAL
        {
            return "VIRTUAL";
        }
        match self.physical_medium {
            PhysicalMediumKind::Wifi => "PHY-WiFi",
            PhysicalMediumKind::Ethernet => "PHY-Ethernet",
            PhysicalMediumKind::Other if self.if_type == IF_TYPE_IEEE80211 => "PHY-WiFi",
            PhysicalMediumKind::Other if self.if_type == IF_TYPE_ETHERNET_CSMACD => "PHY-Ethernet",
            PhysicalMediumKind::Other => "PHY-Other",
        }
    }

    pub fn format_summary(&self) -> String {
        let ips = if self.ipv4_addrs.is_empty() {
            "-".to_owned()
        } else {
            self.ipv4_addrs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        let state = if self.oper_up && self.media_connected {
            "UP"
        } else if self.oper_up {
            "NO-CARRIER"
        } else {
            "DOWN"
        };
        let mut tags = Vec::new();
        if self.is_default_route {
            tags.push("default");
        }
        if self.is_auto_attach_candidate() {
            tags.push("auto");
        }
        let tag_str = if tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", tags.join(","))
        };
        format!(
            "[{}] {:<12} {:<10} ip={:<15} metric={:<4} {} ({}){}",
            self.index,
            self.kind_tag(),
            state,
            ips,
            if self.ipv4_metric == u32::MAX {
                "-".to_owned()
            } else {
                self.ipv4_metric.to_string()
            },
            self.friendly_name,
            self.device_name,
            tag_str
        )
    }
}

/// Extracts uppercase `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` GUID from `\DEVICE\{...}` or raw GUID strings.
pub fn extract_guid(raw: &str) -> Option<String> {
    let start = raw.find('{')?;
    let end = raw[start..].find('}')?;
    let guid = &raw[start..=start + end];
    if guid.len() >= 38 {
        Some(guid.to_ascii_uppercase())
    } else {
        None
    }
}

/// Resolves which adapters should be attached given the current snapshot and selection policy.
/// - `Auto`: returns all active physical IPv4 adapters sorted deterministically (default route & lower metric first).
/// - `Manual`: matches by index, exact GUID, or case-insensitive friendly/device name substring.
pub fn select_target_adapters<'a>(
    all: &'a [AdapterDescriptor],
    selection: &AdapterSelection,
) -> Result<Vec<&'a AdapterDescriptor>, String> {
    match selection {
        AdapterSelection::Auto => {
            let mut selected: Vec<&AdapterDescriptor> = all
                .iter()
                .filter(|a| a.is_auto_attach_candidate())
                .collect();
            selected.sort_by_key(|a| {
                let medium_rank = match a.physical_medium {
                    PhysicalMediumKind::Ethernet => 0u8,
                    PhysicalMediumKind::Wifi => 1u8,
                    PhysicalMediumKind::Other => 2u8,
                };
                (
                    !a.is_default_route,
                    a.ipv4_gateways.is_empty(),
                    a.ipv4_metric,
                    medium_rank,
                    a.index,
                )
            });
            Ok(selected)
        }
        AdapterSelection::Manual(specs) => {
            let mut chosen = Vec::new();
            let mut seen_handles = HashSet::new();

            for spec in specs {
                let matched = match_single_manual_spec(all, spec)?;
                if seen_handles.insert(matched.handle_raw) {
                    chosen.push(matched);
                }
            }
            Ok(chosen)
        }
    }
}

fn match_single_manual_spec<'a>(
    all: &'a [AdapterDescriptor],
    spec: &str,
) -> Result<&'a AdapterDescriptor, String> {
    if let Ok(idx) = spec.parse::<usize>() {
        return all
            .get(idx)
            .ok_or_else(|| format!("adapter index {idx} out of range (0..{})", all.len()));
    }
    if let Some(target_guid) = extract_guid(spec) {
        if let Some(found) = all
            .iter()
            .find(|a| a.guid.as_deref() == Some(target_guid.as_str()))
        {
            return Ok(found);
        }
    }
    let needle = spec.to_lowercase();
    let matches: Vec<&AdapterDescriptor> = all
        .iter()
        .filter(|a| {
            a.friendly_name.to_lowercase().contains(&needle)
                || a.description.to_lowercase().contains(&needle)
                || a.device_name.to_lowercase().contains(&needle)
        })
        .collect();
    match matches.as_slice() {
        [only] => Ok(*only),
        [] => Err(format!(
            "no adapter matched selector '{spec}' (run --list-adapters to inspect available adapters)"
        )),
        many => {
            let names: Vec<String> = many
                .iter()
                .map(|a| format!("[{}] {}", a.index, a.friendly_name))
                .collect();
            Err(format!(
                "adapter selector '{spec}' is ambiguous, matched: {}",
                names.join(", ")
            ))
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconcilePlan {
    /// Raw handles currently attached that should be detached.
    pub to_detach: Vec<usize>,
    /// Indices into the `desired` slice that should be newly attached.
    pub to_attach_indices: Vec<usize>,
}

/// Computes minimal attach/detach transitions between currently attached handles and desired targets.
pub fn compute_reconcile_plan(
    attached_handles: &HashSet<usize>,
    desired: &[&AdapterDescriptor],
) -> ReconcilePlan {
    let desired_handles: HashSet<usize> = desired.iter().map(|a| a.handle_raw).collect();

    let mut to_detach: Vec<usize> = attached_handles
        .iter()
        .copied()
        .filter(|h| !desired_handles.contains(h))
        .collect();
    to_detach.sort_unstable();

    let mut to_attach_indices = Vec::new();
    for (pos, adapter) in desired.iter().enumerate() {
        if !attached_handles.contains(&adapter.handle_raw) {
            to_attach_indices.push(pos);
        }
    }

    ReconcilePlan {
        to_detach,
        to_attach_indices,
    }
}

/// Dual-threshold debouncer for bursty Windows interface / DHCP notifications:
/// - Coalesces rapid bursts until `quiet_window` elapses after the latest event.
/// - Enforces a `max_defer` upper bound from the first event to prevent starvation under flapping links.
#[derive(Debug, Clone, Copy)]
pub struct TopologyDebouncer {
    quiet_window: Duration,
    max_defer: Duration,
    first_dirty_at: Option<Instant>,
    last_dirty_at: Option<Instant>,
}

impl TopologyDebouncer {
    pub fn new(quiet_window: Duration, max_defer: Duration) -> Self {
        Self {
            quiet_window,
            max_defer: max_defer.max(quiet_window),
            first_dirty_at: None,
            last_dirty_at: None,
        }
    }

    pub fn mark_dirty(&mut self, now: Instant) {
        self.first_dirty_at.get_or_insert(now);
        self.last_dirty_at = Some(now);
    }

    pub fn is_pending(&self) -> bool {
        self.first_dirty_at.is_some()
    }

    pub fn is_due(&self, now: Instant) -> bool {
        let (Some(first), Some(last)) = (self.first_dirty_at, self.last_dirty_at) else {
            return false;
        };
        now.saturating_duration_since(last) >= self.quiet_window
            || now.saturating_duration_since(first) >= self.max_defer
    }

    pub fn take_if_due(&mut self, now: Instant) -> bool {
        if self.is_due(now) {
            self.first_dirty_at = None;
            self.last_dirty_at = None;
            true
        } else {
            false
        }
    }
}

#[cfg(windows)]
mod win_adapters {
    use super::*;
    use anyhow::{anyhow, Result};
    use ndisapi::Ndisapi;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tracing::warn;
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, HANDLE, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, GetAdaptersAddresses, GetBestInterface, GetIfEntry2,
        NotifyIpInterfaceChange, NotifyUnicastIpAddressChange, GAA_FLAG_INCLUDE_GATEWAYS,
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        MIB_UNICASTIPADDRESS_ROW,
    };
    use windows::Win32::NetworkManagement::Ndis::{
        IfOperStatusUp, MediaConnectStateConnected, NdisPhysicalMedium802_3,
        NdisPhysicalMediumNative802_11, NdisPhysicalMediumWirelessLan,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};
    use windows::Win32::System::Threading::SetEvent;

    struct IpHelperAdapterMeta {
        guid: Option<String>,
        friendly_name: String,
        description: String,
        mac: Option<[u8; 6]>,
        if_index: u32,
        if_type: u32,
        physical_medium: PhysicalMediumKind,
        hardware_interface: bool,
        filter_interface: bool,
        oper_up: bool,
        media_connected: bool,
        ipv4_addrs: Vec<Ipv4Addr>,
        ipv4_gateways: Vec<Ipv4Addr>,
        ipv4_metric: u32,
    }

    fn query_default_ipv4_if_index() -> Option<u32> {
        let mut best_if: u32 = 0;
        // Pure local routing-table lookup (no packets sent) toward public IPv4 1.1.1.1 (network byte order).
        let dest_addr = u32::from(Ipv4Addr::new(1, 1, 1, 1)).to_be();
        let status = unsafe { GetBestInterface(dest_addr, &mut best_if) };
        if status == NO_ERROR.0 && best_if != 0 {
            Some(best_if)
        } else {
            None
        }
    }

    fn extract_ipv4_from_sockaddr(
        lp_sockaddr: *const windows::Win32::Networking::WinSock::SOCKADDR,
        sockaddr_len: i32,
    ) -> Option<Ipv4Addr> {
        if lp_sockaddr.is_null() || sockaddr_len < size_of::<SOCKADDR_IN>() as i32 {
            return None;
        }
        let sa = unsafe { &*lp_sockaddr };
        if sa.sa_family != AF_INET {
            return None;
        }
        let sin = unsafe { &*(lp_sockaddr as *const SOCKADDR_IN) };
        let addr_raw = unsafe { sin.sin_addr.S_un.S_addr };
        Some(Ipv4Addr::from(addr_raw.to_ne_bytes()))
    }

    fn query_ip_helper_adapters() -> Vec<IpHelperAdapterMeta> {
        let flags = GAA_FLAG_INCLUDE_GATEWAYS
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;

        let mut cap: u32 = 32 * 1024;
        let mut buf: Vec<u64> = vec![0u64; (cap as usize).div_ceil(8)];

        for _ in 0..4 {
            let mut size = (buf.len() * 8) as u32;
            let status = unsafe {
                GetAdaptersAddresses(
                    AF_INET.0 as u32,
                    flags,
                    None,
                    Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                    &mut size,
                )
            };
            if status == ERROR_BUFFER_OVERFLOW.0 {
                cap = size.max(cap.saturating_mul(2)).saturating_add(4096);
                buf.resize((cap as usize).div_ceil(8), 0);
                continue;
            }
            if status != NO_ERROR.0 {
                warn!("GetAdaptersAddresses failed with error {status}");
                return Vec::new();
            }

            let mut out = Vec::new();
            let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            while !ptr.is_null() {
                let a = unsafe { &*ptr };

                let adapter_name = if !a.AdapterName.is_null() {
                    unsafe { a.AdapterName.to_string().unwrap_or_default() }
                } else {
                    String::new()
                };
                let friendly_name = if !a.FriendlyName.is_null() {
                    unsafe { a.FriendlyName.to_string().unwrap_or_default() }
                } else {
                    String::new()
                };
                let description = if !a.Description.is_null() {
                    unsafe { a.Description.to_string().unwrap_or_default() }
                } else {
                    String::new()
                };
                let if_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
                let mac = if a.PhysicalAddressLength == 6 {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&a.PhysicalAddress[..6]);
                    (m != [0u8; 6]).then_some(m)
                } else {
                    None
                };

                // Query MIB_IF_ROW2 for kernel-verified HardwareInterface / FilterInterface / MediaConnectState.
                let mut if_row = MIB_IF_ROW2 {
                    InterfaceLuid: a.Luid,
                    ..Default::default()
                };
                let (hardware_interface, filter_interface, media_connected, physical_medium) =
                    if unsafe { GetIfEntry2(&mut if_row) } == NO_ERROR {
                        let bits = if_row.InterfaceAndOperStatusFlags._bitfield;
                        let hw = (bits & 0x01) != 0;
                        let filter = (bits & 0x02) != 0;
                        let connected = if_row.MediaConnectState == MediaConnectStateConnected;
                        let pmed = if if_row.PhysicalMediumType == NdisPhysicalMediumNative802_11
                            || if_row.PhysicalMediumType == NdisPhysicalMediumWirelessLan
                        {
                            PhysicalMediumKind::Wifi
                        } else if if_row.PhysicalMediumType == NdisPhysicalMedium802_3 {
                            PhysicalMediumKind::Ethernet
                        } else {
                            PhysicalMediumKind::Other
                        };
                        (hw, filter, connected, pmed)
                    } else {
                        warn!(
                            "GetIfEntry2 failed for adapter '{}' (if_index={if_index}); treating as non-hardware",
                            friendly_name
                        );
                        let pmed = match a.IfType {
                            IF_TYPE_IEEE80211 => PhysicalMediumKind::Wifi,
                            IF_TYPE_ETHERNET_CSMACD => PhysicalMediumKind::Ethernet,
                            _ => PhysicalMediumKind::Other,
                        };
                        (false, false, a.OperStatus == IfOperStatusUp, pmed)
                    };

                let mut ipv4_addrs = Vec::new();
                let mut u_ptr = a.FirstUnicastAddress;
                while !u_ptr.is_null() {
                    let u = unsafe { &*u_ptr };
                    if let Some(ip) = extract_ipv4_from_sockaddr(
                        u.Address.lpSockaddr,
                        u.Address.iSockaddrLength,
                    ) {
                        ipv4_addrs.push(ip);
                    }
                    u_ptr = u.Next;
                }

                let mut ipv4_gateways = Vec::new();
                let mut g_ptr = a.FirstGatewayAddress;
                while !g_ptr.is_null() {
                    let g = unsafe { &*g_ptr };
                    if let Some(ip) = extract_ipv4_from_sockaddr(
                        g.Address.lpSockaddr,
                        g.Address.iSockaddrLength,
                    ) {
                        if !ip.is_unspecified() {
                            ipv4_gateways.push(ip);
                        }
                    }
                    g_ptr = g.Next;
                }

                out.push(IpHelperAdapterMeta {
                    guid: extract_guid(&adapter_name),
                    friendly_name,
                    description,
                    mac,
                    if_index,
                    if_type: a.IfType,
                    physical_medium,
                    hardware_interface,
                    filter_interface,
                    oper_up: a.OperStatus == IfOperStatusUp,
                    media_connected,
                    ipv4_addrs,
                    ipv4_gateways,
                    ipv4_metric: a.Ipv4Metric,
                });

                ptr = a.Next;
            }
            return out;
        }

        Vec::new()
    }

    /// Returns all local unicast IPv4 addresses currently assigned to Windows interfaces.
    pub fn list_local_ipv4_addrs() -> Vec<Ipv4Addr> {
        let mut addrs = Vec::new();
        for meta in query_ip_helper_adapters() {
            for ip in meta.ipv4_addrs {
                if !ip.is_unspecified() && !addrs.contains(&ip) {
                    addrs.push(ip);
                }
            }
        }
        addrs
    }

    /// Enumerates all WinpkFilter TCP/IP bound adapters and correlates each with IP Helper metadata
    /// by `{GUID}` (falling back to non-zero MAC address).
    pub fn enumerate_adapters(driver: &Ndisapi) -> Result<Vec<AdapterDescriptor>> {
        let ndis_adapters = driver
            .get_tcpip_bound_adapters_info()
            .map_err(|e| anyhow!("get_tcpip_bound_adapters_info failed: {e}"))?;
        let ip_metas = query_ip_helper_adapters();
        let default_if_index = query_default_ipv4_if_index();

        let mut by_guid: HashMap<&str, usize> = HashMap::with_capacity(ip_metas.len());
        let mut by_mac: HashMap<[u8; 6], usize> = HashMap::with_capacity(ip_metas.len());
        for (idx, meta) in ip_metas.iter().enumerate() {
            if let Some(guid) = meta.guid.as_deref() {
                by_guid.insert(guid, idx);
            }
            if let Some(mac) = meta.mac {
                by_mac.entry(mac).or_insert(idx);
            }
        }

        let mut result = Vec::with_capacity(ndis_adapters.len());
        for (index, adapter) in ndis_adapters.iter().enumerate() {
            let device_name = adapter.get_name().to_owned();
            let guid = extract_guid(&device_name);
            let mac = *adapter.get_hw_address();

            let matched_meta = guid
                .as_deref()
                .and_then(|g| by_guid.get(g).copied())
                .or_else(|| (mac != [0u8; 6]).then(|| by_mac.get(&mac).copied()).flatten())
                .map(|i| &ip_metas[i]);

            let friendly_fallback = Ndisapi::get_friendly_adapter_name(&device_name)
                .unwrap_or_else(|_| device_name.clone());

            let desc = if let Some(m) = matched_meta {
                AdapterDescriptor {
                    index,
                    handle_raw: adapter.get_handle().0 as usize,
                    device_name,
                    guid: guid.or_else(|| m.guid.clone()),
                    friendly_name: if m.friendly_name.is_empty() {
                        friendly_fallback
                    } else {
                        m.friendly_name.clone()
                    },
                    description: m.description.clone(),
                    mac,
                    ndis_medium: adapter.get_medium(),
                    if_index: Some(m.if_index),
                    if_type: m.if_type,
                    physical_medium: m.physical_medium,
                    hardware_interface: m.hardware_interface,
                    filter_interface: m.filter_interface,
                    oper_up: m.oper_up,
                    media_connected: m.media_connected,
                    ipv4_addrs: m.ipv4_addrs.clone(),
                    ipv4_gateways: m.ipv4_gateways.clone(),
                    ipv4_metric: m.ipv4_metric,
                    is_default_route: default_if_index == Some(m.if_index),
                }
            } else {
                AdapterDescriptor {
                    index,
                    handle_raw: adapter.get_handle().0 as usize,
                    device_name,
                    guid,
                    friendly_name: friendly_fallback,
                    description: String::new(),
                    mac,
                    ndis_medium: adapter.get_medium(),
                    if_index: None,
                    if_type: 0,
                    physical_medium: PhysicalMediumKind::Other,
                    hardware_interface: false,
                    filter_interface: false,
                    oper_up: false,
                    media_connected: false,
                    ipv4_addrs: Vec::new(),
                    ipv4_gateways: Vec::new(),
                    ipv4_metric: u32::MAX,
                    is_default_route: false,
                }
            };
            result.push(desc);
        }

        Ok(result)
    }

    struct NotifyContext {
        dirty: Arc<AtomicBool>,
        event_raw: usize,
        event_alive: Arc<AtomicBool>,
    }

    impl NotifyContext {
        fn signal(&self) {
            self.dirty.store(true, Ordering::Release);
            if self.event_alive.load(Ordering::Acquire) {
                unsafe {
                    let _ = SetEvent(HANDLE(self.event_raw as *mut c_void));
                }
            }
        }
    }

    unsafe extern "system" fn on_ip_interface_change(
        caller_context: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if !caller_context.is_null() {
            let ctx = unsafe { &*(caller_context as *const NotifyContext) };
            ctx.signal();
        }
    }

    unsafe extern "system" fn on_unicast_ip_change(
        caller_context: *const c_void,
        _row: *const MIB_UNICASTIPADDRESS_ROW,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if !caller_context.is_null() {
            let ctx = unsafe { &*(caller_context as *const NotifyContext) };
            ctx.signal();
        }
    }

    /// Subscribes to Windows IPv4 interface and unicast IP change notifications so the packet loop
    /// reconciles attached physical adapters immediately on cable plug/unplug, Wi-Fi switch, DHCP, or wake.
    pub struct NetworkChangeMonitor {
        if_notify: Option<HANDLE>,
        ip_notify: Option<HANDLE>,
        ctx_ptr: *const NotifyContext,
    }

    impl NetworkChangeMonitor {
        pub fn start(
            dirty: Arc<AtomicBool>,
            event_raw: usize,
            event_alive: Arc<AtomicBool>,
        ) -> Result<Self> {
            let ctx = Arc::new(NotifyContext {
                dirty,
                event_raw,
                event_alive,
            });
            let ctx_ptr = Arc::into_raw(ctx);

            let mut if_handle = HANDLE::default();
            let if_status = unsafe {
                NotifyIpInterfaceChange(
                    AF_INET,
                    Some(on_ip_interface_change),
                    Some(ctx_ptr.cast::<c_void>()),
                    false,
                    &mut if_handle,
                )
            };
            let if_notify = if if_status == NO_ERROR {
                Some(if_handle)
            } else {
                warn!("NotifyIpInterfaceChange failed: WIN32_ERROR({})", if_status.0);
                None
            };

            let mut ip_handle = HANDLE::default();
            let ip_status = unsafe {
                NotifyUnicastIpAddressChange(
                    AF_INET,
                    Some(on_unicast_ip_change),
                    Some(ctx_ptr.cast::<c_void>()),
                    false,
                    &mut ip_handle,
                )
            };
            let ip_notify = if ip_status == NO_ERROR {
                Some(ip_handle)
            } else {
                warn!(
                    "NotifyUnicastIpAddressChange failed: WIN32_ERROR({})",
                    ip_status.0
                );
                None
            };

            if if_notify.is_none() && ip_notify.is_none() {
                unsafe {
                    let _ = Arc::from_raw(ctx_ptr);
                }
                return Err(anyhow!(
                    "failed to register both NotifyIpInterfaceChange and NotifyUnicastIpAddressChange"
                ));
            }

            Ok(Self {
                if_notify,
                ip_notify,
                ctx_ptr,
            })
        }
    }

    impl Drop for NetworkChangeMonitor {
        fn drop(&mut self) {
            // CancelMibChangeNotify2 blocks until any in-flight callback returns,
            // guaranteeing safe reclamation of `ctx_ptr` immediately afterward.
            if let Some(h) = self.if_notify.take() {
                unsafe {
                    let _ = CancelMibChangeNotify2(h);
                }
            }
            if let Some(h) = self.ip_notify.take() {
                unsafe {
                    let _ = CancelMibChangeNotify2(h);
                }
            }
            if !self.ctx_ptr.is_null() {
                unsafe {
                    let _ = Arc::from_raw(self.ctx_ptr);
                }
                self.ctx_ptr = core::ptr::null();
            }
        }
    }
}

#[cfg(windows)]
pub use win_adapters::{enumerate_adapters, list_local_ipv4_addrs, NetworkChangeMonitor};

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_adapter(
        index: usize,
        handle_raw: usize,
        name: &str,
        guid: &str,
        hw: bool,
        up: bool,
        ip: Option<Ipv4Addr>,
        medium: PhysicalMediumKind,
    ) -> AdapterDescriptor {
        AdapterDescriptor {
            index,
            handle_raw,
            device_name: format!(r"\DEVICE\{guid}"),
            guid: extract_guid(guid),
            friendly_name: name.to_owned(),
            description: name.to_owned(),
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, index as u8],
            ndis_medium: NDIS_MEDIUM_802_3,
            if_index: Some(index as u32 + 1),
            if_type: match medium {
                PhysicalMediumKind::Wifi => IF_TYPE_IEEE80211,
                _ => IF_TYPE_ETHERNET_CSMACD,
            },
            physical_medium: medium,
            hardware_interface: hw,
            filter_interface: false,
            oper_up: up,
            media_connected: up,
            ipv4_addrs: ip.into_iter().collect(),
            ipv4_gateways: Vec::new(),
            ipv4_metric: 25,
            is_default_route: false,
        }
    }

    #[test]
    fn auto_selection_picks_all_active_physical_ipv4_and_excludes_virtual_apipa_down() {
        let mut eth = mock_adapter(
            0,
            100,
            "Ethernet",
            "{11111111-1111-1111-1111-111111111111}",
            true,
            true,
            Some(Ipv4Addr::new(192, 168, 10, 5)),
            PhysicalMediumKind::Ethernet,
        );
        eth.ipv4_metric = 30;

        let mut wifi = mock_adapter(
            1,
            200,
            "Wi-Fi",
            "{22222222-2222-2222-2222-222222222222}",
            true,
            true,
            Some(Ipv4Addr::new(192, 168, 1, 20)),
            PhysicalMediumKind::Wifi,
        );
        wifi.is_default_route = true;
        wifi.ipv4_metric = 20;

        let wsl_virtual = mock_adapter(
            2,
            300,
            "vEthernet (WSL)",
            "{33333333-3333-3333-3333-333333333333}",
            false,
            true,
            Some(Ipv4Addr::new(172, 24, 0, 1)),
            PhysicalMediumKind::Ethernet,
        );
        let apipa_only = mock_adapter(
            3,
            400,
            "USB NIC",
            "{44444444-4444-4444-4444-444444444444}",
            true,
            true,
            Some(Ipv4Addr::new(169, 254, 12, 34)),
            PhysicalMediumKind::Ethernet,
        );
        let down_eth = mock_adapter(
            4,
            500,
            "Ethernet 2",
            "{55555555-5555-5555-5555-555555555555}",
            true,
            false,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            PhysicalMediumKind::Ethernet,
        );

        let all = vec![eth, wifi, wsl_virtual, apipa_only, down_eth];
        let picked = select_target_adapters(&all, &AdapterSelection::Auto).unwrap();
        let handles: Vec<usize> = picked.iter().map(|a| a.handle_raw).collect();
        assert_eq!(handles, vec![200, 100]);
    }

    #[test]
    fn manual_selection_supports_index_guid_and_name_and_computes_reconcile_diff() {
        let a0 = mock_adapter(
            0,
            10,
            "Ethernet",
            "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}",
            true,
            true,
            Some(Ipv4Addr::new(192, 168, 1, 2)),
            PhysicalMediumKind::Ethernet,
        );
        let a1 = mock_adapter(
            1,
            20,
            "WLAN",
            "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}",
            true,
            true,
            Some(Ipv4Addr::new(192, 168, 1, 3)),
            PhysicalMediumKind::Wifi,
        );
        let all = vec![a0, a1];

        let sel = AdapterSelection::from_cli(vec![
            "0".into(),
            "{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}".into(),
        ]);
        let picked = select_target_adapters(&all, &sel).unwrap();
        assert_eq!(picked.len(), 2);

        let attached: HashSet<usize> = [10usize, 99usize].into_iter().collect();
        let plan = compute_reconcile_plan(&attached, &picked);
        assert_eq!(plan.to_detach, vec![99]);
        assert_eq!(plan.to_attach_indices, vec![1]);
    }

    #[test]
    fn from_cli_does_not_silently_swallow_explicit_selectors_mixed_with_auto() {
        assert_eq!(AdapterSelection::from_cli(vec![]), AdapterSelection::Auto);
        assert_eq!(
            AdapterSelection::from_cli(vec!["auto".into()]),
            AdapterSelection::Auto
        );
        assert_eq!(
            AdapterSelection::from_cli(vec!["ALL".into()]),
            AdapterSelection::Auto
        );
        assert_eq!(
            AdapterSelection::from_cli(vec!["auto".into(), "0".into()]),
            AdapterSelection::Manual(vec!["auto".into(), "0".into()])
        );
    }

    #[test]
    fn topology_debouncer_coalesces_bursts_and_prevents_starvation() {
        let mut debouncer =
            TopologyDebouncer::new(Duration::from_millis(300), Duration::from_millis(1000));
        let t0 = Instant::now();
        assert!(!debouncer.is_pending());
        assert!(!debouncer.take_if_due(t0));

        // Burst of events every 200ms should keep coalescing until max_defer (1000ms) is reached.
        debouncer.mark_dirty(t0);
        assert!(!debouncer.take_if_due(t0 + Duration::from_millis(200)));
        debouncer.mark_dirty(t0 + Duration::from_millis(200));
        assert!(!debouncer.take_if_due(t0 + Duration::from_millis(400)));
        debouncer.mark_dirty(t0 + Duration::from_millis(400));
        debouncer.mark_dirty(t0 + Duration::from_millis(600));
        debouncer.mark_dirty(t0 + Duration::from_millis(800));
        assert!(!debouncer.take_if_due(t0 + Duration::from_millis(950)));

        // At t0 + 1000ms, max_defer forces flush even though last event was only 200ms ago.
        assert!(debouncer.take_if_due(t0 + Duration::from_millis(1000)));
        assert!(!debouncer.is_pending());

        // Single isolated event fires right after quiet_window (300ms).
        let t1 = t0 + Duration::from_millis(2000);
        debouncer.mark_dirty(t1);
        assert!(!debouncer.take_if_due(t1 + Duration::from_millis(299)));
        assert!(debouncer.take_if_due(t1 + Duration::from_millis(300)));
    }
}
