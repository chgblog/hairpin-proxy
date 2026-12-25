#![cfg_attr(not(windows), allow(dead_code))]

mod adapter;
mod lookup;
mod nat;
mod packet;
mod process;
mod process_cache;
mod proxy;

#[cfg(windows)]
mod driver;

use anyhow::Result;
use clap::Parser;
use nat::NatTable;
use process::{RuleMatcher, RuleSetConfig};
use process_cache::ProcessCache;
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

#[cfg(windows)]
const UPSTREAM_EXCLUDE_REFRESH_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Parser)]
#[command(
    name = "hairpin-proxy",
    about = "WinpkFilter + Rust Hairpin NAT transparent proxy"
)]
struct Cli {
    /// List all TCP/IP bound network adapters (with hardware/IPv4/default-route tags) and exit
    #[arg(long)]
    list_adapters: bool,

    /// Network adapter(s) to attach (index, friendly name substring, or GUID; repeatable).
    /// Omit (or pass "auto") to auto-attach all active physical IPv4 adapters with live hot-switch.
    #[arg(short, long = "adapter")]
    adapters: Vec<String>,

    /// Starting local transparent listener port (bound on 0.0.0.0)
    #[arg(long, default_value_t = 18080)]
    base_port: u16,

    /// Number of sharded local TCP listener ports (default: 4)
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u16).range(1..=64))]
    shards: u16,

    /// Upstream SOCKS5 proxy address (e.g. 127.0.0.1:1080). Omit for direct-relay debug mode
    #[arg(short, long)]
    upstream: Option<SocketAddrV4>,

    /// Target process exact path, executable name, glob (`*`/`?`/`**`), or trailing-\ directory to proxy (repeatable)
    #[arg(long = "match-exe")]
    match_exe: Vec<String>,

    /// Target directory prefix to proxy recursively (repeatable, e.g. --match-dir "D:\WorkTools")
    #[arg(long = "match-dir")]
    match_dir: Vec<String>,

    /// Process-tree rule: proxy matching process and all descendant processes (repeatable)
    #[arg(long = "match-tree")]
    match_tree: Vec<String>,

    /// Process ID to always bypass (highest priority, repeatable, e.g. local proxy client PID)
    #[arg(long = "exclude-pid")]
    exclude_pid: Vec<u32>,

    /// Process exact path, executable name, or glob to always bypass (highest priority, repeatable)
    #[arg(long = "exclude-exe")]
    exclude_exe: Vec<String>,

    /// Directory prefix to always bypass recursively (highest priority, repeatable)
    #[arg(long = "exclude-dir")]
    exclude_dir: Vec<String>,

    /// Process-tree rule to always bypass the matching process and all descendants (repeatable)
    #[arg(long = "exclude-tree")]
    exclude_tree: Vec<String>,

    /// Disable automatic exclusion of the local --upstream listener process (and its children)
    #[arg(long)]
    no_auto_exclude_upstream: bool,

    /// Inherit --match-exe / --match-dir rules to child processes along ParentPID chain (enabled by default)
    #[arg(long)]
    inherit_children: bool,

    /// Disable automatic child-process inheritance for --match-exe / --match-dir rules
    #[arg(long)]
    no_inherit_children: bool,

    /// Disable real-time ETW process cache (use short-TTL verified on-demand queries only)
    #[arg(long)]
    no_etw: bool,

    /// Force attaching even if the adapter already has an active WinpkFilter mode
    #[arg(long)]
    force: bool,
}

#[cfg(windows)]
fn format_excluded_pids(pids: &[u32], process_cache: &ProcessCache) -> String {
    pids.iter()
        .map(|&pid| {
            let name = if process_cache.is_etw_active() {
                process_cache.get_active(pid).map(|info| info.image_path)
            } else {
                None
            }
            .or_else(|| process_cache::query_process_metadata(pid).map(|(p, _, _)| p));
            match name {
                Some(path) => format!("{pid} ({path})"),
                None => pid.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Resolves the local process(es) listening on `upstream` (IPv4 + IPv6 dual-stack) and updates
/// `RuleMatcher`'s dynamic auto-exclusion set. Returns `true` if `upstream` is a local address
/// that should continue to be monitored for restarts / late starts.
#[cfg(windows)]
fn refresh_upstream_auto_exclude(
    upstream: SocketAddrV4,
    matcher: &RuleMatcher,
    process_cache: &ProcessCache,
    is_initial: bool,
) -> bool {
    let local_ips = if upstream.ip().is_loopback() || upstream.ip().is_unspecified() {
        Vec::new()
    } else {
        adapter::list_local_ipv4_addrs()
    };

    if !process::is_local_upstream_ipv4(*upstream.ip(), &local_ips) {
        if is_initial {
            info!(
                "upstream {upstream} is non-local; skipping automatic upstream listener exclusion"
            );
        }
        return false;
    }

    let pids = process::query_upstream_listener_pids(upstream, &local_ips);
    let changed = matcher.set_auto_excluded_pids(pids.iter().copied());
    if changed {
        if process_cache.is_etw_active() {
            process_cache.recompute_all(matcher);
        } else {
            // In non-ETW degraded mode, drop ephemeral entries so updated upstream PIDs
            // take effect immediately on the next verified lookup.
            process_cache.clear();
        }
        let effective = matcher.auto_excluded_pids();
        if effective.is_empty() {
            warn!(
                "upstream {upstream} listener process exited or stopped listening; cleared auto-excluded upstream PIDs"
            );
        } else {
            let summary = format_excluded_pids(&effective, process_cache);
            info!(
                "auto-excluded upstream proxy {upstream} listener process(es) and children: {summary}"
            );
        }
    } else if is_initial && pids.is_empty() {
        warn!(
            "no local process is currently listening on upstream {upstream}; will keep watching and auto-exclude once it starts"
        );
    }

    true
}

fn init_ansi_support() -> bool {
    use std::io::IsTerminal;

    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if !std::io::stdout().is_terminal() {
        return false;
    }

    #[cfg(windows)]
    {
        use windows::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE,
            ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_OUTPUT_HANDLE,
        };
        unsafe {
            let Ok(handle) = GetStdHandle(STD_OUTPUT_HANDLE) else {
                return false;
            };
            if handle.is_invalid() || handle.0.is_null() {
                return false;
            }
            let mut mode = CONSOLE_MODE(0);
            if GetConsoleMode(handle, &mut mode).is_err() {
                return false;
            }
            if (mode.0 & ENABLE_VIRTUAL_TERMINAL_PROCESSING.0) != 0 {
                return true;
            }
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING).is_ok()
        }
    }

    #[cfg(not(windows))]
    {
        true
    }
}

fn main() -> Result<()> {
    let ansi_enabled = init_ansi_support();
    tracing_subscriber::fmt()
        .with_ansi(ansi_enabled)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "hairpin_proxy=info".into()),
        )
        .init();

    let cli = Cli::parse();

    #[cfg(windows)]
    {
        if cli.list_adapters {
            return driver::list_adapters();
        }

        let nat = Arc::new(NatTable::new());
        let matcher = Arc::new(RuleMatcher::from_config(RuleSetConfig {
            include_exe: cli.match_exe,
            include_dir: cli.match_dir,
            include_tree: cli.match_tree,
            exclude_pid: cli.exclude_pid,
            exclude_exe: cli.exclude_exe,
            exclude_dir: cli.exclude_dir,
            exclude_tree: cli.exclude_tree,
            inherit_children: cli.inherit_children || !cli.no_inherit_children,
        }));
        let process_cache = Arc::new(ProcessCache::new());

        let watch_local_upstream = match (cli.upstream, cli.no_auto_exclude_upstream) {
            (Some(upstream), false) => {
                refresh_upstream_auto_exclude(upstream, &matcher, &process_cache, true)
            }
            (Some(upstream), true) => {
                info!(
                    "automatic upstream proxy exclusion for {upstream} disabled via --no-auto-exclude-upstream"
                );
                false
            }
            (None, _) => false,
        };

        let etw_monitor = if cli.no_etw {
            info!(
                "L3 ETW real-time process cache disabled via --no-etw; using {}s verified short-TTL cache",
                process_cache.no_etw_ttl().as_secs()
            );
            None
        } else {
            match process_cache::EtwProcessMonitor::start(
                Arc::clone(&process_cache),
                Arc::clone(&matcher),
            ) {
                Ok(mon) => {
                    match process_cache::hydrate_from_snapshot(&process_cache, &matcher) {
                        Ok(n) => info!(
                            "L3 process cache hydrated and precomputed for {n} running processes"
                        ),
                        Err(err) => warn!("failed to hydrate initial process snapshot: {err:#}"),
                    }
                    Some(mon)
                }
                Err(err) => {
                    process_cache.clear();
                    warn!(
                        "ETW process monitor unavailable ({err:#}); using {}s verified short-TTL on-demand queries",
                        process_cache.no_etw_ttl().as_secs()
                    );
                    None
                }
            }
        };

        let running = Arc::new(AtomicBool::new(true));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;

        let nat_proxy = Arc::clone(&nat);
        rt.block_on(proxy::spawn_sharded_listeners(
            cli.base_port,
            cli.shards,
            cli.upstream,
            nat_proxy,
        ))?;

        let nat_gc = Arc::clone(&nat);
        let cache_gc = Arc::clone(&process_cache);
        let running_gc = Arc::clone(&running);
        rt.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(10));
            while running_gc.load(Ordering::Relaxed) {
                ticker.tick().await;
                let removed_nat = nat_gc.gc(
                    Duration::from_secs(30),
                    Duration::from_secs(3600),
                    Duration::from_secs(15),
                );
                let removed_proc = cache_gc.gc_exited(Duration::from_secs(60));
                if removed_nat > 0 || removed_proc > 0 {
                    info!(
                        "GC removed {removed_nat} stale NAT entries and {removed_proc} stale process records"
                    );
                }
            }
        });

        if watch_local_upstream {
            if let Some(upstream) = cli.upstream {
                let matcher_up = Arc::clone(&matcher);
                let cache_up = Arc::clone(&process_cache);
                let running_up = Arc::clone(&running);
                rt.spawn(async move {
                    let mut ticker = tokio::time::interval_at(
                        tokio::time::Instant::now() + UPSTREAM_EXCLUDE_REFRESH_INTERVAL,
                        UPSTREAM_EXCLUDE_REFRESH_INTERVAL,
                    );
                    while running_up.load(Ordering::Relaxed) {
                        ticker.tick().await;
                        if !running_up.load(Ordering::Relaxed) {
                            break;
                        }
                        let m = Arc::clone(&matcher_up);
                        let c = Arc::clone(&cache_up);
                        let _ = tokio::task::spawn_blocking(move || {
                            refresh_upstream_auto_exclude(upstream, &m, &c, false);
                        })
                        .await;
                    }
                });
            }
        }

        let drv_cfg = driver::DriverConfig {
            adapter_selection: adapter::AdapterSelection::from_cli(cli.adapters),
            base_port: cli.base_port,
            shards: cli.shards,
            upstream_socks5: cli.upstream,
            force: cli.force,
        };
        let loop_res = driver::run_packet_loop(drv_cfg, nat, matcher, process_cache, running);
        drop(etw_monitor);
        rt.shutdown_timeout(Duration::from_secs(1));
        loop_res
    }

    #[cfg(not(windows))]
    {
        let _ = cli;
        anyhow::bail!(
            "hairpin-proxy requires Windows with the WinpkFilter (ndisrd.sys) driver installed"
        );
    }
}
