#![cfg_attr(not(windows), allow(dead_code))]

mod lookup;
mod nat;
mod packet;
mod process;
mod proxy;

#[cfg(windows)]
mod driver;

use anyhow::Result;
use clap::Parser;
use nat::NatTable;
use process::RuleMatcher;
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

#[derive(Debug, Parser)]
#[command(
    name = "hairpin-proxy",
    about = "WinpkFilter + Rust Hairpin NAT transparent proxy"
)]
struct Cli {
    /// List all TCP/IP bound network adapters and exit
    #[arg(long)]
    list_adapters: bool,

    /// Network adapter index to attach WinpkFilter to (see --list-adapters)
    #[arg(short, long, default_value_t = 0)]
    adapter: usize,

    /// Starting local transparent listener port (bound on 0.0.0.0)
    #[arg(long, default_value_t = 18080)]
    base_port: u16,

    /// Number of sharded local TCP listener ports (default: 4)
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u16).range(1..=64))]
    shards: u16,

    /// Upstream SOCKS5 proxy address (e.g. 127.0.0.1:1080). Omit for direct-relay debug mode
    #[arg(short, long)]
    upstream: Option<SocketAddrV4>,

    /// Target process path or executable substring to proxy (repeatable, e.g. --match-exe curl.exe)
    #[arg(long = "match-exe")]
    match_exe: Vec<String>,

    /// Process path or executable substring to always bypass (highest priority, repeatable)
    #[arg(long = "exclude-exe")]
    exclude_exe: Vec<String>,

    /// Force attaching even if the adapter already has an active WinpkFilter mode
    #[arg(long)]
    force: bool,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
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
        let matcher = Arc::new(RuleMatcher::new(cli.match_exe, cli.exclude_exe));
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
        let running_gc = Arc::clone(&running);
        rt.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(10));
            while running_gc.load(Ordering::Relaxed) {
                ticker.tick().await;
                let removed = nat_gc.gc(
                    Duration::from_secs(30),
                    Duration::from_secs(3600),
                    Duration::from_secs(15),
                );
                if removed > 0 {
                    info!("NAT GC removed {removed} stale entries");
                }
            }
        });

        let drv_cfg = driver::DriverConfig {
            adapter_index: cli.adapter,
            base_port: cli.base_port,
            shards: cli.shards,
            upstream_socks5: cli.upstream,
            force: cli.force,
        };
        let loop_res = driver::run_packet_loop(drv_cfg, nat, matcher, running);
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
