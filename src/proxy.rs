use crate::nat::{NatKey, NatTable};
use anyhow::{anyhow, Context, Result};
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

struct NatCloseGuard {
    nat: Arc<NatTable>,
    key: NatKey,
    flow_id: u64,
}

impl Drop for NatCloseGuard {
    fn drop(&mut self) {
        self.nat.mark_closed(&self.key, self.flow_id);
    }
}

pub async fn spawn_sharded_listeners(
    base_port: u16,
    shards: u16,
    upstream_socks5: Option<SocketAddrV4>,
    nat: Arc<NatTable>,
) -> Result<()> {
    for offset in 0..shards {
        let port = base_port
            .checked_add(offset)
            .ok_or_else(|| anyhow!("listener port overflow: base_port={base_port}, shards={shards}"))?;
        let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("failed to bind transparent listener on {bind_addr}"))?;
        info!("listening on {bind_addr}");

        let nat_cloned = Arc::clone(&nat);
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer)) => {
                        let nat_inner = Arc::clone(&nat_cloned);
                        tokio::spawn(async move {
                            if let Err(err) =
                                handle_client(stream, peer, upstream_socks5, nat_inner).await
                            {
                                debug!("relay ended for {peer}: {err:#}");
                            }
                        });
                    }
                    Err(err) => {
                        warn!("accept error on {bind_addr}: {err}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });
    }
    Ok(())
}

async fn handle_client(
    mut client: TcpStream,
    peer: SocketAddr,
    upstream_socks5: Option<SocketAddrV4>,
    nat: Arc<NatTable>,
) -> Result<()> {
    let _ = client.set_nodelay(true);

    let (SocketAddr::V4(peer_v4), SocketAddr::V4(local_v4)) = (peer, client.local_addr()?) else {
        return Err(anyhow!("non-IPv4 connection ignored"));
    };

    let key = NatKey {
        local_ip: *local_v4.ip(),
        remote_ip: *peer_v4.ip(),
        app_port: peer_v4.port(),
    };
    let entry = nat
        .mark_accepted(&key)
        .ok_or_else(|| anyhow!("missing NAT entry for {key:?}"))?;

    if entry.orig_dst.ip() != peer_v4.ip() {
        return Err(anyhow!(
            "NAT IP mismatch: expected {}, got {}",
            entry.orig_dst.ip(),
            peer_v4.ip()
        ));
    }

    // Guarantee NAT entry enters closed grace period on every exit path (including errors),
    // scoped strictly to this flow_id so port reuse cannot close a newer active flow.
    let _close_guard = NatCloseGuard {
        nat: Arc::clone(&nat),
        key,
        flow_id: entry.flow_id,
    };

    let orig_dst = entry.orig_dst;
    debug!(
        "hairpin accepted: {}:{} -> {}",
        key.local_ip, key.app_port, orig_dst
    );

    let mut upstream = match upstream_socks5 {
        Some(socks_addr) => tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            connect_via_socks5(socks_addr, orig_dst),
        )
        .await
        .context("SOCKS5 handshake timeout")??,
        None => tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(orig_dst))
            .await
            .context("direct connect timeout")??,
    };
    let _ = upstream.set_nodelay(true);

    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// Minimal RFC 1928 no-auth SOCKS5 TCP CONNECT
async fn connect_via_socks5(proxy_addr: SocketAddrV4, target: SocketAddrV4) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let _ = stream.set_nodelay(true);

    // 1. Greeting: VER=5, NMETHODS=1, NO_AUTH=0
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp != [0x05, 0x00] {
        return Err(anyhow!("SOCKS5 auth negotiation failed: {method_resp:?}"));
    }

    // 2. CONNECT IPv4
    let mut req = [0u8; 10];
    req[0] = 0x05; // VER
    req[1] = 0x01; // CMD=CONNECT
    req[2] = 0x00; // RSV
    req[3] = 0x01; // ATYP=IPv4
    req[4..8].copy_from_slice(&target.ip().octets());
    req[8..10].copy_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(anyhow!("SOCKS5 CONNECT rejected, REP={:#x}", hdr[1]));
    }

    // Consume BND.ADDR + BND.PORT
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        atyp => return Err(anyhow!("unknown SOCKS5 ATYP: {atyp}")),
    }

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn close_guard_drop_only_closes_matching_flow_id() {
        let nat = Arc::new(NatTable::new());
        let remote_ip = Ipv4Addr::new(93, 184, 216, 34);
        let key = NatKey {
            local_ip: Ipv4Addr::new(192, 168, 1, 10),
            remote_ip,
            app_port: 54321,
        };
        let dst_a = SocketAddrV4::new(remote_ip, 80);
        let dst_b = SocketAddrV4::new(remote_ip, 443);

        nat.insert(key, dst_a, 18080);
        let entry_a = nat.mark_accepted(&key).unwrap();
        let guard_a = NatCloseGuard {
            nat: Arc::clone(&nat),
            key,
            flow_id: entry_a.flow_id,
        };

        // Port reused on the same NatKey before guard_a drops
        nat.insert(key, dst_b, 18080);
        let entry_b = nat.mark_accepted(&key).unwrap();
        let guard_b = NatCloseGuard {
            nat: Arc::clone(&nat),
            key,
            flow_id: entry_b.flow_id,
        };

        // Dropping guard_a must NOT mark Flow B closed
        drop(guard_a);
        let snap_after_a = nat.get_and_touch(&key).unwrap();
        assert_eq!(snap_after_a.flow_id, entry_b.flow_id);
        assert!(!snap_after_a.closed);

        // Dropping guard_b marks Flow B closed
        drop(guard_b);
        let snap_after_b = nat.get_and_touch(&key).unwrap();
        assert_eq!(snap_after_b.flow_id, entry_b.flow_id);
        assert!(snap_after_b.closed);
    }
}
