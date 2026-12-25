use crate::nat::{NatKey, NatTable};
use anyhow::{anyhow, Context, Result};
use socket2::{SockRef, TcpKeepalive};
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tracing::{debug, info, warn};

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle interval before the OS sends the first TCP keepalive probe (well below the 3600s NAT idle TTL).
const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(60);
/// Interval between subsequent TCP keepalive probes when unacknowledged.
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// Per-operation read/write idle timeout applied to the remaining open direction after one side half-closes.
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_BUF_SIZE: usize = 8 * 1024;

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

fn configure_tcp_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    if let Err(err) = enable_tcp_keepalive(stream) {
        debug!("failed to enable TCP keepalive: {err}");
    }
}

fn enable_tcp_keepalive(stream: &TcpStream) -> std::io::Result<()> {
    let sock_ref = SockRef::from(stream);
    sock_ref.set_keepalive(true)?;
    let keepalive = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    sock_ref.set_tcp_keepalive(&keepalive)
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
    configure_tcp_socket(&client);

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
    configure_tcp_socket(&upstream);

    relay_bidirectional(&mut client, &mut upstream, HALF_CLOSE_IDLE_TIMEOUT).await?;
    Ok(())
}

/// Relays data bidirectionally between `client` and `upstream`, preserving half-close semantics
/// while bounding the remaining direction with a per-I/O idle timeout once the opposite side sends EOF.
async fn relay_bidirectional(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    half_close_timeout: Duration,
) -> std::io::Result<(u64, u64)> {
    let (mut c_read, mut c_write) = client.split();
    let (mut u_read, mut u_write) = upstream.split();

    let (c_eof_tx, c_eof_rx) = oneshot::channel();
    let (u_eof_tx, u_eof_rx) = oneshot::channel();

    let c_to_u = copy_half_with_timeout(
        &mut c_read,
        &mut u_write,
        u_eof_rx,
        c_eof_tx,
        half_close_timeout,
    );
    let u_to_c = copy_half_with_timeout(
        &mut u_read,
        &mut c_write,
        c_eof_rx,
        u_eof_tx,
        half_close_timeout,
    );

    tokio::try_join!(c_to_u, u_to_c)
}

async fn copy_half_with_timeout<R, W>(
    reader: &mut R,
    writer: &mut W,
    mut peer_closed_rx: oneshot::Receiver<()>,
    self_closed_tx: oneshot::Sender<()>,
    half_close_timeout: Duration,
) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; RELAY_BUF_SIZE];
    let mut total = 0u64;
    let mut peer_closed = false;

    loop {
        let n = if peer_closed {
            tokio::time::timeout(half_close_timeout, reader.read(&mut buf))
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "half-closed peer read timed out",
                    )
                })??
        } else {
            tokio::select! {
                biased;
                res = reader.read(&mut buf) => res?,
                _ = &mut peer_closed_rx => {
                    peer_closed = true;
                    continue;
                }
            }
        };

        if n == 0 {
            if peer_closed {
                tokio::time::timeout(half_close_timeout, writer.shutdown())
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "half-closed peer shutdown timed out",
                        )
                    })??;
            } else {
                writer.shutdown().await?;
            }
            let _ = self_closed_tx.send(());
            return Ok(total);
        }

        let mut written = 0usize;
        while written < n {
            let step = if peer_closed {
                tokio::time::timeout(half_close_timeout, writer.write(&buf[written..n]))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "half-closed peer write timed out",
                        )
                    })??
            } else {
                tokio::select! {
                    biased;
                    res = writer.write(&buf[written..n]) => res?,
                    _ = &mut peer_closed_rx => {
                        peer_closed = true;
                        continue;
                    }
                }
            };
            if step == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole buffer to peer",
                ));
            }
            written += step;
        }
        total += n as u64;
    }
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

    async fn connected_tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (client.unwrap(), server.unwrap().0)
    }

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

    #[tokio::test]
    async fn enable_tcp_keepalive_sets_socket_option() {
        let (client, _server) = connected_tcp_pair().await;
        enable_tcp_keepalive(&client).unwrap();
        assert!(SockRef::from(&client).keepalive().unwrap());
    }

    #[tokio::test]
    async fn relay_bidirectional_preserves_half_close_streaming_without_data_loss() {
        let (mut app, mut proxy_client) = connected_tcp_pair().await;
        let (mut proxy_upstream, mut remote) = connected_tcp_pair().await;

        let relay_task = tokio::spawn(async move {
            relay_bidirectional(
                &mut proxy_client,
                &mut proxy_upstream,
                Duration::from_millis(200),
            )
            .await
        });

        // App sends a request and immediately half-closes its write side (sends FIN).
        let req = b"GET /stream HTTP/1.1\r\n\r\n";
        app.write_all(req).await.unwrap();
        app.shutdown().await.unwrap();

        // Remote reads until EOF, then streams 4 chunks spaced 80ms apart (total 240ms > 200ms),
        // verifying that per-read idle timeout allows active streaming after half-close.
        let remote_task = tokio::spawn(async move {
            let mut got = Vec::new();
            remote.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, req);

            for chunk in [b"chunk-1|", b"chunk-2|", b"chunk-3|", b"chunk-4|"] {
                tokio::time::sleep(Duration::from_millis(80)).await;
                remote.write_all(chunk).await.unwrap();
            }
            remote.shutdown().await.unwrap();
        });

        let mut resp = Vec::new();
        app.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"chunk-1|chunk-2|chunk-3|chunk-4|");

        remote_task.await.unwrap();
        let (c_to_u, u_to_c) = relay_task.await.unwrap().unwrap();
        assert_eq!(c_to_u, req.len() as u64);
        assert_eq!(u_to_c, resp.len() as u64);
    }

    #[tokio::test]
    async fn relay_bidirectional_times_out_when_half_closed_peer_stalls() {
        let (mut app, mut proxy_client) = connected_tcp_pair().await;
        let (mut proxy_upstream, mut remote) = connected_tcp_pair().await;

        let relay_task = tokio::spawn(async move {
            relay_bidirectional(
                &mut proxy_client,
                &mut proxy_upstream,
                Duration::from_millis(120),
            )
            .await
        });

        // App sends payload and half-closes; remote reads EOF but never sends data or FIN.
        app.write_all(b"ping").await.unwrap();
        app.shutdown().await.unwrap();

        let mut got = Vec::new();
        remote.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"ping");

        // Keep `remote` alive while relay should time out promptly instead of leaking forever.
        let res = tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .expect("relay did not exit within deadline after peer stalled on half-close")
            .unwrap();
        let err = res.expect_err("expected TimedOut when stalled peer never sends FIN");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

        drop(remote);
        drop(app);
    }
}
