//! `tsubasa-server`：多端口、多客户端 UDP 隧道服务端，将解密后的流量转发至上游 UDP 服务（如 WireGuard）。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use clap::Parser;
use tokio::net::UdpSocket;
use tracing::{error, info};
use tunnel_proto::tsubasa::session::{TsubasaConfig, TsubasaServer};
use tunnel_proto::tsubasa::shaping::{DEFAULT_MTU, ShapeConfig};

#[derive(Parser, Debug)]
#[command(name = "tsubasa-server", about = "Tsubasa UDP tunnel server")]
struct Args {
    /// 监听地址，支持端口范围（例如 0.0.0.0:15300 或 0.0.0.0:15300-15307）
    #[arg(long, default_value = "0.0.0.0:15300")]
    listen: String,

    /// 上游 UDP 服务地址（例如 127.0.0.1:51820）
    #[arg(long)]
    upstream: SocketAddr,

    /// 共享密钥（也可通过 TSUBASA_PASSWORD 环境变量传入）
    #[arg(long, env = "TSUBASA_PASSWORD")]
    password: String,

    /// 开启 GF(256) 自适应前向纠错
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    fec: bool,

    /// 开启 HARQ 补发修复
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    harq: bool,

    /// 开启流混淆
    #[arg(long, default_value_t = false)]
    obfs: bool,

    /// 开启 ML-KEM-768 后量子混合密钥交换
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pq: bool,

    /// 开启接收端乱序重排缓冲
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    reorder: bool,

    /// 最大 UDP 载荷 MTU
    #[arg(long, default_value_t = DEFAULT_MTU)]
    mtu: u16,
}

fn parse_listen_addrs(spec: &str) -> Result<Vec<SocketAddr>, String> {
    if let Ok(single) = spec.parse::<SocketAddr>() {
        return Ok(vec![single]);
    }
    let (host_part, port_part) = spec.rsplit_once(':').ok_or_else(|| format!("invalid listen spec: {spec}"))?;
    let host_clean = host_part.trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr =
        if host_clean.is_empty() { "0.0.0.0".parse().unwrap() } else { host_clean.parse().map_err(|e| format!("invalid ip '{host_clean}': {e}"))? };

    let (start_s, end_s) = port_part.split_once('-').ok_or_else(|| format!("invalid port range: {port_part}"))?;
    let start: u16 = start_s.parse().map_err(|e| format!("invalid start port: {e}"))?;
    let end: u16 = end_s.parse().map_err(|e| format!("invalid end port: {e}"))?;
    if start > end || (end - start) > 64 {
        return Err("port range must have start <= end and <= 64 ports".into());
    }
    Ok((start..=end).map(|p| SocketAddr::new(ip, p)).collect())
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let args = Args::parse();

    let listen_addrs = parse_listen_addrs(&args.listen).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    let mut cfg = TsubasaConfig::from_password(&args.password);
    cfg.fec = args.fec;
    cfg.harq = args.harq;
    cfg.obfs = args.obfs;
    cfg.pq = args.pq;
    cfg.reorder = args.reorder;
    cfg.initial_shape = ShapeConfig { low: 0, high: 0, largest: args.mtu, outer_overhead: 0 };

    let server = TsubasaServer::bind(listen_addrs.clone(), cfg).await?;
    info!("tsubasa-server listening on {} ports -> upstream {} (fec={}, pq={}, obfs={})", listen_addrs.len(), args.upstream, args.fec, args.pq, args.obfs);

    let upstream_addr = args.upstream;
    tokio::spawn(async move {
        while let Ok(stream) = server.accept().await {
            let sid = stream.session_id();
            let peer = stream.peer_addr();
            info!("accepted session {sid:#010x} from {peer}");

            tokio::spawn(async move {
                let bind_addr: SocketAddr = if upstream_addr.is_ipv6() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
                let Ok(up_sock) = UdpSocket::bind(bind_addr).await else {
                    error!("session {sid:#010x}: failed to bind upstream socket");
                    return;
                };
                if let Err(e) = up_sock.connect(upstream_addr).await {
                    error!("session {sid:#010x}: failed to connect upstream: {e}");
                    return;
                }
                let up_sock = Arc::new(up_sock);
                let stream = Arc::new(stream);

                let s_rx = stream.clone();
                let u_tx = up_sock.clone();
                let t1 = tokio::spawn(async move {
                    while let Some(data) = s_rx.recv().await {
                        if let Err(e) = u_tx.send(&data).await {
                            error!("session {sid:#010x} upstream send error: {e}");
                            break;
                        }
                    }
                });

                let s_tx = stream;
                let u_rx = up_sock;
                let t2 = tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    loop {
                        match u_rx.recv(&mut buf).await {
                            Ok(n) => {
                                if let Err(e) = s_tx.send(&buf[..n]).await {
                                    error!("session {sid:#010x} tunnel send error: {e}");
                                    break;
                                }
                            }
                            Err(e) => {
                                error!("session {sid:#010x} upstream recv error: {e}");
                                break;
                            }
                        }
                    }
                });

                tokio::select! {
                    _ = t1 => {}
                    _ = t2 => {}
                }
                info!("session {sid:#010x} closed");
            });
        }
    });

    tokio::signal::ctrl_c().await?;
    info!("shutting down");
    Ok(())
}
