//! `tsubasa-client`：本地 UDP 转发客户端，将应用 UDP 流量经 Tsubasa 抗丢包隧道转发至服务端。

use std::net::SocketAddr;
use std::sync::Arc;

use clap::Parser;
use tokio::net::UdpSocket;
use tracing::{error, info, warn};
use tunnel_proto::tsubasa::session::{TsubasaClient, TsubasaConfig};
use tunnel_proto::tsubasa::shaping::{DEFAULT_MTU, ShapeConfig};

#[derive(Parser, Debug)]
#[command(name = "tsubasa-client", about = "Tsubasa UDP tunnel client")]
struct Args {
    /// 本地监听 UDP 地址（例如 127.0.0.1:15301）
    #[arg(long, default_value = "127.0.0.1:15301")]
    listen: SocketAddr,

    /// 服务端地址（例如 1.2.3.4:15300）
    #[arg(long)]
    server: SocketAddr,

    /// 共享密钥（也可通过 TSUBASA_PASSWORD 环境变量传入）
    #[arg(long, env = "TSUBASA_PASSWORD")]
    password: String,

    /// 开启 GF(256) 自适应前向纠错
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    fec: bool,

    /// 开启 HARQ 补发修复
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    harq: bool,

    /// 并发多路径 socket 数量（1..=16）
    #[arg(long, default_value_t = 1)]
    paths: usize,

    /// 开启流混淆（AES-256-CTR + TLS 记录头伪装）
    #[arg(long, default_value_t = false)]
    obfs: bool,

    /// 开启 ML-KEM-768 后量子混合密钥交换
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pq: bool,

    /// 开启接收端乱序重排缓冲
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    reorder: bool,

    /// 开启 Drop-Window & PMTU 自动探测
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    calibrate: bool,

    /// 手动指定丢包窗口（IP 总长区间 LO-HI，例如 340-560）
    #[arg(long)]
    window: Option<String>,

    /// 最大 UDP 载荷 MTU
    #[arg(long, default_value_t = DEFAULT_MTU)]
    mtu: u16,
}

fn parse_window(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once('-')?;
    let lo = a.trim().parse::<u16>().ok()?.saturating_sub(28);
    let hi = b.trim().parse::<u16>().ok()?.saturating_sub(28);
    if lo > 0 && hi >= lo { Some((lo, hi)) } else { None }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let args = Args::parse();

    let mut cfg = TsubasaConfig::from_password(&args.password);
    cfg.fec = args.fec;
    cfg.harq = args.harq;
    cfg.paths = args.paths.clamp(1, 16);
    cfg.obfs = args.obfs;
    cfg.pq = args.pq;
    cfg.reorder = args.reorder;
    cfg.calibrate = args.calibrate;

    let mut shape = ShapeConfig { low: 0, high: 0, largest: args.mtu, outer_overhead: 0 };
    if let Some(w) = &args.window {
        if let Some((lo, hi)) = parse_window(w) {
            shape.low = lo;
            shape.high = hi;
            cfg.calibrate = false;
        } else {
            warn!("invalid -window format '{w}', ignoring");
        }
    }
    cfg.initial_shape = shape;

    let local_sock = Arc::new(UdpSocket::bind(args.listen).await?);
    info!(
        "tsubasa-client listening on {}, connecting to {} (paths={}, fec={}, pq={}, obfs={})",
        args.listen, args.server, cfg.paths, cfg.fec, cfg.pq, cfg.obfs
    );

    let client = Arc::new(TsubasaClient::connect(args.server, cfg).await?);
    info!("connected to server {}", args.server);

    let last_app_peer: Arc<tokio::sync::Mutex<Option<SocketAddr>>> = Arc::new(tokio::sync::Mutex::new(None));

    // 本地 -> 隧道
    let local_rx = local_sock.clone();
    let client_tx = client.clone();
    let peer_w = last_app_peer.clone();
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match local_rx.recv_from(&mut buf).await {
                Ok((n, from)) => {
                    *peer_w.lock().await = Some(from);
                    if let Err(e) = client_tx.send(&buf[..n]).await {
                        error!("tunnel send error: {e}");
                        break;
                    }
                }
                Err(e) => {
                    error!("local udp recv error: {e}");
                    break;
                }
            }
        }
    });

    // 隧道 -> 本地
    let local_tx = local_sock;
    let client_rx = client;
    let peer_r = last_app_peer;
    let down_task = tokio::spawn(async move {
        loop {
            match client_rx.recv().await {
                Ok(data) => {
                    if let Some(target) = *peer_r.lock().await {
                        if let Err(e) = local_tx.send_to(&data, target).await {
                            error!("local udp send error: {e}");
                        }
                    }
                }
                Err(e) => {
                    error!("tunnel recv error: {e}");
                    break;
                }
            }
        }
    });

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("shutting down");
        }
        _ = up_task => {}
        _ = down_task => {}
    }

    Ok(())
}
