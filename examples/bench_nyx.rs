//! Nyx (TLS-Native 零冗余帧) 与 AnyTLS / Shadowsocks 2022 / 明文基线 吞吐量对比压测。
//!
//! 运行方式：
//! `cargo run --release --example bench_nyx`

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tunnel_proto::addr::Target;
use tunnel_proto::anytls::{self, Cmd};
use tunnel_proto::nyx::session::NyxSession;
use tunnel_proto::nyx::{FLAG_FIN, HandshakeConfig, PaddingPolicy, ReplayCache};
use tunnel_proto::ss;

const TOTAL_BYTES: usize = 128 * 1024 * 1024; // 128 MiB
const CHUNK_SIZE: usize = 32 * 1024; // 32 KiB
const DUPLEX_BUF: usize = 512 * 1024;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    println!("=== tunnel-proto 吞吐量对比测试 (128 MiB, 32 KiB/chunk, 单线程 Tokio) ===\n");

    bench_raw_duplex().await;
    bench_nyx("Nyx (TLS-Native + Adaptive Padding) ", PaddingPolicy::default()).await;
    bench_nyx("Nyx (TLS-Native + No Padding)       ", PaddingPolicy::None).await;
    bench_nyx_pool("Nyx (4-Conn Pool + Adaptive)        ", 4).await;
    bench_anytls("AnyTLS v2 (明文帧，未含外层TLS)     ").await;
    bench_ss2022("SS-2022 (2022-blake3-aes-128-gcm)   ").await;
}

async fn bench_raw_duplex() {
    let (mut c, mut s) = duplex(DUPLEX_BUF);
    let payload = vec![0x5Au8; CHUNK_SIZE];
    let chunks = TOTAL_BYTES / CHUNK_SIZE;

    let start = Instant::now();
    let writer = async {
        for _ in 0..chunks {
            c.write_all(&payload).await.unwrap();
        }
        c.shutdown().await.unwrap();
    };
    let reader = async {
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut read_total = 0usize;
        loop {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            read_total += n;
        }
        read_total
    };
    let (_, got) = tokio::join!(writer, reader);
    assert_eq!(got, TOTAL_BYTES);
    print_result("Raw Duplex (明文基线)               ", start.elapsed(), TOTAL_BYTES);
}

async fn bench_nyx(label: &str, padding: PaddingPolicy) {
    let psk = b"nyx-benchmark-psk-2026";
    let exporter = [0x42u8; 32];
    let cfg = HandshakeConfig::default();
    let replay = ReplayCache::new(1);
    let (c_io, s_io) = duplex(DUPLEX_BUF);
    let payload = vec![0x5Au8; CHUNK_SIZE];
    let chunks = TOTAL_BYTES / CHUNK_SIZE;

    let start = Instant::now();
    let (mut client, mut server) = tokio::try_join!(
        NyxSession::connect(c_io, psk, &exporter, &cfg, padding),
        NyxSession::accept(s_io, psk, &exporter, cfg.header_name, &replay, padding),
    )
    .unwrap();

    let writer = async {
        for _ in 0..chunks {
            client.send_data(1, &payload).await.unwrap();
        }
        client.send_fin(1).await.unwrap();
        client.flush().await.unwrap();
    };
    let reader = async {
        let mut got = 0usize;
        loop {
            let f = server.recv().await.unwrap();
            if f.flags == FLAG_FIN {
                break;
            }
            got += f.payload.len();
        }
        got
    };
    let (_, got) = tokio::join!(writer, reader);
    assert_eq!(got, TOTAL_BYTES);
    print_result(label, start.elapsed(), TOTAL_BYTES);
}

async fn bench_nyx_pool(label: &str, conns: usize) {
    let psk = b"nyx-benchmark-psk-2026";
    let exporter = [0x42u8; 32];
    let cfg = HandshakeConfig::default();
    let replay = ReplayCache::new(1);
    let payload = vec![0x5Au8; CHUNK_SIZE];
    let chunks_per_conn = (TOTAL_BYTES / CHUNK_SIZE) / conns;

    let start = Instant::now();
    let mut handles = Vec::with_capacity(conns);
    for id in 0..conns {
        let (c_io, s_io) = duplex(DUPLEX_BUF);
        let payload = payload.clone();
        let (mut client, mut server) = tokio::try_join!(
            NyxSession::connect(c_io, psk, &exporter, &cfg, PaddingPolicy::default()),
            NyxSession::accept(s_io, psk, &exporter, cfg.header_name, &replay, PaddingPolicy::default()),
        )
        .unwrap();
        let h = tokio::spawn(async move {
            let writer = async {
                for _ in 0..chunks_per_conn {
                    client.send_data(id as u32 + 1, &payload).await.unwrap();
                }
                client.send_fin(id as u32 + 1).await.unwrap();
                client.flush().await.unwrap();
            };
            let reader = async {
                let mut got = 0usize;
                loop {
                    let f = server.recv().await.unwrap();
                    if f.flags == FLAG_FIN {
                        break;
                    }
                    got += f.payload.len();
                }
                got
            };
            let (_, got) = tokio::join!(writer, reader);
            got
        });
        handles.push(h);
    }

    let mut total_got = 0usize;
    for h in handles {
        total_got += h.await.unwrap();
    }
    assert_eq!(total_got, chunks_per_conn * conns * CHUNK_SIZE);
    print_result(label, start.elapsed(), total_got);
}

async fn bench_anytls(label: &str) {
    let opts = anytls::server::Options::default();
    let (mut c, s) = duplex(DUPLEX_BUF);
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let _srv = tokio::spawn(async move {
        let (sr, sw) = tokio::io::split(s);
        let _ = anytls::server::serve(
            sr,
            sw,
            &opts,
            |_| {},
            move |stream| {
                let _ = tx.try_send(stream);
            },
        )
        .await;
    });

    let settings = format!("v=2\nclient=bench\npadding-md5={}", anytls::server::Options::default().padding.md5());
    let mut hello = vec![0u8; anytls::HEADER + settings.len()];
    anytls::put_header(&mut hello, Cmd::Settings, 0, settings.len());
    hello[anytls::HEADER..].copy_from_slice(settings.as_bytes());

    let payload = vec![0x5Au8; CHUNK_SIZE];
    let chunks = TOTAL_BYTES / CHUNK_SIZE;
    let mut frame_buf = vec![0u8; anytls::HEADER + CHUNK_SIZE];
    anytls::put_header(&mut frame_buf, Cmd::Push, 1, CHUNK_SIZE);
    frame_buf[anytls::HEADER..].copy_from_slice(&payload);
    let mut syn_buf = [0u8; anytls::HEADER];
    anytls::put_header(&mut syn_buf, Cmd::Syn, 1, 0);
    let mut fin_buf = [0u8; anytls::HEADER];
    anytls::put_header(&mut fin_buf, Cmd::Fin, 1, 0);

    let start = Instant::now();
    c.write_all(&hello).await.unwrap();
    c.write_all(&syn_buf).await.unwrap();

    let writer = async {
        for _ in 0..chunks {
            c.write_all(&frame_buf).await.unwrap();
        }
        c.write_all(&fin_buf).await.unwrap();
        c.flush().await.unwrap();
    };
    let reader = async {
        let mut stream = rx.recv().await.unwrap();
        let mut got = 0usize;
        while let Some(chunk) = stream.chunk().await {
            got += chunk.len();
        }
        got
    };
    let (_, got) = tokio::join!(writer, reader);
    assert_eq!(got, TOTAL_BYTES);
    print_result(label, start.elapsed(), TOTAL_BYTES);
}

async fn bench_ss2022(label: &str) {
    let method = ss::method("2022-blake3-aes-128-gcm").unwrap();
    let srv_b64 = "EREREREREREREREREREREQ==";
    let usr_b64 = "IiIiIiIiIiIiIiIiIiIiIg==";
    let usr_key = ss::key(method, usr_b64).unwrap();
    let srv = ss::Server::new(method, srv_b64, [(usr_key, "bench")]).unwrap();
    let cli = ss::Client::new(method, &format!("{srv_b64}:{usr_b64}")).unwrap();
    let target = Target::domain("example.com", 443).unwrap();

    let (c_io, s_io) = duplex(DUPLEX_BUF);
    let payload = vec![0x5Au8; CHUNK_SIZE];
    let chunks = TOTAL_BYTES / CHUNK_SIZE;

    let start = Instant::now();
    let mut c = cli.connect(c_io, &target);

    let writer = async {
        for _ in 0..chunks {
            c.write_all(&payload).await.unwrap();
        }
        c.shutdown().await.unwrap();
    };
    let reader = async {
        let mut acc = srv.accept(s_io, Duration::from_secs(5)).await.unwrap();
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut got = 0usize;
        loop {
            let n = acc.stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        got
    };
    let (_, got) = tokio::join!(writer, reader);
    assert_eq!(got, TOTAL_BYTES);
    print_result(label, start.elapsed(), TOTAL_BYTES);
}

fn print_result(label: &str, elapsed: Duration, bytes: usize) {
    let secs = elapsed.as_secs_f64();
    let mbps = (bytes as f64 / (1024.0 * 1024.0)) / secs;
    let gbps = (bytes as f64 * 8.0 / 1_000_000_000.0) / secs;
    println!("{label} | {:>7.2} ms | {:>8.1} MiB/s | {:>6.2} Gbps", secs * 1000.0, mbps, gbps);
}
