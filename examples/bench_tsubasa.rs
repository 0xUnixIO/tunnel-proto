//! Tsubasa 协议微基准与端到端 UDP 回环吞吐量测试。
//!
//! 运行方式：
//! `cargo run --release --example bench_tsubasa`

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tunnel_proto::tsubasa::crypto::{CachedAeadKey, pack_counter};
use tunnel_proto::tsubasa::fec::{FecDecoder, FecEncoder};
use tunnel_proto::tsubasa::obfs::{Obfuscator, PrefixStyle};
use tunnel_proto::tsubasa::session::{TsubasaClient, TsubasaConfig, TsubasaServer};

const PACKET_SIZE: usize = 1200;

fn print_perf(label: &str, elapsed: Duration, bytes: usize, packets: usize) {
    let secs = elapsed.as_secs_f64();
    let mib_s = (bytes as f64 / (1024.0 * 1024.0)) / secs;
    let mbps = (bytes as f64 * 8.0 / 1_000_000.0) / secs;
    let kpps = (packets as f64 / 1000.0) / secs;
    println!("{label:<40} | {:>7.1} ms | {:>8.1} MiB/s ({:>7.1} Mbps) | {:>6.1} kpps", secs * 1000.0, mib_s, mbps, kpps);
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    println!("=== Tsubasa 协议性能压测 (1200B/pkt, --release) ===\n");

    bench_crypto_and_obfs();
    bench_fec_gf256();
    println!();
    bench_udp_raw_baseline().await;
    bench_tsubasa_e2e("Tsubasa E2E (No FEC, No Obfs)", false, false).await;
    bench_tsubasa_e2e("Tsubasa E2E (FEC k=16, PQ)", true, false).await;
    bench_tsubasa_e2e("Tsubasa E2E (FEC k=16 + Obfs + PQ)", true, true).await;
}

fn bench_crypto_and_obfs() {
    let key = [0x42u8; 32];
    let aead = CachedAeadKey::new(&key);
    let obfs = Obfuscator::new(&key, PrefixStyle::TlsRecord);
    let payload = vec![0x5Au8; PACKET_SIZE];
    let n = 100_000usize;

    let start = Instant::now();
    let mut last_len = 0;
    for i in 0..n {
        let mut pkt = aead.seal_packet(1, pack_counter(1, 0, i as u64), &payload);
        let (_, _, pt) = aead.open_packet_in_place(&mut pkt).unwrap();
        last_len = pt.len();
    }
    assert_eq!(last_len, PACKET_SIZE);
    print_perf("AEAD Seal+Open (Cached aws-lc-rs)", start.elapsed(), n * PACKET_SIZE, n);

    let pkt = aead.seal_packet(1, pack_counter(1, 0, 1), &payload);
    let start = Instant::now();
    for _ in 0..n {
        let mut w = obfs.wrap(&pkt);
        let u = obfs.unwrap_in_place(&mut w).unwrap();
        last_len = u.len();
    }
    assert_eq!(last_len, pkt.len());
    print_perf("Obfs Wrap+Unwrap (InPlace aws-lc-rs)", start.elapsed(), n * PACKET_SIZE, n);
}

fn bench_fec_gf256() {
    let mut enc = FecEncoder::new(0);
    let mut dec = FecDecoder::new(64);
    let payload = vec![0xABu8; PACKET_SIZE];
    let gens = 2_000usize;
    let k = 16usize;
    let r = 4usize; // 每代 16 个源包 + 4 个修复包，模拟 20% 丢包（丢 3 个）恢复

    let start = Instant::now();
    let mut total_recovered = 0usize;
    for _ in 0..gens {
        for _ in 0..k {
            enc.push_source(payload.clone());
        }
        let (gen_id, k_u16, e_u16, repairs) = enc.flush(r).unwrap();
        for idx in 0..k {
            if idx == 2 || idx == 7 || idx == 13 {
                continue; // 模拟丢 3 个包
            }
            total_recovered += dec.insert_source(gen_id, idx as u16, payload.clone()).len();
        }
        for (seed, coded) in repairs {
            total_recovered += dec.insert_repair(gen_id, k_u16, e_u16, seed, coded).len();
        }
    }
    assert_eq!(total_recovered, gens * k);
    print_perf("GF(256) FEC Encode+Decode (k=16,lose 3)", start.elapsed(), gens * k * PACKET_SIZE, gens * k);
}

async fn bench_udp_raw_baseline() {
    let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a2 = s2.local_addr().unwrap();
    let n = 20_000usize;
    let payload = vec![0x33u8; PACKET_SIZE];

    let rx_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let mut count = 0usize;
        while let Ok(Ok((len, _))) = tokio::time::timeout(Duration::from_millis(200), s2.recv_from(&mut buf)).await {
            if len == PACKET_SIZE {
                count += 1;
            }
            if count == n {
                break;
            }
        }
        count
    });

    let start = Instant::now();
    for _ in 0..n {
        s1.send_to(&payload, a2).await.unwrap();
    }
    let got = rx_task.await.unwrap();
    print_perf(&format!("Raw UDP Loopback ({got}/{n} pkts)"), start.elapsed(), got * PACKET_SIZE, got);
}

async fn bench_tsubasa_e2e(label: &str, fec: bool, obfs: bool) {
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let srv_addr: SocketAddr = probe.local_addr().unwrap();
    drop(probe);

    let mut cfg = TsubasaConfig::from_password("bench-secret-password");
    cfg.fec = fec;
    cfg.harq = fec;
    cfg.fec_gen = 16;
    cfg.fec_min = if fec { 1 } else { 0 };
    cfg.obfs = obfs;
    cfg.pq = true;
    cfg.calibrate = false;
    cfg.reorder = false;

    let server = TsubasaServer::bind(vec![srv_addr], cfg.clone()).await.unwrap();
    let n = 20_000usize;

    let rx_task = tokio::spawn(async move {
        let stream = server.accept().await.unwrap();
        let mut got = 0usize;
        while let Ok(Some(pkt)) = tokio::time::timeout(Duration::from_millis(300), stream.recv()).await {
            if pkt.len() == PACKET_SIZE {
                got += 1;
            }
            if got == n {
                break;
            }
        }
        got
    });

    let client = TsubasaClient::connect(srv_addr, cfg).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await; // 等待 ML-KEM-768 完成

    let payload = vec![0x77u8; PACKET_SIZE];
    let start = Instant::now();
    for _ in 0..n {
        client.send(&payload).await.unwrap();
    }
    let got = rx_task.await.unwrap();
    print_perf(&format!("{label} ({got}/{n})"), start.elapsed(), got * PACKET_SIZE, got);
}
