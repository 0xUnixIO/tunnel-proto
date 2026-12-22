//! 可靠流层的端到端测试：经一条会延迟、丢包、限速的模拟线路收发，逐字节核对。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::RngExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{sleep, sleep_until, timeout};
use tunnel_proto::addr::Target;
use tunnel_proto::tsubasa::session::{TsubasaClient, TsubasaConfig, TsubasaServer};
use tunnel_proto::tsubasa::stream::{TsubasaMux, TsubasaStream, TsubasaUdp};

const T: Duration = Duration::from_secs(40);

#[derive(Clone, Copy)]
struct Line {
    /// 单向延迟。
    delay: Duration,
    loss: f64,
    /// 瓶颈速率，字节每秒；排队超过 100 ms 的包丢掉。
    rate: f64,
}

const FAST: Line = Line { delay: Duration::ZERO, loss: 0.0, rate: f64::INFINITY };

#[derive(Default)]
struct Traffic {
    up: AtomicU64,
    down: AtomicU64,
}

/// 架在客户端和 `server` 之间的线路，返回客户端该连的地址。
async fn line(server: SocketAddr, l: Line) -> (SocketAddr, Arc<Traffic>) {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = front.local_addr().unwrap();
    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
    let traffic = Arc::new(Traffic::default());
    for up in [true, false] {
        let (from, to) = if up { (front.clone(), back.clone()) } else { (back.clone(), front.clone()) };
        let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        let (seen, count) = (client.clone(), traffic.clone());
        tokio::spawn(async move {
            let mut buf = vec![0; 4096];
            let mut free = Instant::now();
            while let Ok((n, peer)) = from.recv_from(&mut buf).await {
                if up {
                    *seen.lock().unwrap() = Some(peer);
                }
                (if up { &count.up } else { &count.down }).fetch_add(n as u64, Relaxed);
                let now = Instant::now();
                free = free.max(now);
                if free - now > Duration::from_millis(100) || rand::rng().random::<f64>() < l.loss {
                    continue;
                }
                free += Duration::from_secs_f64(n as f64 / l.rate);
                let _ = tx.send((free + l.delay, buf[..n].to_vec()));
            }
        });
        let client = client.clone();
        tokio::spawn(async move {
            while let Some((at, pkt)) = rx.recv().await {
                if at > Instant::now() {
                    sleep_until(at.into()).await;
                }
                let dst = if up { Some(server) } else { *client.lock().unwrap() };
                if let Some(dst) = dst {
                    let _ = to.send_to(&pkt, dst).await;
                }
            }
        });
    }
    (addr, traffic)
}

struct Pair {
    client: TsubasaMux,
    server: TsubasaMux,
    accept: mpsc::Receiver<(Target, TsubasaStream)>,
    traffic: Arc<Traffic>,
    _listener: TsubasaServer,
}

async fn pair(l: Line) -> Pair {
    let mut cfg = TsubasaConfig::from_psk([7; 32]);
    cfg.calibrate = false;
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let listener = TsubasaServer::bind(vec![addr], cfg.clone()).await.unwrap();
    let (via, traffic) = line(addr, l).await;
    let client = TsubasaClient::connect(via, cfg).await.unwrap();
    // 握手应答丢了客户端会重新握手，服务端留下作废的会话；客户端用的是最后一个
    let mut session = listener.accept().await.unwrap();
    while let Ok(Ok(newer)) = timeout(Duration::ZERO, listener.accept()).await {
        session = newer;
    }
    let (server, accept) = TsubasaMux::from_server(session);
    Pair { client: TsubasaMux::from_client(Arc::new(client)), server, accept, traffic, _listener: listener }
}

impl Pair {
    async fn open(&mut self) -> (TsubasaStream, TsubasaStream) {
        let c = self.client.open_stream(&Target::domain("example.com", 443).unwrap()).await.unwrap();
        let (_, s) = timeout(T, self.accept.recv()).await.expect("等新流超时").unwrap();
        (c, s)
    }
}

fn byte(i: usize) -> u8 {
    (i.wrapping_mul(2_654_435_761) >> 13) as u8
}

async fn send_all(s: &mut TsubasaStream, total: usize) {
    let mut at = 0;
    while at < total {
        let n = (total - at).min(16 << 10);
        let b: Vec<u8> = (at..at + n).map(byte).collect();
        // 每 20 ms 重新轮询一次写入，和真实转发里被另一个方向唤醒一样：没写进去的数据不能算写过
        let mut w = std::pin::pin!(s.write_all(&b));
        loop {
            tokio::select! {
                r = &mut w => { r.unwrap(); break }
                _ = sleep(Duration::from_millis(20)) => {}
            }
        }
        at += n;
    }
    s.shutdown().await.unwrap();
}

async fn check_all(s: &mut TsubasaStream, total: usize) {
    let mut at = 0;
    let mut buf = vec![0; 64 << 10];
    loop {
        let n = timeout(T, s.read(&mut buf)).await.unwrap_or_else(|_| panic!("卡在 {at}/{total}")).unwrap();
        if n == 0 {
            break;
        }
        for (i, &b) in buf[..n].iter().enumerate() {
            assert_eq!(b, byte(at + i), "第 {} 字节不对", at + i);
        }
        at += n;
    }
    assert_eq!(at, total, "长度不对");
}

/// 双向各传 `total` 字节。
async fn both_ways(l: Line, total: usize) -> (Duration, Pair) {
    let mut p = pair(l).await;
    let (mut c, mut s) = p.open().await;
    let start = Instant::now();
    let up = async {
        let (a, b) = (send_all(&mut c, total), check_all(&mut s, total));
        tokio::join!(a, b);
    };
    timeout(T, up).await.unwrap();
    timeout(T, async { tokio::join!(send_all(&mut s, total), check_all(&mut c, total)) }).await.unwrap();
    (start.elapsed(), p)
}

#[tokio::test]
async fn bulk_transfer_is_intact_when_the_writer_outruns_the_line() {
    both_ways(FAST, 8 << 20).await;
}

#[tokio::test]
async fn long_delay_and_loss() {
    let (took, p) = both_ways(Line { delay: Duration::from_millis(50), loss: 0.05, rate: f64::INFINITY }, 4 << 20).await;
    let wire = p.traffic.down.load(Relaxed) as f64 / (4 << 20) as f64;
    println!("用时 {took:?}，下行线上流量是数据的 {wire:.2} 倍，{:?}", p.server.stats());
    assert!(wire < 2.5, "重复发得太多: {wire:.2} 倍");
}

#[tokio::test]
async fn narrow_line_is_filled_but_not_flooded() {
    // 20 Mbps、80 ms 往返
    let (took, p) = both_ways(Line { delay: Duration::from_millis(40), loss: 0.0, rate: 2.5e6 }, 6 << 20).await;
    let mbps = (12 << 20) as f64 * 8e-6 / took.as_secs_f64();
    let wire = p.traffic.down.load(Relaxed) as f64 / (6 << 20) as f64;
    println!("平均 {mbps:.1} Mbps，下行线上流量是数据的 {wire:.2} 倍，{:?}", p.server.stats());
    assert!(mbps > 10.0, "只跑到 {mbps:.1} Mbps");
    assert!(wire < 1.8, "重复发得太多: {wire:.2} 倍");
}

#[tokio::test]
async fn slow_reader_holds_the_writer_and_other_streams_go_on() {
    let mut p = pair(FAST).await;
    let (mut c1, mut s1) = p.open().await;
    let written = Arc::new(AtomicU64::new(0));
    let w = written.clone();
    let writer = tokio::spawn(async move {
        for i in 0..64 {
            let b: Vec<u8> = (i << 20..(i + 1) << 20).map(byte).collect();
            s1.write_all(&b).await.unwrap();
            w.fetch_add(1 << 20, Relaxed);
        }
        s1.shutdown().await.unwrap();
        s1
    });
    sleep(Duration::from_secs(2)).await;
    let held = written.load(Relaxed);
    assert!(held < 16 << 20, "没人读却写进去 {held} 字节");
    // 被堵住的流不影响别的流
    let (mut c2, mut s2) = p.open().await;
    tokio::join!(send_all(&mut s2, 1 << 20), check_all(&mut c2, 1 << 20));
    // 恢复读取后全部送达
    check_all(&mut c1, 64 << 20).await;
    writer.await.unwrap();
}

#[tokio::test]
async fn finished_streams_go_quiet_and_are_forgotten() {
    let mut p = pair(Line { delay: Duration::from_millis(5), loss: 0.02, rate: f64::INFINITY }).await;
    for _ in 0..50 {
        let (mut c, mut s) = p.open().await;
        c.write_all(b"ping").await.unwrap();
        c.shutdown().await.unwrap();
        let mut b = Vec::new();
        timeout(T, s.read_to_end(&mut b)).await.unwrap().unwrap();
        assert_eq!(b, b"ping");
        s.write_all(b"pong").await.unwrap();
        // 写完直接放掉，数据和结束标记仍要送到
        drop(s);
        b.clear();
        timeout(T, c.read_to_end(&mut b)).await.unwrap().unwrap();
        assert_eq!(b, b"pong");
    }
    sleep(Duration::from_secs(1)).await;
    assert_eq!((p.client.stats().streams, p.server.stats().streams), (0, 0));
    let sent = (p.client.stats().sent, p.server.stats().sent);
    sleep(Duration::from_secs(1)).await;
    assert_eq!((p.client.stats().sent, p.server.stats().sent), sent, "流都关了还在发");
}

#[tokio::test]
async fn abandoned_download_stops_the_sender() {
    let mut p = pair(FAST).await;
    let (mut c, mut s) = p.open().await;
    let writer = tokio::spawn(async move {
        let b = vec![1; 64 << 10];
        loop {
            if let Err(e) = s.write_all(&b).await {
                return e;
            }
        }
    });
    let mut b = [0; 1000];
    c.read_exact(&mut b).await.unwrap();
    drop(c);
    let e = timeout(Duration::from_secs(5), writer).await.expect("对端不读了，写入方应当出错").unwrap();
    assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn dropping_the_mux_fails_open_streams() {
    let mut p = pair(FAST).await;
    let (mut c, _s) = p.open().await;
    let mux = p.client.clone();
    drop(p);
    drop(mux);
    assert!(timeout(Duration::from_secs(5), c.read(&mut [0; 8])).await.expect("读应当立刻出错").is_err());
}

#[tokio::test]
async fn read_to_end_waits_for_the_rest() {
    let mut p = pair(Line { delay: Duration::from_millis(10), loss: 0.0, rate: f64::INFINITY }).await;
    let (mut c, mut s) = p.open().await;
    let mut got = Vec::new();
    timeout(T, async { tokio::join!(send_all(&mut c, 1 << 20), s.read_to_end(&mut got)).1.unwrap() }).await.unwrap();
    assert_eq!(got.len(), 1 << 20);
}

async fn open_udp(p: &Pair, to: &Target) -> (TsubasaUdp, TsubasaUdp) {
    let c = p.client.open_udp(to).await.unwrap();
    let (got, s) = timeout(T, p.server.accept_udp()).await.expect("等 UDP 流超时").unwrap();
    assert_eq!(&got, to);
    (c, s)
}

#[tokio::test]
async fn udp_streams_carry_datagrams() {
    let p = pair(FAST).await;
    let v6 = Target::from("[2001:db8::1]:53".parse::<SocketAddr>().unwrap());
    let (a, sa) = open_udp(&p, &Target::domain("example.com", 443).unwrap()).await;
    let (b, sb) = open_udp(&p, &v6).await;
    // 含空包、超过一个外层包的大包
    for (i, len) in [0usize, 1, 1200, 1400, 4000, 60000].into_iter().enumerate() {
        a.send(&vec![i as u8; len]).unwrap();
        assert_eq!(timeout(T, sa.recv()).await.unwrap().unwrap(), vec![i as u8; len]);
    }
    assert!(a.send(&vec![0; 65001]).is_err());
    b.send(b"other").unwrap();
    assert_eq!(&timeout(T, sb.recv()).await.unwrap().unwrap()[..], b"other");
    sb.send(b"reply").unwrap();
    assert_eq!(&timeout(T, b.recv()).await.unwrap().unwrap()[..], b"reply");

    // 任何一头放掉，另一头随即知道；两头都放掉后不留状态
    drop(a);
    assert!(timeout(T, sa.recv()).await.unwrap().is_none());
    drop((sa, sb));
    assert!(timeout(T, b.recv()).await.unwrap().is_none());
    drop(b);
    sleep(Duration::from_millis(300)).await;
    assert_eq!((p.client.stats().streams, p.server.stats().streams), (0, 0));
}

/// DNS 查询就是这样：刚打开就发，只发一个。
#[tokio::test]
async fn datagram_sent_right_after_open_arrives() {
    let p = pair(FAST).await;
    for i in 0..50u8 {
        let c = p.client.open_udp(&Target::domain("dns.example", 53).unwrap()).await.unwrap();
        c.send(&[i]).unwrap();
        let (_, s) = timeout(T, p.server.accept_udp()).await.unwrap().unwrap();
        assert_eq!(timeout(Duration::from_secs(2), s.recv()).await.expect("第一个包丢了").unwrap()[..], [i]);
    }
}

/// 不处理 UDP 的服务端（老版本也一样）把 `udp:` 流关掉，客户端要立刻知道，而不是一直没有回音。
#[tokio::test]
async fn refused_udp_stream_ends_at_once() {
    let p = pair(FAST).await;
    let (c, s) = open_udp(&p, &Target::domain("example.com", 53).unwrap()).await;
    c.send(b"query").unwrap();
    drop(s);
    assert!(timeout(Duration::from_secs(2), c.recv()).await.expect("应当立刻结束").is_none());
}

/// 只有 UDP 时，发送量也要跟得上线路、又不把它塞满。
#[tokio::test]
async fn udp_alone_fills_the_line() {
    // 20 Mbps、60 ms 往返；应用以约 16 Mbps 发
    let p = pair(Line { delay: Duration::from_millis(30), loss: 0.01, rate: 2.5e6 }).await;
    let (c, s) = open_udp(&p, &Target::domain("example.com", 443).unwrap()).await;
    let send = async {
        let mut tick = tokio::time::interval(Duration::from_millis(5));
        for _ in 0..1000 {
            tick.tick().await;
            for _ in 0..8 {
                s.send(&[7; 1250]).unwrap();
            }
        }
        sleep(Duration::from_millis(300)).await;
    };
    let mut got = 0;
    let recv = async {
        while c.recv().await.is_some() {
            got += 1;
        }
    };
    tokio::select! { _ = send => {}, _ = recv => {} }
    println!("16 Mbps 的 UDP 送达 {:.1}%，{:?}", got as f64 / 80.0, p.server.stats());
    assert!(got > 7200, "只送达 {got}/8000");
}

#[tokio::test]
async fn udp_is_not_held_up_by_loss_or_by_a_busy_stream() {
    // 单向 30 ms、3% 丢包；同一会话里有一条流在全速下载
    let mut p = pair(Line { delay: Duration::from_millis(30), loss: 0.03, rate: 2.5e6 }).await;
    let (mut c, mut s) = p.open().await;
    let bulk = tokio::spawn(async move {
        let b = vec![0; 64 << 10];
        while s.write_all(&b).await.is_ok() {}
    });
    let sink = tokio::spawn(async move {
        let mut b = vec![0; 64 << 10];
        let mut n = 0u64;
        let end = tokio::time::Instant::now() + Duration::from_secs(5);
        while let Ok(Ok(k)) = tokio::time::timeout_at(end, c.read(&mut b)).await {
            n += k as u64;
        }
        n
    });
    let (u, su) = open_udp(&p, &Target::domain("example.com", 443).unwrap()).await;
    let start = Instant::now();
    let echo = async {
        while let Some(d) = su.recv().await {
            su.send(&d).unwrap();
        }
    };
    let ping = async {
        // 像语音通话那样每 20 ms 一个包
        for i in 0..200u32 {
            let mut d = vec![0; 160];
            d[..4].copy_from_slice(&i.to_be_bytes());
            d[4..12].copy_from_slice(&(start.elapsed().as_micros() as u64).to_be_bytes());
            u.send(&d).unwrap();
            sleep(Duration::from_millis(20)).await;
        }
        sleep(Duration::from_millis(500)).await;
    };
    let mut rtts = Vec::new();
    let collect = async {
        while let Some(d) = u.recv().await {
            let at = u64::from_be_bytes(d[4..12].try_into().unwrap());
            rtts.push(start.elapsed().as_micros() as u64 - at);
        }
    };
    tokio::select! { _ = ping => {}, _ = echo => {}, _ = collect => {} }
    rtts.sort_unstable();
    let (n, p50, p95) = (rtts.len(), rtts[rtts.len() / 2] / 1000, rtts[rtts.len() * 95 / 100] / 1000);
    let mbps = sink.await.unwrap() as f64 * 8e-6 / 5.0;
    bulk.abort();
    println!("UDP 收到 {n}/200，往返中位 {p50} ms、95% {p95} ms；同时下载 {mbps:.1} Mbps");
    assert!(n >= 170, "只收到 {n}/200");
    assert!(p95 < 300, "95% 往返 {p95} ms");
    assert!(mbps > 3.0, "下载只有 {mbps:.1} Mbps");
}
