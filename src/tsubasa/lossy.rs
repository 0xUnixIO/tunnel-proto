//! 丢包线路上的速度：虚拟时间里跑一条会延迟、成串丢包、限速的线路，几十组各跑二十秒也只要几秒钟。
//!
//! `cargo test --release lossy::table -- --ignored --nocapture` 打印整张表。

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::net::Socket;
use super::session::{Maker, TsubasaClient, TsubasaConfig, TsubasaServer};
use super::stream::{TsubasaMux, TsubasaStream};
use crate::addr::Target;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, sleep_until, timeout_at};

#[derive(Clone, Copy, Debug)]
pub(super) struct Line {
    /// 往返时延。
    rtt: u64,
    mbps: f64,
    loss: f64,
    /// 平均连着丢几个；1 是各丢各的。
    run: f64,
    /// 瓶颈处最多排多久的队。0 表示限速器：不排队，超出的直接丢，空闲时攒下 50 ms 的额度。
    queue: u64,
}

const CLEAN: Line = Line { rtt: 290, mbps: 20.0, loss: 0.0, run: 1.0, queue: 100 };

/// 固定种子的随机数，每次跑的丢包都一样。
struct Rng(u64);

impl Rng {
    fn f64(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    }
}

type Packets = Arc<(Mutex<VecDeque<(Instant, Vec<u8>)>>, Notify)>;

/// 线路的一头。
pub(super) struct End {
    pub addr: SocketAddr,
    peer: SocketAddr,
    line: Line,
    /// 断了：两个方向都不通。
    cut: Arc<AtomicBool>,
    out: Mutex<Out>,
    to: Packets,
    from: Packets,
}

struct Out {
    rng: Rng,
    bad: bool,
    free: Instant,
    last: Instant,
}

impl End {
    pub fn send(&self, data: &[u8]) -> usize {
        if self.cut.load(Relaxed) {
            return data.len();
        }
        let (l, now) = (self.line, Instant::now());
        let mut o = self.out.lock().unwrap();
        let took = Duration::from_secs_f64((data.len() + 28) as f64 * 8e-6 / l.mbps);
        if l.queue == 0 {
            // free 是额度用完的时刻，最多落后现在 50 ms
            o.free = o.free.max(now - Duration::from_millis(50));
            if o.free + took > now {
                return data.len();
            }
        } else {
            o.free = o.free.max(now);
            if o.free - now > Duration::from_millis(l.queue) {
                return data.len();
            }
        }
        o.free += took;
        // 连着丢的一串不会持续很久：隔了一阵再发，和上一个包丢没丢无关
        if now - o.last > Duration::from_millis(100) {
            o.bad = o.rng.f64() < l.loss;
        }
        o.last = now;
        let r = o.rng.f64();
        o.bad = if o.bad { r >= 1.0 / l.run } else { r < l.loss / (1.0 - l.loss) / l.run };
        if !o.bad {
            self.to.0.lock().unwrap().push_back((o.free.max(now) + Duration::from_millis(l.rtt / 2), data.to_vec()));
            self.to.1.notify_one();
        }
        data.len()
    }

    pub async fn recv(&self, buf: &mut [u8]) -> (usize, SocketAddr) {
        loop {
            let at = self.from.0.lock().unwrap().front().map(|p| p.0);
            match at {
                None => self.from.1.notified().await,
                Some(at) if at > Instant::now() => sleep_until(at).await,
                Some(_) => {
                    let pkt = self.from.0.lock().unwrap().pop_front().unwrap().1;
                    buf[..pkt.len()].copy_from_slice(&pkt);
                    return (pkt.len(), self.peer);
                }
            }
        }
    }
}

fn line(l: Line, seed: u64) -> (End, End) {
    line_from(l, seed, 1000)
}

/// 客户端那头用这个端口的线路。
fn line_from(l: Line, seed: u64, port: u16) -> (End, End) {
    let (a, b): (SocketAddr, SocketAddr) = (SocketAddr::from(([10, 0, 0, 1], port)), SocketAddr::from(([10, 0, 0, 2], 2000)));
    let (up, down) = (Packets::default(), Packets::default());
    let cut = Arc::new(AtomicBool::new(false));
    let out = |seed| Mutex::new(Out { rng: Rng(seed), bad: false, free: Instant::now(), last: Instant::now() });
    (
        End { addr: a, peer: b, line: l, cut: cut.clone(), out: out(seed * 2), to: up.clone(), from: down.clone() },
        End { addr: b, peer: a, line: l, cut, out: out(seed * 2 + 1), to: down, from: up },
    )
}

struct Run {
    connect: Duration,
    /// 连不上而重来的次数。
    failed: u32,
    /// 建连后一次小请求的用时。
    small: Vec<u64>,
    /// 下载每秒的速度，Mbps。
    rate: Vec<f64>,
}

impl Run {
    fn avg(&self, from: usize, to: usize) -> f64 {
        self.rate[from..to].iter().sum::<f64>() / (to - from) as f64
    }
}

/// 发来 `s` 就回一小段，发来别的就一直往回发。
fn serve(far: Vec<End>, cfg: &TsubasaConfig) {
    let server = TsubasaServer::serve(far.into_iter().map(|e| Socket::Line(Arc::new(e))).collect(), cfg.clone(), Vec::new()).unwrap();
    tokio::spawn(async move {
        while let Ok(s) = server.accept().await {
            tokio::spawn(async move {
                let (_mux, mut streams) = TsubasaMux::from_server(s);

                while let Some((_, mut s)) = streams.recv().await {
                    tokio::spawn(async move {
                        let mut b = [0];
                        if s.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        if b == *b"s" {
                            let _ = s.write_all(&[1; 1000]).await;
                        } else {
                            while s.write_all(&[2; 32 << 10]).await.is_ok() {}
                        }
                    });
                }
            });
        }
    });
}

async fn download(s: &mut TsubasaStream, secs: usize) -> Vec<f64> {
    let start = Instant::now();
    let end = start + Duration::from_secs(secs as u64);
    let (mut rate, mut buf) = (vec![0.0; secs], vec![0; 64 << 10]);
    while let Ok(Ok(n)) = timeout_at(end, s.read(&mut buf)).await {
        rate[(start.elapsed().as_secs() as usize).min(secs - 1)] += n as f64 * 8e-6;
        if Instant::now() >= end {
            break;
        }
    }
    rate
}

/// 建连，几次小请求，再下载 `secs` 秒。
async fn trial(cfg: TsubasaConfig, l: Line, seed: u64, secs: usize) -> Run {
    let (near, far) = line(l, seed);
    serve(vec![far], &cfg);
    let start = Instant::now();
    let near = Arc::new(near);
    let mut failed = 0;
    let client = loop {
        match TsubasaClient::connect_over(near.peer, cfg.clone(), Maker::Fixed(vec![Socket::Line(near.clone())]), None).await {
            Ok(c) => break c,
            Err(_) if failed < 20 => failed += 1,
            Err(e) => panic!("{e}"),
        }
    };
    let connect = start.elapsed();
    let mux = TsubasaMux::from_client(Arc::new(client));
    let to = Target::domain("example.com", 80).unwrap();
    let mut small = Vec::new();
    for _ in 0..5 {
        let at = Instant::now();
        let mut s = mux.open_stream(&to).await.unwrap();
        s.write_all(b"s").await.unwrap();
        s.read_to_end(&mut Vec::new()).await.unwrap();
        small.push(at.elapsed().as_millis() as u64);
        sleep(Duration::from_millis(200)).await;
    }
    let mut s = mux.open_stream(&to).await.unwrap();
    s.write_all(b"b").await.unwrap();
    let rate = download(&mut s, secs).await;
    Run { connect, failed, small, rate }
}

/// 每组在自己的线程和虚拟时钟里跑，互不影响。
fn runs(l: Line, n: u64, secs: usize) -> Vec<Run> {
    runs_with(&TsubasaConfig::from_psk([7; 32]), l, n, secs)
}

fn runs_with(cfg: &TsubasaConfig, l: Line, n: u64, secs: usize) -> Vec<Run> {
    std::thread::scope(|s| {
        let all: Vec<_> = (0..n)
            .map(|seed| {
                s.spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap();
                    rt.block_on(trial(cfg.clone(), l, seed + 1, secs))
                })
            })
            .collect();
        all.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

fn sorted(mut v: Vec<f64>) -> Vec<f64> {
    v.sort_by(f64::total_cmp);
    v
}

#[test]
#[ignore = "打印整张表，供调参时对比"]
fn table() {
    let lines = [
        ("无丢包", CLEAN),
        ("1%", Line { loss: 0.01, ..CLEAN }),
        ("7% 成串", Line { loss: 0.07, run: 2.5, ..CLEAN }),
        ("20%", Line { loss: 0.2, ..CLEAN }),
        ("40%", Line { loss: 0.4, ..CLEAN }),
        ("120ms 100M 5%", Line { rtt: 120, mbps: 100.0, loss: 0.05, ..CLEAN }),
        ("40ms 50M 2%", Line { rtt: 40, mbps: 50.0, loss: 0.02, ..CLEAN }),
        ("限速器 20M 2%", Line { loss: 0.02, queue: 0, ..CLEAN }),
        ("深队列 500ms", Line { queue: 500, ..CLEAN }),
    ];
    for (name, l) in lines {
        let wall = std::time::Instant::now();
        let r = runs(l, 8, 16);
        let early = sorted(r.iter().map(|r| r.avg(0, 4)).collect());
        let late = sorted(r.iter().map(|r| r.avg(6, 16)).collect());
        let small = sorted(r.iter().flat_map(|r| r.small.iter().map(|&x| x as f64)).collect());
        let connect = sorted(r.iter().map(|r| r.connect.as_millis() as f64).collect());
        println!(
            "{name:16} 前4秒 {:5.1} | 6-16秒 最低 {:5.1} 中位 {:5.1} | 小请求 中位 {:4} 最慢 {:4} ms | 建连 中位 {:4} 最慢 {:5} ms 失败 {} | 实际用时 {:.1}s",
            early[4],
            late[0],
            late[4],
            small[20],
            small[39],
            connect[4],
            connect[7],
            r.iter().map(|r| r.failed).sum::<u32>(),
            wall.elapsed().as_secs_f64()
        );
    }
}

/// 每一组都要达到，不看平均：偶尔塌一次也算坏。
fn at_least(l: Line, mbps: f64) {
    for (i, r) in runs(l, 16, 16).iter().enumerate() {
        assert!(r.avg(6, 16) >= mbps, "{l:?} 第 {i} 组只有 {:.1} Mbps：{:.1?}", r.avg(6, 16), r.rate);
        assert_eq!(r.failed, 0, "{l:?} 第 {i} 组连不上");
    }
}

/// 以前丢一大批包之后速率会塌到一两兆，很久爬不回来。
#[test]
fn loss_does_not_collapse_the_rate() {
    at_least(CLEAN, 16.0);
    at_least(Line { loss: 0.07, run: 2.5, ..CLEAN }, 11.0);
    at_least(Line { loss: 0.2, ..CLEAN }, 9.0);
}

/// 以前缺口多过一个确认能报的段数，窗口就再也不打开，整条连接停住。
#[test]
fn many_holes_do_not_stall_the_stream() {
    at_least(Line { rtt: 120, mbps: 100.0, loss: 0.05, ..CLEAN }, 60.0);
}

#[test]
fn a_limiter_is_not_overdriven() {
    at_least(Line { loss: 0.02, queue: 0, ..CLEAN }, 12.0);
}

/// 往返比重发握手的间隔长：先到的是第一次握手的应答，要认。
#[test]
fn first_handshake_answer_counts_on_a_long_line() {
    for r in runs(CLEAN, 1, 1) {
        assert!(r.connect < Duration::from_millis(600), "建连用了 {:?}", r.connect);
    }
}

/// 丢得很厉害时以前会永远停住：大包碰巧连丢几次，就被当成线路过不去；最后一批全丢了，就一直占着窗口。
#[test]
fn heavy_loss_never_stops_the_stream() {
    for (i, r) in runs(Line { loss: 0.4, ..CLEAN }, 40, 24).iter().enumerate() {
        assert!(r.avg(6, 24) >= 4.0, "第 {i} 组停住了：{:.1?}", r.rate);
    }
}

/// 同时有几条线路时下载 `secs` 秒，返回每秒的速度。先用 `paths` 条，其余的留着换；第 `cut` 秒断掉第一条。
fn over(lines: &[Line], paths: usize, cut: Option<u64>, seed: u64, secs: usize) -> Vec<f64> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap();
    rt.block_on(async {
        let mut cfg = TsubasaConfig::from_psk([7; 32]);
        cfg.paths = paths;
        let (near, far): (Vec<_>, Vec<_>) = lines.iter().enumerate().map(|(i, &l)| line_from(l, seed * 100 + i as u64, 1000 + i as u16)).unzip();
        serve(far, &cfg);
        let first = near[0].cut.clone();
        near.iter().filter(|e| e.line.mbps == 0.0).for_each(|e| e.cut.store(true, Relaxed));
        let peer = near[0].peer;
        let left = Mutex::new(VecDeque::from(near));
        let make = move || left.lock().unwrap().pop_front().map(|e| Socket::Line(Arc::new(e))).ok_or_else(|| std::io::ErrorKind::NotFound.into());
        let client = TsubasaClient::connect_over(peer, cfg, Maker::Given(Arc::new(make)), None).await.unwrap();
        let mux = TsubasaMux::from_client(Arc::new(client));
        let mut s = mux.open_stream(&Target::domain("example.com", 80).unwrap()).await.unwrap();
        s.write_all(b"b").await.unwrap();
        if let Some(at) = cut {
            tokio::spawn(async move {
                sleep(Duration::from_secs(at)).await;
                first.store(true, Relaxed);
            });
        }
        download(&mut s, secs).await
    })
}

/// 线路突然不通：发了东西没回音要能马上看出来，平时不误报。
#[test]
fn silence_after_sending_is_noticed() {
    (1..=8).for_each(silence);
}

fn silence(seed: u64) {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap();
    rt.block_on(async {
        let cfg = TsubasaConfig::from_psk([7; 32]);
        let (near, far) = line_from(Line { loss: 0.07, run: 2.5, ..CLEAN }, seed, 1000);
        serve(vec![far], &cfg);
        let (cut, peer) = (near.cut.clone(), near.peer);
        let mut near = Some(near);
        let make = Mutex::new(move || near.take().map(|e| Socket::Line(Arc::new(e))).ok_or_else(|| std::io::ErrorKind::NotFound.into()));
        let client = TsubasaClient::connect_over(peer, cfg, Maker::Given(Arc::new(move || (make.lock().unwrap())())), None).await.unwrap();
        let mux = TsubasaMux::from_client(Arc::new(client));
        let to = Target::domain("example.com", 80).unwrap();
        let mut kept = Vec::new();
        for _ in 0..20 {
            kept.push(mux.open_stream(&to).await.unwrap());
            for _ in 0..30 {
                sleep(Duration::from_millis(100)).await;
                assert!(mux.unanswered().is_none_or(|t| t < Duration::from_secs(5)), "{seed} {:?}", mux.unanswered());
            }
        }
        cut.store(true, Relaxed);
        sleep(Duration::from_secs(3)).await;
        kept.push(mux.open_stream(&to).await.unwrap());
        sleep(Duration::from_millis(2100)).await;
        assert!(mux.unanswered().is_some_and(|t| t >= Duration::from_secs(2)), "{:?}", mux.unanswered());
        sleep(Duration::from_secs(10)).await;
        assert!(mux.unanswered().is_some_and(|t| t >= Duration::from_secs(12)), "{:?}", mux.unanswered());
    });
}

fn mean(v: &[f64]) -> f64 {
    v.iter().sum::<f64>() / v.len() as f64
}

#[test]
fn traffic_leaves_a_lossy_path_for_a_clean_one() {
    let bad = Line { loss: 0.15, ..CLEAN };
    for seed in 1..=8 {
        let v = over(&[bad, CLEAN], 2, None, seed, 25);
        assert!(mean(&v[15..]) > 15.0, "{v:.1?}");
    }
}

#[test]
fn equal_paths_are_as_fast_as_one() {
    let l = Line { loss: 0.03, run: 2.5, ..CLEAN };
    for seed in 1..=8 {
        let v = over(&[l; 4], 4, None, seed, 25);
        assert!(mean(&v[8..]) > 12.0, "{v:.1?}");
    }
}

#[test]
fn a_cut_path_is_left_for_another_within_seconds() {
    for seed in 1..=8 {
        let v = over(&[CLEAN; 2], 2, Some(10), seed, 25);
        assert!(v[14..].iter().all(|&x| x > 5.0), "{v:.1?}");
    }
}

#[test]
fn a_cut_line_is_left_for_a_new_socket() {
    for seed in 1..=8 {
        let v = over(&[CLEAN; 2], 1, Some(10), seed, 30);
        assert!(v[17..].iter().all(|&x| x > 5.0), "{v:.1?}");
    }
}

/// 公司网实测：约一半源端口的 UDP 完全不通，换个端口就好。建连和断线重来都不能死守一个。
#[test]
fn dead_ports_are_stepped_over() {
    let dead = Line { mbps: 0.0, ..CLEAN };
    for seed in 1..=8 {
        let v = over(&[dead, dead, CLEAN, dead, dead, dead, CLEAN], 1, None, seed, 6);
        assert!(v[3..].iter().all(|&x| x > 5.0), "{v:.1?}");
        let v = over(&[CLEAN, dead, dead, dead, CLEAN], 1, Some(8), seed, 25);
        assert!(v[14..].iter().all(|&x| x > 5.0), "{v:.1?}");
    }
}

/// 只有 UDP、用到线路八成时，每秒送达的比例。
fn udp_share(l: Line, stripes: bool, seed: u64) -> Vec<f64> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap();
    rt.block_on(async {
        let mut cfg = TsubasaConfig::from_psk([7; 32]);
        cfg.stripes = stripes;
        let (near, far) = line(l, seed);
        let server = TsubasaServer::serve(vec![Socket::Line(Arc::new(far))], cfg.clone(), Vec::new()).unwrap();
        let peer = near.peer;
        let mux =
            TsubasaMux::from_client(Arc::new(TsubasaClient::connect_over(peer, cfg, Maker::Fixed(vec![Socket::Line(Arc::new(near))]), None).await.unwrap()));
        let c = mux.open_udp(&Target::domain("example.com", 443).unwrap()).await.unwrap();
        c.send(b"hi").unwrap();
        let (far, _streams) = TsubasaMux::from_server(server.accept().await.unwrap());
        let (_, s) = far.accept_udp().await.unwrap();
        let per_tick = (l.mbps * 0.8 * 1e6 / 8.0 / 1250.0 / 200.0).round() as usize;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(5));
            loop {
                tick.tick().await;
                for _ in 0..per_tick {
                    s.send(&[7; 1250]).unwrap();
                }
            }
        });
        let (start, mut got) = (Instant::now(), vec![0.0; 6]);
        while let Ok(Some(_)) = timeout_at(start + Duration::from_secs(6), c.recv()).await {
            got[(start.elapsed().as_secs() as usize).min(5)] += 1.0 / (per_tick * 200) as f64;
        }
        drop(far);
        got
    })
}

/// 冗余不能多到把线路挤满。
#[test]
fn steady_udp_gets_through_near_the_line_rate() {
    for seed in 1..=8 {
        let v = udp_share(Line { rtt: 60, loss: 0.01, queue: 100_000, ..CLEAN }, true, seed);
        assert!(v[1..].iter().all(|&x| x > 0.97), "{v:.3?}");
    }
}

/// 装成浏览器时：一个来回建好连接，速度不比平时慢，丢包时也连得上。
#[test]
fn quic_look_connects_in_one_round_trip_and_runs_as_fast() {
    let cfg = TsubasaConfig { look: Some("www.example.com".into()), ..TsubasaConfig::from_psk([7; 32]) };
    for r in runs_with(&cfg, CLEAN, 4, 10) {
        assert!(r.connect < Duration::from_millis(330), "{:?}", r.connect);
        assert!(r.avg(4, 10) > 16.0, "{:?}", r.rate);
    }
    let lossy = runs_with(&cfg, Line { loss: 0.2, run: 2.0, ..CLEAN }, 16, 10);
    assert_eq!(lossy.iter().map(|r| r.failed).sum::<u32>(), 0);
    let mut speed: Vec<f64> = lossy.iter().map(|r| r.avg(4, 10)).collect();
    speed.sort_unstable_by(f64::total_cmp);
    assert!(speed[0] > 6.0, "{speed:?}");
    let mut took: Vec<_> = lossy.iter().map(|r| r.connect.as_millis()).collect();
    took.sort_unstable();
    println!("丢 20%：建连 {took:?} ms，速度 {speed:.1?}");
}
