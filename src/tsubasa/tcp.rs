//! UDP 不通时的退路：同一批加密后的包改从一条 TCP 连接走，套上 TLS 记录头分隔。
//!
//! 在会话看来它只是另一个套接字：发不动时照样丢包，断了就当线路断了，由上层换掉。
//! 服务端在同一个端口号上收 TCP；开头不是这种记录的来客转给伪装网站，没设网站就直接断开。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::AbortHandle;
use tokio::time::timeout;

/// 一个包最长多少，和收包缓冲一致。
const MAX_PACKET: usize = 4096;
/// 排队等着写进 TCP 的包。满了就丢，让速率控制知道线路跟不上，而不是越积越久。
const QUEUE: usize = 256;
/// 服务端同时最多这么多条连接，以及多久没有动静就断开。
const MAX_CONNS: usize = 1024;
const FIRST: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(200);
/// 转给网站的连接最多开多久。
const VISIT: Duration = Duration::from_secs(60);

const HEAD: [u8; 3] = [0x17, 3, 3];

type Got = (Vec<u8>, SocketAddr);

/// 从 `r` 里取下一个包；格式不对返回 `InvalidData`。
async fn read_packet(r: &mut (impl AsyncReadExt + Unpin)) -> io::Result<Vec<u8>> {
    let mut head = [0; 5];
    r.read_exact(&mut head).await?;
    let n = u16::from_be_bytes([head[3], head[4]]) as usize;
    if head[..3] != HEAD || n == 0 || n > MAX_PACKET {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut p = vec![0; n];
    r.read_exact(&mut p).await?;
    Ok(p)
}

/// 把排队的包写出去，攒在一起的一次写完。
async fn write_packets(mut w: impl AsyncWriteExt + Unpin, mut rx: mpsc::Receiver<Vec<u8>>) {
    let (mut batch, mut out) = (Vec::new(), Vec::new());
    while rx.recv_many(&mut batch, 32).await > 0 {
        out.clear();
        for p in batch.drain(..) {
            out.extend_from_slice(&HEAD);
            out.extend_from_slice(&(p.len() as u16).to_be_bytes());
            out.extend_from_slice(&p);
        }
        if w.write_all(&out).await.is_err() {
            return;
        }
    }
}

fn copy(p: &[u8], buf: &mut [u8]) -> usize {
    let n = p.len().min(buf.len());
    buf[..n].copy_from_slice(&p[..n]);
    n
}

/// 客户端的一条连接。
pub(super) struct Dialed {
    local: SocketAddr,
    server: SocketAddr,
    tx: mpsc::Sender<Vec<u8>>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    tasks: [AbortHandle; 2],
}

impl Dialed {
    pub fn new(s: TcpStream, server: SocketAddr) -> io::Result<Self> {
        let _ = s.set_nodelay(true);
        let local = s.local_addr()?;
        let (mut r, w) = s.into_split();
        let (tx, out) = mpsc::channel(QUEUE);
        let (got, rx) = mpsc::channel(QUEUE);
        let reader = tokio::spawn(async move {
            while let Ok(p) = read_packet(&mut r).await {
                if got.send(p).await.is_err() {
                    return;
                }
            }
        });
        let writer = tokio::spawn(write_packets(w, out));
        Ok(Self { local, server, tx, rx: rx.into(), tasks: [reader.abort_handle(), writer.abort_handle()] })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn send(&self, data: &[u8]) -> usize {
        let _ = self.tx.try_send(data.to_vec());
        data.len()
    }

    /// 连接断了就一直等下去：没有回音，上层自会换掉它。
    pub async fn recv(&self, buf: &mut [u8]) -> (usize, SocketAddr) {
        match self.rx.lock().await.recv().await {
            Some(p) => (copy(&p, buf), self.server),
            None => std::future::pending().await,
        }
    }
}

impl Drop for Dialed {
    fn drop(&mut self) {
        self.tasks.iter().for_each(AbortHandle::abort);
    }
}

type Conns = Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>;

/// 服务端一个端口上的所有连接，按对端地址区分。
pub(super) struct Hub {
    local: SocketAddr,
    conns: Conns,
    rx: tokio::sync::Mutex<mpsc::Receiver<Got>>,
    task: AbortHandle,
}

impl Hub {
    pub fn bind(addr: SocketAddr, site: Option<String>) -> io::Result<Self> {
        let s = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::STREAM, None)?;
        // Windows 上这个选项的意思是允许别人抢占端口
        #[cfg(not(windows))]
        s.set_reuse_address(true)?;
        s.set_nonblocking(true)?;
        s.bind(&addr.into())?;
        s.listen(1024)?;
        let listener = TcpListener::from_std(s.into())?;
        let local = listener.local_addr()?;
        let conns = Conns::default();
        let (got, rx) = mpsc::channel(4096);
        let task = tokio::spawn(accept(listener, conns.clone(), got, site)).abort_handle();
        Ok(Self { local, conns, rx: rx.into(), task })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn send(&self, data: &[u8], to: SocketAddr) -> usize {
        if let Some(tx) = self.conns.lock().unwrap_or_else(|e| e.into_inner()).get(&to) {
            let _ = tx.try_send(data.to_vec());
        }
        data.len()
    }

    pub async fn recv(&self, buf: &mut [u8]) -> (usize, SocketAddr) {
        match self.rx.lock().await.recv().await {
            Some((p, from)) => (copy(&p, buf), from),
            None => std::future::pending().await,
        }
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn accept(listener: TcpListener, conns: Conns, got: mpsc::Sender<Got>, site: Option<String>) {
    let room = Arc::new(Semaphore::new(MAX_CONNS));
    // 随监听一起结束
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        let Ok(permit) = room.clone().acquire_owned().await else { return };
        let (s, from) = tokio::select! {
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            Some(_) = tasks.join_next() => continue,
        };
        let (conns, got, site) = (conns.clone(), got.clone(), site.clone());
        tasks.spawn(async move {
            let _permit = permit;
            let _ = serve(s, from, conns, got, site).await;
        });
    }
}

async fn serve(s: TcpStream, from: SocketAddr, conns: Conns, got: mpsc::Sender<Got>, site: Option<String>) -> io::Result<()> {
    let _ = s.set_nodelay(true);
    let mut first = [0; 3];
    // 只看不取，陌生人的数据要原样转走
    let ours = timeout(FIRST, async {
        loop {
            match s.peek(&mut first).await? {
                0 => return io::Result::Ok(false),
                n if first[..n] != HEAD[..n] => return Ok(false),
                3 => return Ok(true),
                _ => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await??;
    if !ours {
        return match site {
            Some(name) => visit(s, &name).await,
            None => Ok(()),
        };
    }
    let (mut r, w) = s.into_split();
    let (tx, out) = mpsc::channel(QUEUE);
    conns.lock().unwrap_or_else(|e| e.into_inner()).insert(from, tx);
    let read = async {
        let mut wait = FIRST;
        while let Ok(Ok(p)) = timeout(wait, read_packet(&mut r)).await {
            wait = IDLE;
            if got.send((p, from)).await.is_err() {
                return;
            }
        }
    };
    tokio::select! {
        _ = read => {}
        _ = write_packets(w, out) => {}
    }
    conns.lock().unwrap_or_else(|e| e.into_inner()).remove(&from);
    Ok(())
}

/// 陌生人看到的是真网站。
async fn visit(mut s: TcpStream, site: &str) -> io::Result<()> {
    let (host, port) = site.rsplit_once(':').and_then(|(h, p)| Some((h, p.parse().ok()?))).unwrap_or((site, 443));
    let mut far = timeout(FIRST, TcpStream::connect((host, port))).await??;
    timeout(VISIT, tokio::io::copy_bidirectional(&mut s, &mut far)).await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use std::time::Instant;

    use super::*;
    use crate::addr::Target;
    use crate::tsubasa::session::{TsubasaClient, TsubasaConfig, TsubasaServer};
    use crate::tsubasa::stream::TsubasaMux;
    use tokio::net::UdpSocket;

    /// 回显服务，返回它的地址。
    async fn echo() -> SocketAddr {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = probe.local_addr().unwrap();
        drop(probe);
        let server = TsubasaServer::bind(vec![at], TsubasaConfig::from_psk([7; 32])).await.unwrap();
        tokio::spawn(async move {
            while let Ok(s) = server.accept().await {
                tokio::spawn(async move {
                    let (_mux, mut streams) = TsubasaMux::from_server(s);
                    while let Some((_, s)) = streams.recv().await {
                        tokio::spawn(async move {
                            let (mut r, mut w) = tokio::io::split(s);
                            let _ = tokio::io::copy(&mut r, &mut w).await;
                        });
                    }
                });
            }
        });
        at
    }

    /// 转发 UDP 到 `to`，可以随时掐断。
    async fn blockable(to: SocketAddr, blocked: Arc<AtomicBool>) -> SocketAddr {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let at = front.local_addr().unwrap();
        tokio::spawn(async move {
            let mut backs: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut buf = vec![0; MAX_PACKET];
            #[allow(clippy::map_entry)] // 中间要等待
            loop {
                let Ok((n, from)) = front.recv_from(&mut buf).await else { continue };
                if blocked.load(Relaxed) {
                    continue;
                }
                if !backs.contains_key(&from) {
                    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    back.connect(to).await.unwrap();
                    backs.insert(from, back.clone());
                    let (front, blocked) = (front.clone(), blocked.clone());
                    tokio::spawn(async move {
                        let mut buf = vec![0; MAX_PACKET];
                        while let Ok(n) = back.recv(&mut buf).await {
                            if !blocked.load(Relaxed) {
                                let _ = front.send_to(&buf[..n], from).await;
                            }
                        }
                    });
                }
                let _ = backs[&from].send(&buf[..n]).await;
            }
        });
        at
    }

    async fn connect(front: SocketAddr, server: SocketAddr, look: bool) -> Arc<TsubasaClient> {
        let mut cfg = TsubasaConfig::from_psk([7; 32]);
        cfg.look = look.then(|| "www.example.com".into());
        let make = || {
            let s = std::net::UdpSocket::bind("127.0.0.1:0")?;
            s.set_nonblocking(true)?;
            UdpSocket::from_std(s)
        };
        Arc::new(TsubasaClient::connect_with_tcp(front, cfg, make, move || TcpStream::connect(server)).await.unwrap())
    }

    /// 一直有数据来回，中途掐断 UDP 再放开：流不断、内容不错，走 TCP 时照样有速度，之后换回 UDP。
    #[tokio::test]
    async fn a_session_moves_to_tcp_and_back_without_losing_a_byte() {
        for look in [false, true] {
            let server = echo().await;
            let blocked = Arc::new(AtomicBool::new(false));
            let client = connect(blockable(server, blocked.clone()).await, server, look).await;
            assert!(!client.over_tcp());
            let mux = TsubasaMux::from_client(client.clone());
            let s = mux.open_stream(&Target::domain("example.com", 80).unwrap()).await.unwrap();
            let (mut r, mut w) = tokio::io::split(s);
            let done = Arc::new(AtomicBool::new(false));
            let stop = done.clone();
            let writer = tokio::spawn(async move {
                let mut i = 0u32;
                while !stop.load(Relaxed) {
                    let chunk: Vec<u8> = (0..4096).flat_map(|k| (i + k).to_le_bytes()).collect();
                    w.write_all(&chunk).await.unwrap();
                    i += 4096;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                w.shutdown().await.unwrap();
                i as u64 * 4
            });
            let got = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let count = got.clone();
            let reader = tokio::spawn(async move {
                let (mut n, mut buf) = (0u32, [0; 4096]);
                while r.read_exact(&mut buf).await.is_ok() {
                    for w in buf.as_chunks::<4>().0 {
                        assert_eq!(u32::from_le_bytes(*w), n);
                        n += 1;
                    }
                    count.fetch_add(4096, Relaxed);
                }
            });
            let until = async |tcp: bool, secs: u64| {
                let at = Instant::now();
                while client.over_tcp() != tcp {
                    assert!(at.elapsed() < Duration::from_secs(secs), "look {look} tcp {tcp}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                eprintln!("look {look}: tcp {tcp} after {:?}", at.elapsed());
            };
            tokio::time::sleep(Duration::from_secs(1)).await;
            client.forget_ports().await;
            blocked.store(true, Relaxed);
            until(true, 8).await;
            let before = got.load(Relaxed);
            tokio::time::sleep(Duration::from_secs(2)).await;
            let moved = got.load(Relaxed) - before;
            assert!(moved > 1 << 20, "only {moved} bytes over tcp");
            blocked.store(false, Relaxed);
            until(false, 12).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            done.store(true, Relaxed);
            let sent = timeout(Duration::from_secs(10), writer).await.unwrap().unwrap();
            timeout(Duration::from_secs(10), reader).await.expect("stalled").unwrap();
            assert_eq!(got.load(Relaxed), sent);
        }
    }

    #[tokio::test]
    async fn connects_over_tcp_when_udp_never_answers() {
        for look in [false, true] {
            let server = echo().await;
            let at = Instant::now();
            let client = connect(blockable(server, Arc::new(AtomicBool::new(true))).await, server, look).await;
            assert!(client.over_tcp() && at.elapsed() < Duration::from_secs(4), "{:?}", at.elapsed());
            let mux = TsubasaMux::from_client(client);
            let mut s = mux.open_stream(&Target::domain("example.com", 80).unwrap()).await.unwrap();
            s.write_all(b"ping").await.unwrap();
            let mut b = [0; 4];
            timeout(Duration::from_secs(3), s.read_exact(&mut b)).await.unwrap().unwrap();
            assert_eq!(&b, b"ping");
        }
    }

    #[tokio::test]
    async fn strangers_are_shown_the_site_or_nothing() {
        let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let name = site.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = site.accept().await {
                let mut b = [0; 5];
                s.read_exact(&mut b).await.unwrap();
                s.write_all(if &b == b"hello" { b"site!" } else { b"wrong" }).await.unwrap();
            }
        });
        for (site, want) in [(Some(name), &b"site!"[..]), (None, b"")] {
            let hub = Hub::bind("127.0.0.1:0".parse().unwrap(), site).unwrap();
            let mut s = TcpStream::connect(hub.local_addr()).await.unwrap();
            s.write_all(b"hello").await.unwrap();
            let mut got = Vec::new();
            let _ = timeout(Duration::from_secs(3), s.read_to_end(&mut got)).await.expect("must end");
            assert_eq!(got, want);
        }
    }
}
