//! 服务端的门口：从 QUIC 样子的来包里认出自己的客户端，其余的原样转给一个真网站，再把网站的回话原样转回去。
//! 来探测的人于是和那个网站握手，看到的是它的证书。

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use super::net::Sockets;
use super::quic::{Hello, Incoming, LongHeader, Reply};

/// 只来了半个 ClientHello 时等这么久，还不齐就先转给网站，免得没人应声。
const HALF_WAIT: Duration = Duration::from_millis(100);
/// 每隔这么久调用一次 [`Door::tick`]。
pub(super) const TICK: Duration = Duration::from_millis(50);
const HELD_FOR: Duration = Duration::from_secs(10);
/// 应答过的客户端记这么久，它没收到会再问。
const ANSWERED_FOR: Duration = Duration::from_secs(30);
/// 两次应答至少隔这么久。
const AGAIN_AFTER: Duration = Duration::from_millis(100);
/// 这么久没听到客户端收到应答，就主动补发。
const ANSWER_AGAIN: Duration = Duration::from_millis(300);
const RELAY_IDLE: Duration = Duration::from_secs(60);
const MAX_HELD: usize = 256;
const MAX_RELAYS: usize = 512;
/// 转接合计的流量，字节每秒，和能攒下的额度。免得被人当成去那个网站的免费代理。
const RELAY_RATE: f64 = 2e6;
const RELAY_BURST: f64 = 16e6;

/// 网站的地址，每隔一阵重新解析。
#[derive(Clone, Default)]
pub(super) struct Site(Arc<RwLock<Option<SocketAddr>>>);

impl Site {
    fn get(&self) -> Option<SocketAddr> {
        *self.0.read().unwrap_or_else(|e| e.into_inner())
    }

    /// 一直解析 `host:port`，直到任务被停掉。
    pub async fn follow(self, name: String) {
        loop {
            let found = match tokio::net::lookup_host(&name).await {
                Ok(all) => {
                    let all: Vec<_> = all.collect();
                    all.iter().find(|a| a.is_ipv4()).or(all.first()).copied()
                }
                Err(_) => None,
            };
            if found.is_some() {
                *self.0.write().unwrap_or_else(|e| e.into_inner()) = found;
            }
            tokio::time::sleep(Duration::from_secs(if found.is_some() { 600 } else { 5 })).await;
        }
    }
}

/// 所有转接共用的流量额度。
pub(super) struct Budget(Mutex<(f64, Instant)>);

impl Budget {
    pub fn new() -> Self {
        Self(Mutex::new((RELAY_BURST, Instant::now())))
    }

    fn take(&self, n: usize) -> bool {
        let (left, at) = &mut *self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        *left = (*left + (now - *at).as_secs_f64() * RELAY_RATE).min(RELAY_BURST);
        *at = now;
        let ok = *left >= n as f64;
        if ok {
            *left -= n as f64;
        }
        ok
    }
}

/// 一个陌生人和网站之间的来往。
///
/// 网站自己会守住“对没验证过的地址，回的不超过来的三倍”。只有带令牌的例外：令牌是网站发给本机地址的，
/// 谁都能拿来冒充别人的地址。这种由这里守，直到对方用上网站新给的连接编号，说明它真的收到了回话。
#[derive(Default)]
struct Flow {
    limited: AtomicBool,
    from_them: AtomicU64,
    to_them: AtomicU64,
    /// 对方用过的连接编号，和网站给的。
    ids: Mutex<(Ids, Ids)>,
}

impl Flow {
    fn inbound(&self, d: &[u8]) {
        self.from_them.fetch_add(d.len() as u64, Relaxed);
        let long = LongHeader::parse(d);
        if long.as_ref().is_some_and(|h| h.token) && self.to_them.load(Relaxed) == 0 {
            self.limited.store(true, Relaxed);
        }
        if !self.limited.load(Relaxed) {
            return;
        }
        let (used, given) = &mut *self.ids.lock().unwrap_or_else(|e| e.into_inner());
        let known = match &long {
            Some(h) => given.contains(h.dcid),
            None => given.iter().any(|id| d[1..].starts_with(id)),
        };
        if known {
            self.limited.store(false, Relaxed);
        } else if let Some(h) = long
            && used.len() < 16
        {
            used.insert(h.dcid.to_vec());
        }
    }

    /// 网站的回话能不能给对方。
    fn outbound(&self, d: &[u8]) -> bool {
        if self.limited.load(Relaxed) {
            if self.to_them.load(Relaxed) + d.len() as u64 > 3 * self.from_them.load(Relaxed) {
                return false;
            }
            if let Some(h) = LongHeader::parse(d) {
                let (used, given) = &mut *self.ids.lock().unwrap_or_else(|e| e.into_inner());
                if h.scid.len() >= 8 && !used.contains(h.scid) && given.len() < 16 {
                    given.insert(h.scid.to_vec());
                }
            }
        }
        self.to_them.fetch_add(d.len() as u64, Relaxed);
        true
    }
}

type Ids = HashSet<Vec<u8>>;

struct Relay {
    /// 发送直接用系统套接字：tokio 的刚建好时还不知道能不能写，`try_send` 会白白丢掉头几个包。
    socket: std::net::UdpSocket,
    flow: Arc<Flow>,
    last: Instant,
    /// 已经认定不是自己人的那次连接。
    dcid: Option<Vec<u8>>,
    task: AbortHandle,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// 攒了一半的 ClientHello。
struct Held {
    at: Instant,
    incoming: Incoming,
    raw: Vec<Vec<u8>>,
    /// 等不及，已经转给网站了；来齐了仍可能是自己人。
    passed: bool,
}

struct Answer {
    from: SocketAddr,
    at: Instant,
    sent: Instant,
    /// 客户端收到了，或者已经主动补发过一次。
    heard: bool,
    reply: Reply,
}

/// 一个监听端口的门口。
pub(super) struct Door {
    site: Site,
    budget: Arc<Budget>,
    sockets: Arc<Sockets>,
    idx: usize,
    held: HashMap<SocketAddr, Held>,
    answered: Vec<Answer>,
    relays: HashMap<SocketAddr, Relay>,
}

/// 长包头的来包怎么办。
pub(super) enum Visit {
    /// 可能是自己人，去认证。不是就调用 [`Door::stranger`]，是就调用 [`Door::welcome`]。
    Hello(Box<Hello>),
    /// 已经应答过，再发一遍这些。
    Again(Vec<Vec<u8>>),
    Handled,
}

impl Door {
    pub fn new(site: Site, budget: Arc<Budget>, sockets: Arc<Sockets>, idx: usize) -> Self {
        Self { site, budget, sockets, idx, held: HashMap::new(), answered: Vec::new(), relays: HashMap::new() }
    }

    pub fn on_long(&mut self, from: SocketAddr, d: &[u8]) -> Visit {
        let Some(h) = LongHeader::parse(d) else {
            self.forward(from, d);
            return Visit::Handled;
        };
        // 自己的客户端收到应答后发的结束语
        let now = Instant::now();
        for a in self.answered.iter_mut().filter(|a| a.from == from) {
            if a.reply.scid == h.dcid {
                a.heard = true;
                return Visit::Handled;
            }
            // 它没收到应答，又问了。一轮有两个包，只答一次
            if a.reply.dcid == h.dcid {
                if now - a.sent < AGAIN_AFTER {
                    return Visit::Handled;
                }
                let mut same = Incoming::new(h.dcid);
                if same.add(d).is_err() {
                    return Visit::Handled;
                }
                (a.sent, a.heard) = (now, true);
                return Visit::Again(a.reply.flight(same.seen));
            }
        }
        let decided = self.relays.get(&from).is_some_and(|r| r.dcid.as_deref() == Some(h.dcid));
        if !h.is_initial() || decided {
            self.forward(from, d);
            return Visit::Handled;
        }
        if self.held.get(&from).is_some_and(|b| b.incoming.dcid != h.dcid) {
            self.stranger(from);
        }
        if !self.held.contains_key(&from) && self.held.len() >= MAX_HELD {
            self.forward(from, d);
            return Visit::Handled;
        }
        let held = self.held.entry(from).or_insert_with(|| Held { at: Instant::now(), incoming: Incoming::new(h.dcid), raw: Vec::new(), passed: false });
        let got = held.incoming.add(d);
        held.raw.push(d.to_vec());
        match got {
            Ok(Some(hello)) => Visit::Hello(Box::new(hello)),
            Ok(None) if held.raw.len() < 16 => {
                if held.passed {
                    self.pass(from);
                }
                Visit::Handled
            }
            _ => {
                self.stranger(from);
                Visit::Handled
            }
        }
    }

    /// 认证过了：握手用的连接编号，和客户端包的最大编号。
    pub fn admitted(&mut self, from: SocketAddr) -> Option<(Vec<u8>, u32)> {
        self.relays.remove(&from);
        self.held.remove(&from).map(|h| (h.incoming.dcid, h.incoming.seen))
    }

    /// 记下给它的应答，它没收到会再问。
    pub fn welcome(&mut self, from: SocketAddr, reply: Reply) {
        let now = Instant::now();
        self.answered.push(Answer { from, at: now, sent: now, heard: false, reply });
    }

    /// 不是自己人：攒着的都转给网站，这次连接以后也直接转。
    pub fn stranger(&mut self, from: SocketAddr) {
        self.pass(from);
        if let Some(h) = self.held.remove(&from)
            && let Some(r) = self.relays.get_mut(&from)
        {
            r.dcid = Some(h.incoming.dcid);
        }
    }

    /// 不是长包头、也不属于哪个会话的：在和网站说话的就转过去。
    pub fn on_other(&mut self, from: SocketAddr, d: &[u8]) {
        if self.relays.contains_key(&from) {
            self.forward(from, d);
        }
    }

    /// 定时的事。返回要补发的应答：还没听到客户端收到，就主动再发一次，只一次，免得发得比来的多太多。
    pub fn tick(&mut self) -> Vec<(SocketAddr, Vec<Vec<u8>>)> {
        let now = Instant::now();
        let waiting: Vec<_> = self.held.iter().filter(|(_, h)| !h.passed && now - h.at >= HALF_WAIT).map(|(a, _)| *a).collect();
        for from in waiting {
            self.pass(from);
        }
        self.held.retain(|_, h| now - h.at < HELD_FOR);
        self.answered.retain(|a| now - a.at < ANSWERED_FOR);
        self.relays.retain(|_, r| now - r.last < RELAY_IDLE);
        let quiet = self.answered.iter_mut().filter(|a| !a.heard && now - a.sent >= ANSWER_AGAIN);
        quiet
            .map(|a| {
                (a.sent, a.heard) = (now, true);
                (a.from, a.reply.flight(2))
            })
            .collect()
    }

    fn pass(&mut self, from: SocketAddr) {
        let Some(h) = self.held.get_mut(&from) else { return };
        h.passed = true;
        for d in std::mem::take(&mut h.raw) {
            self.forward(from, &d);
        }
    }

    fn forward(&mut self, from: SocketAddr, d: &[u8]) {
        let Some(site) = self.site.get() else { return };
        if !self.relays.contains_key(&from) {
            if self.relays.len() >= MAX_RELAYS {
                return;
            }
            let Ok(r) = self.open(from, site) else { return };
            self.relays.insert(from, r);
        }
        let r = self.relays.get_mut(&from).expect("just opened");
        r.last = Instant::now();
        r.flow.inbound(d);
        if self.budget.take(d.len()) {
            let _ = r.socket.send(d);
        }
    }

    fn open(&self, from: SocketAddr, site: SocketAddr) -> io::Result<Relay> {
        let any: SocketAddr = if site.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
        let s = std::net::UdpSocket::bind(any)?;
        s.set_nonblocking(true)?;
        s.connect(site)?;
        let socket = s.try_clone()?;
        let rx = UdpSocket::from_std(s)?;
        let flow = Arc::new(Flow::default());
        let (f, back, idx, budget) = (flow.clone(), self.sockets.clone(), self.idx, self.budget.clone());
        let task = tokio::spawn(async move {
            let mut buf = vec![0; 2048];
            loop {
                match rx.recv(&mut buf).await {
                    Ok(n) if f.outbound(&buf[..n]) && budget.take(n) => {
                        let _ = back.send(idx, &buf[..n], from).await;
                    }
                    Ok(_) => {}
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        });
        Ok(Relay { socket, flow, last: Instant::now(), dcid: None, task: task.abort_handle() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn long(dcid: &[u8], scid: &[u8], token: &[u8], size: usize) -> Vec<u8> {
        let mut p = vec![0xc0, 0, 0, 0, 1, dcid.len() as u8];
        p.extend(dcid);
        p.push(scid.len() as u8);
        p.extend(scid);
        p.push(token.len() as u8);
        p.extend(token);
        let left = size - p.len() - 2;
        p.extend((left as u16 | 0x4000).to_be_bytes());
        p.resize(size, 0);
        p
    }

    /// 拿着令牌冒充别人的地址，也不能让网站往那边猛发；真收到回话的人不受限。
    #[test]
    fn a_token_does_not_make_an_amplifier() {
        let f = Flow::default();
        f.inbound(&long(&[1; 8], &[], b"token", 1200));
        let sent = (0..10).filter(|_| f.outbound(&long(&[], &[2; 8], &[], 1200))).count();
        assert_eq!(sent, 3);
        f.inbound(&long(&[1; 8], &[], &[], 100));
        assert!(!f.outbound(&[0x40; 1200]));
        f.inbound(&long(&[2; 8], &[], &[], 100));
        assert!((0..10).all(|_| f.outbound(&[0x40; 1200])));
    }
}
