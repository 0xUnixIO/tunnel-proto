//! Shadowsocks 2022（SIP022），基于 [shadowsocks](https://crates.io/crates/shadowsocks) crate，只接受 2022 系列方法。
//!
//! TCP 在调用方给的字节流上握手；UDP 只做单个包的加解密和防重放，收发由调用方负责。
//! 服务端多用户靠 EIH 区分，每个用户有自己的 PSK。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use shadowsocks::config::{ServerConfig, ServerType, ServerUser, ServerUserManager};
use shadowsocks::context::{Context, SharedContext};
use shadowsocks::relay::Address;
use shadowsocks::relay::tcprelay::proxy_stream::{ProxyClientStream, ProxyServerStream};
use shadowsocks::relay::udprelay::crypto_io;
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;

use crate::addr::{self, Host, Target};

pub use shadowsocks::crypto::CipherKind as Method;

/// 服务端握手后的 TCP 流，读写的都是明文。
pub type ServerStream<S> = ProxyServerStream<S>;
/// 客户端的 TCP 流，读写的都是明文。
pub type ClientStream<S> = ProxyClientStream<S>;

/// 解析方法名，只接受 2022 系列。
pub fn method(name: &str) -> io::Result<Method> {
    match name.parse::<Method>() {
        Ok(m) if m.is_aead_2022() => Ok(m),
        Ok(_) => Err(invalid_input(format!("{name} is not a 2022 method"))),
        Err(_) => Err(invalid_input(format!("unknown method {name}"))),
    }
}

/// 解码 base64 密钥，并检查长度与方法相符。
pub fn key(method: Method, b64: &str) -> io::Result<Bytes> {
    let raw = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|_| invalid_input("key is not base64".into()))?;
    if raw.len() != method.key_len() {
        return Err(invalid_input(format!("key must be {} bytes", method.key_len())));
    }
    Ok(raw.into())
}

/// 服务端：方法、服务端 PSK 和用户表。`U` 是调用方挂在每个用户上的数据，认出用户后原样交回。
pub struct Server<U> {
    config: ServerConfig,
    users: HashMap<Bytes, U>,
}

impl<U> Server<U> {
    /// `server_key` 是 base64 的服务端 PSK；`users` 是每个用户的 PSK（原始字节，可以用 [`key`] 解码）和对应的数据。
    /// PSK 重复时以后一个为准。
    pub fn new(method: Method, server_key: &str, users: impl IntoIterator<Item = (Bytes, U)>) -> io::Result<Self> {
        if !method.is_aead_2022() {
            return Err(invalid_input(format!("{method} is not a 2022 method")));
        }
        if server_key.contains(':') {
            return Err(invalid_input("server key must be a single PSK".into()));
        }
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let mut config = ServerConfig::new(any, server_key, method).map_err(|e| invalid_input(format!("invalid server key: {e}")))?;
        let mut manager = ServerUserManager::new();
        let mut map = HashMap::new();
        for (i, (psk, data)) in users.into_iter().enumerate() {
            if psk.len() != method.key_len() {
                return Err(invalid_input(format!("user key must be {} bytes", method.key_len())));
            }
            manager.add_user(ServerUser::new(i.to_string(), psk.clone()));
            map.insert(psk, data);
        }
        config.set_user_manager(manager);
        Ok(Self { config, users: map })
    }

    pub fn method(&self) -> Method {
        self.config.method()
    }

    /// 给 `req` 所在的客户端会话建一个回包编码器。每个会话建一次。
    pub fn udp_reply<V>(&self, req: &UdpRequest<V>) -> UdpReply {
        let mut ctrl = UdpSocketControlData::default();
        ctrl.client_session_id = req.session;
        ctrl.server_session_id = rand::random();
        UdpReply { method: self.method(), key: req.user_key.clone(), ctrl, next: AtomicU64::new(1) }
    }
}

/// 握手成功的 TCP 连接。
pub struct Accepted<S, U> {
    pub user: U,
    pub target: Target,
    pub stream: ServerStream<S>,
}

/// 客户端发来的一个 UDP 包。载荷已经原地解密到缓冲区开头的 `len` 字节。
pub struct UdpRequest<U> {
    pub user: U,
    pub target: Target,
    pub len: usize,
    /// 客户端会话号。同一会话的包共用一个 [`ReplayWindow`] 和一个 [`UdpReply`]。
    pub session: u64,
    /// 包序号，交给会话的 [`ReplayWindow`] 判断是否重放。
    pub packet_id: u64,
    user_key: Bytes,
}

impl<U: Clone> Server<U> {
    /// 在 `conn` 上完成服务端握手，最多等 `wait`。
    ///
    /// 解密失败、超时、目标地址不合法、不是用户表里的用户，都交回底层连接，调用方可以交给 [`linger`]。
    pub async fn accept<S>(&self, conn: S, wait: Duration) -> Result<Accepted<S, U>, S>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let cfg = &self.config;
        let mut s = ProxyServerStream::from_stream_with_user_manager(server_ctx().clone(), conn, cfg.method(), cfg.key(), cfg.clone_user_manager());
        let target = match timeout(wait, s.handshake()).await {
            Ok(Ok(a)) => to_target(a),
            _ => return Err(s.into_inner()),
        };
        // 服务端 PSK 正确但不带用户身份的连接也会走到这里，一律不接受。
        let user = s.user_key().and_then(|k| self.users.get(k)).cloned();
        match (user, target) {
            (Some(user), Ok(target)) => Ok(Accepted { user, target, stream: s }),
            _ => Err(s.into_inner()),
        }
    }

    /// 原地解密客户端发来的一个 UDP 包。
    ///
    /// 解密失败、时间戳超出范围、不带用户身份或不是用户表里的用户，都返回错误，丢掉这个包即可。
    /// 返回成功不代表不是重放，还要过会话的 [`ReplayWindow`]。
    pub fn decode_udp(&self, buf: &mut [u8]) -> io::Result<UdpRequest<U>> {
        let cfg = &self.config;
        let (len, a, ctrl) = aligned(buf, |b| crypto_io::decrypt_client_payload(server_ctx(), cfg.method(), cfg.key(), b, cfg.user_manager()))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let ctrl = ctrl.ok_or_else(|| addr::invalid("missing session header"))?;
        let identity = ctrl.user.as_ref().ok_or_else(|| addr::invalid("no user identity"))?;
        let (user_key, user) = self.users.get_key_value(identity.key()).ok_or_else(|| addr::invalid("unknown user"))?;
        Ok(UdpRequest {
            user: user.clone(),
            target: to_target(a)?,
            len,
            session: ctrl.client_session_id,
            packet_id: ctrl.packet_id,
            user_key: user_key.clone(),
        })
    }
}

/// 服务端给一个客户端会话编码回包，可以在多个任务间共享。
pub struct UdpReply {
    method: Method,
    key: Bytes,
    ctrl: UdpSocketControlData,
    next: AtomicU64,
}

impl UdpReply {
    /// 服务端会话号，每个客户端会话随机生成一次。
    pub fn session(&self) -> u64 {
        self.ctrl.server_session_id
    }

    /// 加密一个来自 `from` 的回包，写入 `dst`（先清空）。
    pub fn encode(&self, from: &Target, payload: &[u8], dst: &mut BytesMut) {
        let mut ctrl = self.ctrl.clone();
        ctrl.packet_id = self.next.fetch_add(1, Ordering::Relaxed);
        dst.clear();
        crypto_io::encrypt_server_payload(server_ctx(), self.method, &self.key, &to_address(from), &ctrl, payload, dst);
    }
}

/// 认证失败时不回应也不立刻断开，读到对方放弃或 15–60 秒后为止，不给探测者留下特征。
pub async fn linger<S: AsyncRead + Unpin>(mut conn: S) {
    let wait = Duration::from_secs(rand::random_range(15..=60));
    let _ = timeout(wait, tokio::io::copy(&mut conn, &mut tokio::io::sink())).await;
}

/// 客户端：方法和密码。
#[derive(Clone)]
pub struct Client {
    config: Arc<ServerConfig>,
}

impl Client {
    /// `password` 是 base64 的服务端 PSK；多用户服务端写成 `<服务端 PSK>:<用户 PSK>`（SIP022 的写法）。
    pub fn new(method: Method, password: &str) -> io::Result<Self> {
        if !method.is_aead_2022() {
            return Err(invalid_input(format!("{method} is not a 2022 method")));
        }
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let config = ServerConfig::new(any, password, method).map_err(|e| invalid_input(format!("invalid password: {e}")))?;
        Ok(Self { config: Arc::new(config) })
    }

    /// 在调用方已经连上服务端的 `conn` 上，开一条到 `target` 的代理流。请求头随第一次写入一起发出。
    pub fn connect<S>(&self, conn: S, target: &Target) -> ClientStream<S>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        ProxyClientStream::from_stream(client_ctx().clone(), conn, &self.config, to_address(target))
    }

    /// 开一个 UDP 会话，会话号随机生成。
    pub fn udp(&self) -> UdpClient {
        let mut ctrl = UdpSocketControlData::default();
        ctrl.client_session_id = rand::random();
        UdpClient { config: self.config.clone(), ctrl, server: None }
    }
}

/// 客户端的一个 UDP 会话：给发出的包编号，检查收到的回包。
pub struct UdpClient {
    config: Arc<ServerConfig>,
    ctrl: UdpSocketControlData,
    /// 当前的服务端会话号和它的防重放窗口。
    server: Option<(u64, ReplayWindow)>,
}

impl UdpClient {
    pub fn session(&self) -> u64 {
        self.ctrl.client_session_id
    }

    /// 加密一个发往 `target` 的包，写入 `dst`（先清空）。
    pub fn encode(&mut self, target: &Target, payload: &[u8], dst: &mut BytesMut) {
        self.ctrl.packet_id += 1;
        let cfg = &self.config;
        dst.clear();
        crypto_io::encrypt_client_payload(client_ctx(), cfg.method(), cfg.key(), &to_address(target), &self.ctrl, cfg.identity_keys(), payload, dst);
    }

    /// 原地解密服务端的回包，返回来源地址和载荷长度（载荷在 `buf[..len]`）。
    ///
    /// 不属于本会话的包、重放的包都返回错误，丢掉即可。服务端换了会话号（比如重启过）时，从新会话重新计数。
    pub fn decode(&mut self, buf: &mut [u8]) -> io::Result<(Target, usize)> {
        let cfg = &self.config;
        let (len, a, ctrl) = aligned(buf, |b| crypto_io::decrypt_server_payload(client_ctx(), cfg.method(), cfg.key(), b))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let ctrl = ctrl.ok_or_else(|| addr::invalid("missing session header"))?;
        if ctrl.client_session_id != self.ctrl.client_session_id {
            return Err(addr::invalid("packet belongs to another session"));
        }
        let window = match &mut self.server {
            Some((id, w)) if *id == ctrl.server_session_id => w,
            slot => &mut slot.insert((ctrl.server_session_id, ReplayWindow::default())).1,
        };
        if !window.accept(ctrl.packet_id) {
            return Err(addr::invalid("replayed packet"));
        }
        Ok((to_target(a)?, len))
    }
}

/// 防重放的滑动窗口：按包序号判断，记住最近 2048 个。
#[derive(Clone)]
pub struct ReplayWindow {
    max: u64,
    bits: [u64; Self::WORDS],
    started: bool,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self { max: 0, bits: [0; Self::WORDS], started: false }
    }
}

impl ReplayWindow {
    const WORDS: usize = 32;
    const SIZE: u64 = (Self::WORDS * 64) as u64;

    /// 第一次见到这个序号且没有落后太多时返回 true，并记下它。
    pub fn accept(&mut self, id: u64) -> bool {
        if !self.started {
            self.started = true;
            self.max = id;
            self.set(id);
            return true;
        }
        if id > self.max {
            let gap = id - self.max;
            if gap >= Self::SIZE {
                self.bits = [0; Self::WORDS];
            } else {
                for x in self.max + 1..=id {
                    self.clear(x);
                }
            }
            self.max = id;
            self.set(id);
            return true;
        }
        if self.max - id >= Self::SIZE || self.get(id) {
            return false;
        }
        self.set(id);
        true
    }

    fn slot(id: u64) -> (usize, u64) {
        let i = id % Self::SIZE;
        ((i / 64) as usize, 1 << (i % 64))
    }
    fn get(&self, id: u64) -> bool {
        let (w, m) = Self::slot(id);
        self.bits[w] & m != 0
    }
    fn set(&mut self, id: u64) {
        let (w, m) = Self::slot(id);
        self.bits[w] |= m;
    }
    fn clear(&mut self, id: u64) {
        let (w, m) = Self::slot(id);
        self.bits[w] &= !m;
    }
}

/// 在 8 字节对齐的缓冲区上原地解密 UDP 包。
///
/// shadowsocks crate 解包时把包开头的 8 字节直接当 `u64` 读，缓冲区没对齐就是未定义行为
/// （调试版直接崩）。调用方的缓冲区没对齐时（比如前面去掉了一段转发头），拷到对齐的临时区解完再拷回。
fn aligned<T>(buf: &mut [u8], decrypt: impl FnOnce(&mut [u8]) -> T) -> T {
    if buf.as_ptr().align_offset(8) == 0 {
        return decrypt(buf);
    }
    let mut tmp = vec![0u8; buf.len() + 7];
    let at = tmp.as_ptr().align_offset(8);
    let t = &mut tmp[at..at + buf.len()];
    t.copy_from_slice(buf);
    let out = decrypt(t);
    buf.copy_from_slice(t);
    out
}

/// 防重放记录（盐）要跨连接共享，所以每种角色整个进程共用一份。
fn server_ctx() -> &'static SharedContext {
    static CTX: OnceLock<SharedContext> = OnceLock::new();
    CTX.get_or_init(|| Context::new_shared(ServerType::Server))
}

fn client_ctx() -> &'static SharedContext {
    static CTX: OnceLock<SharedContext> = OnceLock::new();
    CTX.get_or_init(|| Context::new_shared(ServerType::Local))
}

/// 换成 SDK 的地址类型：IPv4 映射地址还原成 IPv4，当域名发来的 IP 字面量还原成 IP。
fn to_target(a: Address) -> io::Result<Target> {
    Ok(match a {
        Address::SocketAddress(sa) => {
            let ip = match sa.ip() {
                IpAddr::V6(v6) => addr::unmap(v6),
                v4 => v4,
            };
            Target { host: Host::Ip(ip), port: sa.port() }
        }
        Address::DomainNameAddress(d, port) => Target { host: addr::parse_host(d.into_bytes())?, port },
    })
}

fn to_address(t: &Target) -> Address {
    match &t.host {
        Host::Ip(ip) => Address::SocketAddress(SocketAddr::new(*ip, t.port)),
        Host::Domain(d) => Address::DomainNameAddress(d.to_string(), t.port),
    }
}

fn invalid_input(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    const METHOD: &str = "2022-blake3-aes-128-gcm";

    fn b64(seed: u8) -> String {
        base64::engine::general_purpose::STANDARD.encode([seed; 16])
    }

    fn server() -> Server<&'static str> {
        let m = method(METHOD).unwrap();
        Server::new(m, &b64(1), [(key(m, &b64(10)).unwrap(), "alice"), (key(m, &b64(11)).unwrap(), "bob")]).unwrap()
    }

    fn client(user: u8) -> Client {
        Client::new(method(METHOD).unwrap(), &format!("{}:{}", b64(1), b64(user))).unwrap()
    }

    #[test]
    fn only_2022_methods() {
        assert!(method("2022-blake3-aes-256-gcm").is_ok());
        assert!(method("2022-blake3-chacha20-poly1305").is_ok());
        assert!(method("aes-128-gcm").is_err());
        assert!(method("none").is_err());
        assert!(method("nonsense").is_err());
    }

    #[test]
    fn keys_are_checked() {
        let m = method(METHOD).unwrap();
        assert_eq!(key(m, &b64(3)).unwrap().len(), 16);
        assert!(key(m, &base64::engine::general_purpose::STANDARD.encode([0u8; 32])).is_err(), "长度不对");
        assert!(key(m, "not base64!").is_err());
        assert!(Server::new(m, &b64(1), [(Bytes::from_static(&[0; 8]), ())]).is_err(), "用户 PSK 长度不对");
        assert!(Server::<()>::new(m, &format!("{}:{}", b64(1), b64(2)), []).is_err(), "服务端只能有一个 PSK");
    }

    #[tokio::test]
    async fn tcp_round_trip_identifies_the_user() {
        let srv = server();
        let (a, b) = duplex(1 << 16);
        let target = Target::domain("example.com", 443).unwrap();
        let mut c = client(11).connect(a, &target);
        c.write_all(b"hello").await.unwrap();
        c.flush().await.unwrap();

        let Ok(mut acc) = srv.accept(b, Duration::from_secs(5)).await else { panic!("握手应当成功") };
        assert_eq!((acc.user, &acc.target), ("bob", &target));
        let mut buf = [0u8; 5];
        acc.stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        acc.stream.write_all(b"world").await.unwrap();
        acc.stream.flush().await.unwrap();
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
    }

    #[tokio::test]
    async fn tcp_unknown_user_is_rejected() {
        let (a, b) = duplex(1 << 16);
        let mut c = client(99).connect(a, &Target::domain("example.com", 443).unwrap());
        c.write_all(b"x").await.unwrap();
        c.flush().await.unwrap();
        assert!(server().accept(b, Duration::from_secs(5)).await.is_err());
    }

    #[tokio::test]
    async fn tcp_without_user_identity_is_rejected() {
        let (a, b) = duplex(1 << 16);
        let only_server_psk = Client::new(method(METHOD).unwrap(), &b64(1)).unwrap();
        let mut c = only_server_psk.connect(a, &Target::domain("example.com", 443).unwrap());
        c.write_all(b"x").await.unwrap();
        c.flush().await.unwrap();
        assert!(server().accept(b, Duration::from_secs(5)).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_handshake_times_out() {
        let (_a, b) = duplex(1 << 16);
        assert!(server().accept(b, Duration::from_secs(1)).await.is_err());
    }

    #[test]
    fn udp_round_trip_and_replay() {
        let srv = server();
        let mut cli = client(10).udp();
        let target: Target = "1.2.3.4:53".parse::<SocketAddr>().unwrap().into();

        let mut pkt = BytesMut::new();
        cli.encode(&target, b"query", &mut pkt);
        let mut buf = pkt.to_vec();
        let req = srv.decode_udp(&mut buf).unwrap();
        assert_eq!((req.user, &req.target, &buf[..req.len], req.session), ("alice", &target, &b"query"[..], cli.session()));

        let mut window = ReplayWindow::default();
        assert!(window.accept(req.packet_id));
        let mut again = pkt.to_vec();
        let replayed = srv.decode_udp(&mut again).unwrap();
        assert!(!window.accept(replayed.packet_id), "同一个包再来一次是重放");

        let reply = srv.udp_reply(&req);
        let mut out = BytesMut::new();
        reply.encode(&target, b"answer", &mut out);
        let mut buf = out.to_vec();
        let (from, n) = cli.decode(&mut buf).unwrap();
        assert_eq!((&from, &buf[..n]), (&target, &b"answer"[..]));
        let mut again = out.to_vec();
        assert!(cli.decode(&mut again).is_err(), "客户端也拒绝重放的回包");

        reply.encode(&target, b"second", &mut out);
        let mut buf = out.to_vec();
        let (_, n) = cli.decode(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"second");
    }

    /// 调用方的缓冲区没按 8 字节对齐（比如前面去掉了一段 PROXY 头）也能解，不触发未定义行为。
    #[test]
    fn udp_decodes_from_unaligned_buffers() {
        let srv = server();
        let mut cli = client(10).udp();
        let target: Target = "1.2.3.4:53".parse::<SocketAddr>().unwrap().into();
        let mut pkt = BytesMut::new();
        cli.encode(&target, b"query", &mut pkt);
        let mut buf = vec![0u8; pkt.len() + 8];
        let off = 1 + buf.as_ptr().align_offset(8);
        buf[off..off + pkt.len()].copy_from_slice(&pkt);
        let req = srv.decode_udp(&mut buf[off..off + pkt.len()]).unwrap();
        assert_eq!(&buf[off..off + req.len], b"query");

        let mut out = BytesMut::new();
        srv.udp_reply(&req).encode(&target, b"answer", &mut out);
        let mut buf = vec![0u8; out.len() + 8];
        let off = 1 + buf.as_ptr().align_offset(8);
        buf[off..off + out.len()].copy_from_slice(&out);
        let (_, n) = cli.decode(&mut buf[off..off + out.len()]).unwrap();
        assert_eq!(&buf[off..off + n], b"answer");
    }

    #[test]
    fn udp_reply_for_another_session_is_dropped() {
        let srv = server();
        let (mut a, mut b) = (client(10).udp(), client(10).udp());
        let target: Target = "1.2.3.4:53".parse::<SocketAddr>().unwrap().into();
        let mut pkt = BytesMut::new();
        a.encode(&target, b"q", &mut pkt);
        let mut buf = pkt.to_vec();
        let req = srv.decode_udp(&mut buf).unwrap();
        let mut out = BytesMut::new();
        srv.udp_reply(&req).encode(&target, b"r", &mut out);
        assert!(b.decode(&mut out.to_vec()).is_err());
        assert!(a.decode(&mut out.to_vec()).is_ok());
    }

    #[test]
    fn udp_unknown_or_anonymous_user_is_dropped() {
        let srv = server();
        let target = Target::domain("example.com", 53).unwrap();
        let mut pkt = BytesMut::new();
        client(99).udp().encode(&target, b"q", &mut pkt);
        assert!(srv.decode_udp(&mut pkt.to_vec()).is_err());
        Client::new(method(METHOD).unwrap(), &b64(1)).unwrap().udp().encode(&target, b"q", &mut pkt);
        assert!(srv.decode_udp(&mut pkt.to_vec()).is_err());
    }

    #[test]
    fn addresses_are_normalized() {
        let t = |a| to_target(a).unwrap();
        assert_eq!(t(Address::DomainNameAddress("[::1]".into(), 80)), "[::1]:80".parse::<SocketAddr>().unwrap().into());
        assert_eq!(t(Address::DomainNameAddress("1.2.3.4".into(), 80)), "1.2.3.4:80".parse::<SocketAddr>().unwrap().into());
        assert_eq!(t(Address::SocketAddress("[::ffff:1.2.3.4]:80".parse().unwrap())), "1.2.3.4:80".parse::<SocketAddr>().unwrap().into());
        assert_eq!(t(Address::DomainNameAddress("example.com".into(), 80)), Target::domain("example.com", 80).unwrap());
        assert!(to_target(Address::DomainNameAddress(String::new(), 80)).is_err());
    }

    #[test]
    fn window_rejects_replays_and_stale_packets() {
        let mut w = ReplayWindow::default();
        assert!(w.accept(5));
        assert!(!w.accept(5));
        assert!(w.accept(3));
        assert!(!w.accept(3));
        assert!(w.accept(5000));
        assert!(!w.accept(5), "落后超过窗口");
        assert!(w.accept(4999));
        assert!(w.accept(5000 - 2047));
        assert!(!w.accept(5000 - 2048));
        assert!(w.accept(u64::MAX - 1));
        assert!(!w.accept(u64::MAX - 1));
    }
}
