//! Tsubasa 异步会话层：`TsubasaClient` 与 `TsubasaServer`（多路径、FEC+HARQ、Drop-Window 探测、PQ 升级）。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::time::Instant;

use rand::RngExt;
use rand::seq::IndexedRandom;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc};
use tokio::task::AbortHandle;

use super::calib::Calibrator;
use super::crypto::{CAP_PQ, CAP_STRIPES, CachedAeadKey, HandshakeReplayCache, PACKET_OVERHEAD, derive_psk, unix_now_secs, unpack_counter};
use super::fec::{FecDecoder, FecEncoder, adaptive_repairs};
use super::frame::{FECCFG_FLAG_HARQ, FragReassembler, Frame, KeepaliveKind};
use super::handshake::{
    HANDSHAKE_MAX_LEN, HANDSHAKE_MIN_LEN, KEM_CHUNK_LEN, MLKEM_CT_LEN, MLKEM_EK_LEN, ParsedInit, SessionKeys, build_handshake_init, build_handshake_init_eih,
    build_handshake_response, derive_pq_keys, mlkem_decapsulate, mlkem_encapsulate, mlkem_keygen, parse_handshake_init, parse_handshake_response,
    unmask_eih_tag, user_hint_tag,
};
use super::net::{Socket, Sockets};
use super::obfs::{OBFS_OVERHEAD, Obfuscator, PrefixStyle};
use super::paths::{MAX_PATHS, PathTable, clearly_better};
use super::quic::{Cid, Hello, HybridKeys, Opening, Short, short_cid};
use super::rate::{Path, Report};
use super::reorder::{DEFAULT_REORDER_HOLD, ReorderBuffer};
use super::shaping::{ShapeConfig, ShapingPolicy};
use super::site::{Budget, Door, Site, TICK, Visit};
use super::tcp::{Dialed, Hub};

/// Tsubasa 会话配置。
#[derive(Clone, Debug)]
pub struct TsubasaConfig {
    pub psk: [u8; 32],
    pub inbound_psk: Option<[u8; 32]>,
    pub fec: bool,
    pub harq: bool,
    pub fec_gen: usize,
    pub fec_min: usize,
    /// 每批数据允许的残余丢包概率。剩下的由 HARQ 和可靠流层重传，定得过低只会白占带宽。
    pub fec_target: f64,
    pub reorder: bool,
    /// 客户端发的包看不出固定的头。服务端两种都认，不看这一项。
    pub obfs: bool,
    pub prefix_style: PrefixStyle,
    /// 客户端装成浏览器在用 QUIC 访问这个网站（域名）。填了就不看 `obfs`。服务端不看这一项，两种都认。
    pub look: Option<String>,
    /// 服务端把认不出的 QUIC 来客转给这个支持 HTTP/3 的真网站（`域名:端口`），应与客户端的 `look` 是同一个。
    /// 不填就不理会他们。
    pub site: Option<String>,
    pub pq: bool,
    pub calibrate: bool,
    pub shaping_policy: ShapingPolicy,
    pub initial_shape: ShapeConfig,
    pub paths: usize,
    /// 流的数据按条带发，丢了补冗余而不是重传。对端是老版本时自动不用。
    pub stripes: bool,
    /// UDP 不通时改走 TCP，通了再换回来。服务端在同一个端口号上也收 TCP（端口被别的程序占着就不收）。
    pub tcp: bool,
}

impl TsubasaConfig {
    pub fn from_password(password: &str) -> Self {
        Self::from_psk(derive_psk(password.as_bytes()))
    }

    pub fn from_psk(psk: [u8; 32]) -> Self {
        Self {
            psk,
            inbound_psk: None,
            fec: true,
            harq: true,
            fec_gen: 16,
            fec_min: 0,
            fec_target: 0.02,
            reorder: true,
            obfs: false,
            prefix_style: PrefixStyle::TlsRecord,
            look: None,
            site: None,
            pq: true,
            calibrate: true,
            shaping_policy: ShapingPolicy::Auto,
            initial_shape: ShapeConfig::default(),
            paths: 1,
            stripes: true,
            tcp: true,
        }
    }
}

/// 探测结论告诉对端这么多次，免得丢了。
const TELL_SHAPE: u8 = 8;

/// 一阵数据的末尾允许的残余丢包概率。
const TAIL_TARGET: f64 = 0.001;

/// 收到这么多个包就向对端报告一次；不到的由定时器报告（10 ms）。
const REPORT_EVERY: u32 = 8;

async fn send_packets(sockets: &Sockets, packets: Vec<OutgoingPacket>) -> io::Result<()> {
    for (sidx, peer, pkt) in packets {
        if let Some(addr) = peer {
            sockets.send(sidx, &pkt, addr).await?;
        }
    }
    Ok(())
}

/// 单个待发送的网络包：`(local_socket_idx, peer_addr, wire_bytes)`。
type OutgoingPacket = (usize, Option<SocketAddr>, Vec<u8>);

/// 后量子 KEM 交换状态（通过带 FEC 的 KEM 帧传输，抗高丢包）。
struct PqExchangeState {
    is_client: bool,
    chain: [u8; 32],
    /// 客户端保存的解封装私钥与封装公钥
    dk: Option<ml_kem::kem::DecapsulationKey<ml_kem::MlKem768Params>>,
    ek_bytes: Option<Vec<u8>>,
    /// 服务端保存的密文
    ct_bytes: Option<Vec<u8>>,
    /// 接收端 FEC 解码器（复用 GF(256) 解码器恢复 KEM 分片）
    rx_fec: FecDecoder,
    completed: bool,
    last_tx: Instant,
    nack_idx: u8,
}

impl PqExchangeState {
    fn new_client(chain: [u8; 32]) -> Self {
        let (dk, ek_bytes) = mlkem_keygen();
        Self {
            is_client: true,
            chain,
            dk: Some(dk),
            ek_bytes: Some(ek_bytes),
            ct_bytes: None,
            rx_fec: FecDecoder::new(8),
            completed: false,
            last_tx: Instant::now() - Duration::from_secs(10),
            nack_idx: 0,
        }
    }

    fn new_server(chain: [u8; 32]) -> Self {
        Self {
            is_client: false,
            chain,
            dk: None,
            ek_bytes: None,
            ct_bytes: None,
            rx_fec: FecDecoder::new(8),
            completed: false,
            last_tx: Instant::now() - Duration::from_secs(10),
            nack_idx: 0,
        }
    }
}

/// 包在线路上的样子。
#[derive(Clone)]
enum Wire {
    Plain,
    Obfs(Obfuscator),
    Quic(Short),
}

impl Wire {
    fn obfs(cfg: &TsubasaConfig) -> Self {
        if cfg.obfs { Self::Obfs(Obfuscator::new(&cfg.inbound_psk.unwrap_or(cfg.psk), cfg.prefix_style)) } else { Self::Plain }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::Plain => 0,
            Self::Obfs(_) => OBFS_OVERHEAD,
            Self::Quic(q) => q.overhead(),
        }
    }

    fn wrap(&self, pkt: Vec<u8>) -> Vec<u8> {
        match self {
            Self::Plain => pkt,
            Self::Obfs(o) => o.wrap(&pkt),
            Self::Quic(q) => q.wrap(&pkt),
        }
    }

    fn open<'a>(&self, d: &'a mut [u8]) -> Option<&'a mut [u8]> {
        match self {
            Self::Plain => Some(d),
            Self::Obfs(o) => o.unwrap_in_place(d),
            Self::Quic(q) => q.open(d),
        }
    }
}

/// 协议会话核心状态机（客户端与服务端共用）。
struct SessionCore {
    is_client: bool,
    session_id: u32,
    stripes: bool,
    cfg: TsubasaConfig,
    wire: Wire,
    /// 预展开密钥：[0] = 握手初始密钥，[1] = PQ 升级后密钥
    tx_aead: [Option<CachedAeadKey>; 2],
    rx_aead: [Option<CachedAeadKey>; 2],
    tx_phase: u8,
    pq: Option<PqExchangeState>,
    paths: PathTable,
    shape: ShapeConfig,
    fec_enc: FecEncoder,
    fec_dec: FecDecoder,
    reasm: FragReassembler,
    reorder: ReorderBuffer,
    calibrator: Option<Calibrator>,
    /// 探测结论还要告诉对端几次。
    tell_shape: u8,
    tx_seq: u32,
    next_msg_id: u16,
    peer_repairs: usize,
    peer_harq: bool,
    /// 发数据的那条路径的账，以及是哪条路径。
    account: Arc<Path>,
    main_path: u8,
    switched_at: Option<Instant>,
    /// 客户端：哪些路径断了，要换套接字。
    dead: Vec<u8>,
    /// 正在封的包是数据（含冗余），不是确认、保活之类。
    sending_data: bool,
    /// 还没补冗余的这一批里有没有数据。
    batch_has_data: bool,
    /// 上次告诉对端的冗余要求，和告诉的时刻。
    told_fec: Option<(u16, Instant)>,
    last_fec_flush: Instant,
    last_periodic: Instant,
    last_rx: Instant,
    server_ports: Vec<u16>,
}

impl SessionCore {
    fn new(is_client: bool, keys: SessionKeys, initial_peer: SocketAddr, cfg: TsubasaConfig, wire: Wire) -> Self {
        let mut shape = cfg.initial_shape;
        shape.outer_overhead = wire.overhead() as u16;

        let (tx0, rx0) = if is_client { (keys.key_c2s, keys.key_s2c) } else { (keys.key_s2c, keys.key_c2s) };
        let pq = keys.chain.map(|chain| if is_client { PqExchangeState::new_client(chain) } else { PqExchangeState::new_server(chain) });

        let calibrator = if is_client && cfg.calibrate { Some(Calibrator::new(shape.effective_largest() as u16)) } else { None };

        Self {
            is_client,
            session_id: keys.session_id,
            stripes: keys.capabilities & CAP_STRIPES != 0,
            wire,
            tx_aead: [Some(CachedAeadKey::new(&tx0)), None],
            rx_aead: [Some(CachedAeadKey::new(&rx0)), None],
            tx_phase: 0,
            pq,
            paths: PathTable::new(initial_peer),
            shape,
            fec_enc: FecEncoder::new(if cfg.harq { 128 } else { 0 }),
            fec_dec: FecDecoder::new(256),
            reasm: FragReassembler::new(Duration::from_secs(2)),
            reorder: ReorderBuffer::new(cfg.reorder, DEFAULT_REORDER_HOLD),
            calibrator,
            tell_shape: 0,
            tx_seq: 0,
            next_msg_id: 1,
            peer_repairs: cfg.fec_min,
            peer_harq: cfg.harq,
            account: Path::new(),
            main_path: 0,
            switched_at: None,
            dead: Vec::new(),
            sending_data: false,
            batch_has_data: false,
            told_fec: None,
            last_fec_flush: Instant::now(),
            last_periodic: Instant::now(),
            last_rx: Instant::now(),
            server_ports: Vec::new(),
            cfg,
        }
    }

    /// 握手时已经换好了后量子密钥：直接用，不再走分片交换。
    fn with_hybrid(mut self, (c2s, s2c): HybridKeys) -> Self {
        let (tx, rx) = if self.is_client { (c2s, s2c) } else { (s2c, c2s) };
        self.tx_aead = [None, Some(CachedAeadKey::new(&tx))];
        self.rx_aead = [None, Some(CachedAeadKey::new(&rx))];
        self.tx_phase = 1;
        self.pq = None;
        self
    }

    fn is_pq_ready(&self) -> bool {
        self.pq.as_ref().is_none_or(|p| p.completed)
    }

    /// 封包单个帧为可发送的线缆字节（含整形填充、AEAD 与可选混淆）。
    fn seal_frame(&mut self, path_id: u8, frame: &Frame) -> OutgoingPacket {
        if !matches!(frame, Frame::Ack { .. } | Frame::FecCfg { .. }) {
            self.paths.paths[path_id as usize].on_ask(Instant::now());
        }
        let mut pt = frame.encode();
        if !matches!(frame, Frame::Probe { .. } | Frame::Kem { .. }) {
            let target_pt = self.shape.target_plaintext_len(pt.len());
            if target_pt > pt.len() {
                pt.resize(target_pt, 0);
            }
        }
        self.seal_pt(path_id, &pt)
    }

    fn seal_pt(&mut self, path_id: u8, pt: &[u8]) -> OutgoingPacket {
        let phase = self.tx_phase;
        let p = &mut self.paths.paths[path_id as usize];
        let counter = p.next_tx_counter(phase);
        let sidx = p.local_socket_idx;
        let peer = p.peer_addr;
        let aead = self.tx_aead[phase as usize].as_ref().expect("active tx key");
        let pkt = aead.seal_packet(self.session_id, counter, pt);
        let wire = self.wire.wrap(pkt);
        if path_id == self.main_path {
            self.account.lock().on_send(wire.len(), !self.sending_data, Instant::now());
        }
        (sidx, peer, wire)
    }

    /// 封包固定随机长度 [128, 280] 的 KEM 帧。
    fn seal_kem_frame(&mut self, path_id: u8, frame: &Frame) -> OutgoingPacket {
        let mut pt = frame.encode();
        let target_wire = rand::rng().random_range(HANDSHAKE_MIN_LEN..=HANDSHAKE_MAX_LEN);
        let target_pt = target_wire.saturating_sub(PACKET_OVERHEAD).max(pt.len());
        if target_pt > pt.len() {
            pt.resize(target_pt, 0);
        }
        self.seal_pt(path_id, &pt)
    }

    /// 构建待发送的 PQ KEM 分片（客户端发 ek，服务端发 ct）。
    fn build_pq_flight(&mut self) -> Vec<OutgoingPacket> {
        let Some(pq) = &mut self.pq else {
            return Vec::new();
        };
        if pq.completed {
            return Vec::new();
        }
        let mut frames = Vec::new();
        if pq.is_client {
            if let Some(ek) = &pq.ek_bytes {
                let chunks: Vec<Vec<u8>> = ek
                    .chunks(KEM_CHUNK_LEN)
                    .map(|c| {
                        let mut v = vec![0u8; KEM_CHUNK_LEN];
                        v[..c.len()].copy_from_slice(c);
                        v
                    })
                    .collect();
                let n = chunks.len() as u8;
                for (i, ch) in chunks.iter().enumerate() {
                    frames.push(Frame::Kem { kind: 1, n, index: i as u8, seed: 0, data: ch.clone() });
                }
                // 附加 4 个 GF(256) 修复包以抗首轮丢包
                let mut enc = FecEncoder::new(0);
                for ch in chunks {
                    enc.push_source(ch);
                }
                if let Some((_, _, _, repairs)) = enc.flush(4) {
                    for (seed, coded) in repairs {
                        frames.push(Frame::Kem { kind: 2, n, index: 0, seed, data: coded });
                    }
                }
            }
        } else if let Some(ct) = &pq.ct_bytes {
            let chunks: Vec<Vec<u8>> = ct
                .chunks(KEM_CHUNK_LEN)
                .map(|c| {
                    let mut v = vec![0u8; KEM_CHUNK_LEN];
                    v[..c.len()].copy_from_slice(c);
                    v
                })
                .collect();
            let n = chunks.len() as u8;
            for (i, ch) in chunks.iter().enumerate() {
                frames.push(Frame::Kem { kind: 3, n, index: i as u8, seed: 0, data: ch.clone() });
            }
            let mut enc = FecEncoder::new(0);
            for ch in chunks {
                enc.push_source(ch);
            }
            if let Some((_, _, _, repairs)) = enc.flush(4) {
                for (seed, coded) in repairs {
                    frames.push(Frame::Kem { kind: 4, n, index: 0, seed, data: coded });
                }
            }
        }
        if !frames.is_empty() {
            pq.last_tx = Instant::now();
        }
        frames.into_iter().map(|f| self.seal_kem_frame(0, &f)).collect()
    }

    /// 发送一个应用层数据报，返回需要立即发出的网络包列表。
    /// `is_data` 为假表示它是流层的确认之类，不占发送窗口。
    fn send_datagram(&mut self, data: &[u8], is_data: bool) -> Vec<OutgoingPacket> {
        if !self.is_pq_ready() {
            // PQ 未完成前不发送业务帧（PROTOCOL.md 第 6 节）
            return Vec::new();
        }
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let frames = self.shape.packetize_datagram(seq, &mut self.next_msg_id, data, self.cfg.shaping_policy);
        let path_id = self.main_path;
        let mut out = Vec::new();
        self.sending_data = is_data;
        self.batch_has_data |= is_data;
        self.paths.busy_at = Some(Instant::now());

        for inner in frames {
            if self.cfg.fec {
                let inner_bytes = inner.encode();
                let (gen_id, index) = self.fec_enc.push_source(inner_bytes.clone());
                let fec_frame = Frame::FecData { generation: gen_id, index, inner: inner_bytes };
                out.push(self.seal_frame(path_id, &fec_frame));

                if self.fec_enc.pending_count() >= self.cfg.fec_gen {
                    out.extend(self.flush_fec_inner(path_id));
                }
            } else {
                out.push(self.seal_frame(path_id, &inner));
            }
        }
        self.sending_data = false;
        out
    }

    /// 看各条路径通不通，该探的探一下；数据走的那条断了，或别的明显更好，就换过去。
    fn check_paths(&mut self) -> Vec<OutgoingPacket> {
        let now = Instant::now();
        let busy = self.paths.busy(now);
        let mut out = Vec::new();
        for id in 0..MAX_PATHS as u8 {
            let p = &mut self.paths.paths[id as usize];
            let was = p.active;
            if p.check(now, busy && id != self.main_path) && (p.active || self.is_client) {
                out.push(self.seal_frame(id, &Frame::Keepalive(KeepaliveKind::Empty)));
            }
            if was && !self.paths.paths[id as usize].active && self.is_client {
                self.dead.push(id);
            }
        }
        let main = &self.paths.paths[self.main_path as usize];
        if let Some(best) = self.paths.best_other(self.main_path) {
            let better = || {
                let old = self.account.lock().quality().or_else(|| main.quality());
                let settled = self.switched_at.is_none_or(|t| now - t > Duration::from_secs(5));
                settled && best.quality().zip(old).is_some_and(|(new, old)| clearly_better(new, old))
            };
            if !main.active || better() {
                self.main_path = best.id;
                self.switched_at = Some(now);
                self.restart_account();
            }
        }
        out
    }

    /// 数据换了线路走：重新开始测速，在途的由流层重传。
    fn restart_account(&mut self) {
        let p = &self.paths.paths[self.main_path as usize];
        self.account.restart(p.tx_seq[0] + p.tx_seq[1], p.last_ack_peer_packets, p.last_ack_peer_bytes);
    }

    /// 客户端给一条路径换了套接字。马上发一个包，让对端知道新地址。
    fn moved(&mut self, id: u8) -> OutgoingPacket {
        self.paths.paths[id as usize].forget();
        if id == self.main_path {
            self.restart_account();
        }
        self.seal_frame(id, &Frame::Keepalive(KeepaliveKind::Empty))
    }

    /// 某条路径的收包报告。
    fn report(&mut self, id: u8) -> Option<OutgoingPacket> {
        let epoch = self.paths.epoch;
        let p = &mut self.paths.paths[id as usize];
        let at = p.rx_highest_at?;
        p.ack_needed = false;
        p.unreported = 0;
        let frame = Frame::Ack {
            path: id,
            counter: p.rx_highest_counter,
            packets: p.rx_packets,
            bytes: p.rx_bytes,
            received_at: at.duration_since(epoch).as_micros() as u64,
            held: at.elapsed().as_micros().min(u32::MAX as u128) as u32,
        };
        Some(self.seal_frame(id, &frame))
    }

    fn flush_fec_inner(&mut self, path_id: u8) -> Vec<OutgoingPacket> {
        let k = self.fec_enc.pending_count();
        if k == 0 {
            return Vec::new();
        }
        // 按自己发送方向的丢包率和这一批的实际大小定冗余；还没有报告时按对端要求的。
        // 没攒满就发，说明后面暂时没有数据：丢了要等超时才补，而多发几个包不占谁的地方，所以补到基本不会缺
        let (tail, target) = if k < self.cfg.fec_gen { (true, self.cfg.fec_target.min(TAIL_TARGET)) } else { (false, self.cfg.fec_target) };
        let mut num_repairs = match self.paths.paths[self.main_path as usize].measured_tx_loss() {
            Some(loss) => adaptive_repairs(loss, k, self.cfg.fec_min, target),
            // 刚建连，还不知道线路丢不丢
            None => self.peer_repairs.min(k).max(self.cfg.fec_min).max(tail as usize),
        };
        if !self.batch_has_data {
            // 只有确认：丢了下一个会补上
            num_repairs = self.cfg.fec_min;
        }
        let Some((gen_id, k_u16, e_u16, repairs)) = self.fec_enc.flush(num_repairs) else {
            return Vec::new();
        };
        self.last_fec_flush = Instant::now();
        let was = std::mem::replace(&mut self.sending_data, std::mem::take(&mut self.batch_has_data));
        let out = repairs
            .into_iter()
            .map(|(seed, coded)| {
                let f = Frame::FecRepair { generation: gen_id, k: k_u16, e: e_u16, seed, coded };
                self.seal_frame(path_id, &f)
            })
            .collect();
        self.sending_data = was;
        out
    }

    /// 处理一个已解混淆的数据包（原地解密），返回 `(递交上层的数据报, 需要回复的网络包)`。
    fn handle_packet(&mut self, raw_pkt: &mut [u8], from_addr: SocketAddr, socket: usize) -> (Vec<Vec<u8>>, Vec<OutgoingPacket>) {
        let pkt_len = raw_pkt.len();
        // 先尝试对应 phase 密钥解密（AEAD 校验在 ReplayWindow 之前！）
        if pkt_len < PACKET_OVERHEAD {
            return (Vec::new(), Vec::new());
        }
        let counter_peek = u64::from_be_bytes(raw_pkt[4..12].try_into().unwrap_or([0; 8]));
        let (phase, path_id, _) = unpack_counter(counter_peek);
        if path_id as usize >= MAX_PATHS {
            return (Vec::new(), Vec::new());
        }
        let Some(aead) = self.rx_aead[(phase & 1) as usize].as_ref() else {
            return (Vec::new(), Vec::new());
        };
        let Some((_, counter, pt)) = aead.open_packet_in_place(raw_pkt) else {
            return (Vec::new(), Vec::new());
        };
        let Some(frame) = Frame::decode(pt) else {
            return (Vec::new(), Vec::new());
        };
        // 这些都是对报告的回应，再为它们报告就会没完没了
        let is_ack_only = matches!(frame, Frame::Ack { .. } | Frame::FecCfg { .. });
        let known = self.paths.paths[path_id as usize].peer_addr == Some(from_addr);
        let Some(moved) = self.paths.paths[path_id as usize].accept_rx(counter, pkt_len, from_addr, socket, is_ack_only) else {
            return (Vec::new(), Vec::new());
        };
        if moved && path_id == self.main_path && !self.is_client {
            self.restart_account();
        }
        if matches!(frame, Frame::Data { .. } | Frame::Frag { .. } | Frame::FecData { .. }) {
            self.paths.busy_at = Some(Instant::now());
        }
        self.last_rx = Instant::now();

        // 若开启了 PQ 且尚未完成，检查 phase 约束（PROTOCOL.md 第 6 节）
        if let Some(pq) = &self.pq {
            if !pq.completed && phase == 0 && !matches!(frame, Frame::Kem { .. }) {
                return (Vec::new(), Vec::new());
            }
            if pq.completed && matches!(frame, Frame::Kem { .. }) {
                return (Vec::new(), Vec::new());
            }
        }

        let mut app_deliveries = Vec::new();
        let mut replies = Vec::new();
        // 客户端从新套接字试探通不通：原路回一声。等平常的报告不行，旧套接字上还有数据时地址又被拉回去了
        if !known && !self.is_client && matches!(frame, Frame::Keepalive(KeepaliveKind::Empty)) {
            let (_, _, wire) = self.seal_frame(path_id, &Frame::Keepalive(KeepaliveKind::Empty));
            replies.push((socket, Some(from_addr), wire));
        }

        match frame {
            Frame::Kem { kind, n, index, seed, data } => {
                replies.extend(self.handle_kem(kind, n, index, seed, data));
            }
            Frame::Data { seq, data } => {
                app_deliveries.extend(self.reorder.push(seq, data));
            }
            Frame::Frag { message, seq, offset, total, data } => {
                if let Some((r_seq, full)) = self.reasm.insert(message, seq, offset, total, &data) {
                    app_deliveries.extend(self.reorder.push(r_seq, full));
                }
            }
            Frame::FecData { generation, index, inner } => {
                let recovered = self.fec_dec.insert_source(generation, index, inner);
                for f_bytes in recovered {
                    self.deliver_inner_frame(&f_bytes, &mut app_deliveries);
                }
            }
            Frame::FecRepair { generation, k, e, seed, coded } => {
                let recovered = self.fec_dec.insert_repair(generation, k, e, seed, coded);
                for f_bytes in recovered {
                    self.deliver_inner_frame(&f_bytes, &mut app_deliveries);
                }
            }
            Frame::FecDataR { generation, index, inner, repair_gen, k, e, seed, coded } => {
                for f_bytes in self.fec_dec.insert_source(generation, index, inner) {
                    self.deliver_inner_frame(&f_bytes, &mut app_deliveries);
                }
                for f_bytes in self.fec_dec.insert_repair(repair_gen, k, e, seed, coded) {
                    self.deliver_inner_frame(&f_bytes, &mut app_deliveries);
                }
            }
            Frame::Nack { entries } => {
                if self.cfg.harq {
                    for (gen_id, have, _tries) in entries {
                        let need = 2usize.saturating_sub(have as usize).max(1);
                        if let Some((k, e, repairs)) = self.fec_enc.extra_repairs(gen_id, need) {
                            for (seed, coded) in repairs {
                                let f = Frame::FecRepair { generation: gen_id, k, e, seed, coded };
                                replies.push(self.seal_frame(path_id, &f));
                            }
                        }
                    }
                }
            }
            Frame::FecCfg { repairs, loss: _, flags } => {
                self.peer_repairs = repairs as usize;
                self.peer_harq = (flags & FECCFG_FLAG_HARQ) != 0;
            }
            Frame::ProbeReq { round, probes } => {
                for (size, count) in probes {
                    for _ in 0..count {
                        let f = Frame::Probe { round, size };
                        let mut pt = f.encode();
                        let target_pt = (size as usize).saturating_sub(PACKET_OVERHEAD + self.shape.outer_overhead as usize).max(pt.len());
                        if target_pt > pt.len() {
                            pt.resize(target_pt, 0);
                        }
                        replies.push(self.seal_pt(path_id, &pt));
                    }
                }
            }
            Frame::Probe { round, size } => {
                if let Some(cal) = &mut self.calibrator {
                    cal.on_probe(round, size);
                }
            }
            Frame::ShapeCfg { low, high, largest } => {
                self.shape.low = low;
                self.shape.high = high;
                if largest > 0 {
                    self.shape.largest = largest;
                }
            }
            Frame::Ack { path, counter, packets, bytes, received_at, held } => {
                if (path as usize) < MAX_PATHS {
                    let p = &mut self.paths.paths[path as usize];
                    p.on_ack(counter, packets, held);
                    p.last_ack_peer_bytes = p.last_ack_peer_bytes.max(bytes);
                    if path == self.main_path {
                        let highest = p.sent_index(counter);
                        let r = Report { highest, packets, bytes, at: received_at, held: Duration::from_micros(held as u64) };
                        self.account.lock().on_report(r, Instant::now());
                        self.account.heard.notify_one();
                    }
                    if self.cfg.fec {
                        // 对端往这边发的丢包率，决定要对端加多少冗余；没变就不必反复说，隔一阵说一次防丢
                        let loss = self.paths.rx_loss();
                        let repairs = adaptive_repairs(loss, self.cfg.fec_gen, self.cfg.fec_min, self.cfg.fec_target) as u16;
                        if self.told_fec.is_none_or(|(r, at)| at.elapsed() >= Duration::from_millis(if r == repairs { 1000 } else { 100 })) {
                            self.told_fec = Some((repairs, Instant::now()));
                            let loss = (loss.clamp(0.0, 1.0) * 65535.0) as u16;
                            let flags = if self.cfg.harq { FECCFG_FLAG_HARQ } else { 0 };
                            replies.push(self.seal_frame(path_id, &Frame::FecCfg { repairs, loss, flags }));
                        }
                    }
                }
            }
            Frame::PortsQuery { .. } => {
                if !self.is_client && !self.server_ports.is_empty() {
                    replies.push(self.seal_frame(path_id, &Frame::PortsReply { ports: self.server_ports.clone() }));
                }
            }
            Frame::PortsReply { ports } => {
                if self.is_client {
                    self.server_ports = ports;
                }
            }
            Frame::Keepalive(_) | Frame::Status { .. } | Frame::Unknown(_) => {}
        }

        // 对端按报告定发送速度，收得快时不等定时器
        if self.paths.paths[path_id as usize].unreported >= REPORT_EVERY {
            replies.extend(self.report(path_id));
        }

        // 若刚刚收到对端 phase 1 的第一个包，服务端完成 PQ 切换
        if phase == 1
            && let Some(pq) = &mut self.pq
            && !pq.completed
        {
            pq.completed = true;
            self.tx_phase = 1;
        }

        (app_deliveries, replies)
    }

    fn handle_kem(&mut self, kind: u8, n: u8, index: u8, seed: u32, data: Vec<u8>) -> Vec<OutgoingPacket> {
        let Some(pq) = &mut self.pq else {
            return Vec::new();
        };
        if pq.completed {
            return Vec::new();
        }
        if !pq.is_client && (kind == 1 || kind == 2) {
            if pq.ct_bytes.is_some() {
                return Vec::new();
            }
            // 服务端接收 ek 分片
            if kind == 1 {
                pq.rx_fec.insert_source(1, index as u16, data);
            } else {
                pq.rx_fec.insert_repair(1, n as u16, (KEM_CHUNK_LEN + 2) as u16, seed, data);
            }
            // 检查是否集齐所有 n 个分片
            if let Some(ek) = Self::collect_kem_payload(&mut pq.rx_fec, 1, n as usize, MLKEM_EK_LEN)
                && let Some((ct, ss)) = mlkem_encapsulate(&ek)
            {
                let (k_c2s, k_s2c) = derive_pq_keys(&pq.chain, &ss, &ek, &ct);
                self.tx_aead[1] = Some(CachedAeadKey::new(&k_s2c));
                self.rx_aead[1] = Some(CachedAeadKey::new(&k_c2s));
                pq.ct_bytes = Some(ct);
                return self.build_pq_flight();
            }
        } else if pq.is_client && (kind == 3 || kind == 4) {
            if kind == 3 {
                pq.rx_fec.insert_source(2, index as u16, data);
            } else {
                pq.rx_fec.insert_repair(2, n as u16, (KEM_CHUNK_LEN + 2) as u16, seed, data);
            }
            if let Some(ct) = Self::collect_kem_payload(&mut pq.rx_fec, 2, n as usize, MLKEM_CT_LEN)
                && let (Some(dk), Some(ek)) = (&pq.dk, &pq.ek_bytes)
                && let Some(ss) = mlkem_decapsulate(dk, &ct)
            {
                let (k_c2s, k_s2c) = derive_pq_keys(&pq.chain, &ss, ek, &ct);
                self.tx_aead[1] = Some(CachedAeadKey::new(&k_c2s));
                self.rx_aead[1] = Some(CachedAeadKey::new(&k_s2c));
                self.tx_phase = 1;
                pq.completed = true;
                // 发送 phase 1 的首个 KEEPALIVE 通知服务端切换完成
                return vec![self.seal_frame(0, &Frame::Keepalive(KeepaliveKind::Empty))];
            }
        } else if !pq.is_client && kind == 5 {
            // 客户端请求更多 ct 修复包
            return self.build_pq_flight();
        }
        Vec::new()
    }

    fn collect_kem_payload(dec: &mut FecDecoder, gen_id: u32, n: usize, total_len: usize) -> Option<Vec<u8>> {
        let mut full = dec.take_complete(gen_id, n)?;
        if full.len() < total_len {
            return None;
        }
        full.truncate(total_len);
        Some(full)
    }

    fn deliver_inner_frame(&mut self, inner_bytes: &[u8], out: &mut Vec<Vec<u8>>) {
        if let Some(frame) = Frame::decode(inner_bytes) {
            match frame {
                Frame::Data { seq, data } => {
                    out.extend(self.reorder.push(seq, data));
                }
                Frame::Frag { message, seq, offset, total, data } => {
                    if let Some((r_seq, full)) = self.reasm.insert(message, seq, offset, total, &data) {
                        out.extend(self.reorder.push(r_seq, full));
                    }
                }
                _ => {}
            }
        }
    }

    /// 周期性维护：FEC 刷新、HARQ NACK、ACK 报告、Calibrator、乱序超时释放。
    fn poll_periodic(&mut self) -> (Vec<Vec<u8>>, Vec<OutgoingPacket>) {
        let mut deliveries = Vec::new();
        let mut outgoing = Vec::new();

        // 1. 乱序超时释放
        deliveries.extend(self.reorder.flush_expired());

        // 2. FEC 定时刷新（15ms）
        if self.cfg.fec && self.fec_enc.pending_count() > 0 && self.last_fec_flush.elapsed() >= Duration::from_millis(15) {
            outgoing.extend(self.flush_fec_inner(self.main_path));
        }

        // 3. PQ 重传（若尚未完成且超过 350ms）
        if let Some(pq) = &mut self.pq
            && !pq.completed
            && pq.last_tx.elapsed() >= Duration::from_millis(350)
            && pq.is_client
        {
            pq.nack_idx = pq.nack_idx.wrapping_add(1);
            let idx = pq.nack_idx;
            pq.last_tx = Instant::now();
            outgoing.extend(self.build_pq_flight());
            outgoing.push(self.seal_kem_frame(0, &Frame::Kem { kind: 5, n: 0, index: idx, seed: 0, data: Vec::new() }));
        }

        // 4. 报告收到了什么
        for id in 0..MAX_PATHS as u8 {
            if self.paths.paths[id as usize].ack_needed {
                outgoing.extend(self.report(id));
            }
        }

        if self.last_periodic.elapsed() < Duration::from_millis(100) {
            return (deliveries, outgoing);
        }
        self.last_periodic = Instant::now();

        if self.is_pq_ready() {
            outgoing.extend(self.check_paths());
        }

        // 5. HARQ NACK
        if self.cfg.fec && self.cfg.harq && self.is_pq_ready() {
            let nacks = self.fec_dec.pending_nacks(3);
            if !nacks.is_empty() {
                outgoing.push(self.seal_frame(self.main_path, &Frame::Nack { entries: nacks }));
            }
        }

        // 6. Calibrator 轮询
        if self.is_pq_ready()
            && let Some(cal) = &mut self.calibrator
        {
            let wait = self.account.lock().srtt().mul_f64(1.5) + Duration::from_millis(150);
            let (req, done) = cal.poll(wait);
            if let Some((round, probes)) = req {
                outgoing.push(self.seal_frame(self.main_path, &Frame::ProbeReq { round, probes }));
            }
            if let Some(res) = done {
                self.shape.low = res.low;
                self.shape.high = res.high;
                self.shape.largest = res.largest;
                self.tell_shape = TELL_SHAPE;
            }
            if self.tell_shape > 0 {
                self.tell_shape -= 1;
                let ShapeConfig { low, high, largest, .. } = self.shape;
                outgoing.push(self.seal_frame(self.main_path, &Frame::ShapeCfg { low, high, largest }));
            }
        }

        (deliveries, outgoing)
    }
}

fn offered(cfg: &TsubasaConfig) -> u64 {
    (if cfg.pq { CAP_PQ } else { 0 }) | (if cfg.stripes { CAP_STRIPES } else { 0 })
}

type Make = Arc<dyn Fn() -> io::Result<Socket> + Send + Sync>;
/// 连一条到服务端的 TCP。
pub(super) type Dial = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>> + Send + Sync>;

/// 客户端的套接字从哪来。
pub(super) enum Maker {
    Fixed(Vec<Socket>),
    Given(Make),
    /// 不绑网卡，跟着系统路由走。
    Any(Make),
}

/// 有的网络出口有好几条线路，其中一些不放 UDP：同一个源端口要么一直通，要么一直不通。
/// 所以没回音时不能死守一个端口，每隔这么久再加一个新的一起试，先通的赢。
const NEXT_SOCKET: Duration = Duration::from_millis(300);
const MAX_TRIES: usize = 8;
/// UDP 这么久还没回音，就同时试 TCP，先通的赢。
const TCP_AFTER: Duration = Duration::from_millis(1500);
/// 走着 TCP 时隔多久试一次 UDP，不通就加倍。
const UDP_AGAIN: (Duration, Duration) =
    if cfg!(test) { (Duration::from_secs(2), Duration::from_secs(4)) } else { (Duration::from_secs(15), Duration::from_secs(300)) };

async fn dialed(dial: Option<Dial>, server: SocketAddr) -> io::Result<Socket> {
    let dial = dial.ok_or(io::ErrorKind::Unsupported)?;
    tokio::time::sleep(TCP_AFTER).await;
    let s = tokio::time::timeout(Duration::from_secs(5), dial()).await??;
    Ok(Socket::Dialed(Dialed::new(s, server)?))
}

/// 先成的赢；都不成时报 UDP 那边的错。
async fn either<T>(udp: impl Future<Output = io::Result<T>>, tcp: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::pin!(udp, tcp);
    tokio::select! {
        r = &mut udp => match r {
            Ok(v) => Ok(v),
            Err(e) => tcp.await.map_err(|_| e),
        },
        r = &mut tcp => match r {
            Ok(v) => Ok(v),
            Err(_) => udp.await,
        },
    }
}

/// 依次试最多 [`MAX_TRIES`] 个，前一个还没结果就加下一个，返回先成的。出错不是因为超时的直接返回。
async fn first_of<T: Send + 'static, F: Future<Output = io::Result<T>> + Send + 'static>(mut next: impl FnMut() -> Option<F>) -> io::Result<T> {
    let mut running = tokio::task::JoinSet::new();
    let mut left = MAX_TRIES;
    loop {
        match (left > 0).then(&mut next).flatten() {
            Some(f) => {
                left -= 1;
                running.spawn(f);
            }
            None => left = 0,
        }
        let until = Instant::now() + NEXT_SOCKET;
        loop {
            let done = if left > 0 {
                match tokio::time::timeout_at(until, running.join_next()).await {
                    Ok(d) => d,
                    Err(_) => break,
                }
            } else {
                running.join_next().await
            };
            match done {
                Some(Ok(Err(e))) if e.kind() == io::ErrorKind::TimedOut => {}
                Some(Ok(r)) => return r,
                Some(Err(e)) => return Err(io::Error::other(e)),
                None if left > 0 => break,
                None => return Err(io::Error::new(io::ErrorKind::TimedOut, "tsubasa: no answer")),
            }
        }
    }
}

/// 给客户端的路径换套接字。服务端以路径上最新的包的来源为准，换了之后会自己跟过来。
#[derive(Clone)]
pub(super) struct Rebinder {
    core: Arc<Mutex<SessionCore>>,
    sockets: Arc<Sockets>,
    server: SocketAddr,
    make: Option<Make>,
    dial: Option<Dial>,
}

#[derive(Clone, Copy, PartialEq)]
enum Why {
    /// 设备换了网络。
    Moved,
    /// 没有回音。服务端有几个端口时换一个试试，原来的端口可能被封了。
    Dead,
    /// 走着 TCP，看看 UDP 通了没有。
    Back,
}

impl Rebinder {
    pub async fn rebind(&self) -> io::Result<()> {
        let mut all = tokio::task::JoinSet::new();
        for id in 0..self.sockets.len() as u8 {
            let me = self.clone();
            all.spawn(async move { me.replace(id, Why::Moved).await });
        }
        while let Some(r) = all.join_next().await {
            r.map_err(io::Error::other)??;
        }
        Ok(())
    }

    /// 换成一个试过能通的套接字。都不通就换成新的，等以后再说；只是想换回 UDP 时则不动。
    async fn replace(&self, id: u8, why: Why) -> io::Result<()> {
        let make = self.make.clone().ok_or(io::ErrorKind::Unsupported)?;
        let mut spare = Some(make()?);
        let udp = first_of(|| {
            let socket = spare.take().or_else(|| make().ok())?;
            Some(self.clone().answers(id, socket, why == Why::Dead))
        });
        // 还有别的路径通着就不必走 TCP
        let alone = !self.core.lock().await.paths.paths.iter().any(|p| p.id != id && p.active && p.peer_addr.is_some());
        let dial = self.dial.clone().filter(|_| why != Why::Back && alone);
        let tcp = async { self.clone().answers(id, dialed(dial, self.server).await?, false).await };
        let (socket, to) = match either(udp, tcp).await {
            Ok(w) => w,
            Err(e) if why == Why::Back => return Err(e),
            Err(_) => (make()?, self.server),
        };
        self.sockets.replace(id as usize, socket);
        let (i, _, wire) = {
            let mut core = self.core.lock().await;
            core.paths.paths[id as usize].peer_addr = Some(to);
            core.moved(id)
        };
        self.sockets.send(i, &wire, to).await?;
        Ok(())
    }

    /// 从这个套接字问一声，等到了服务端的回音就还给调用方。
    async fn answers(self, id: u8, socket: Socket, elsewhere: bool) -> io::Result<(Socket, SocketAddr)> {
        let (wire, to, out, session) = {
            let mut core = self.core.lock().await;
            let port = if elsewhere { core.server_ports.choose(&mut rand::rng()).copied() } else { None };
            let to = port.map(|p| SocketAddr::new(self.server.ip(), p)).or(core.paths.paths[id as usize].peer_addr).unwrap_or(self.server);
            let to = if socket.is_tcp() { self.server } else { to };
            let out = core.seal_frame(id, &Frame::Keepalive(KeepaliveKind::Empty)).2;
            (core.wire.clone(), to, out, core.session_id)
        };
        socket.send_to(&out, to).await?;
        let mut buf = vec![0; 4096];
        let answered = async {
            loop {
                let (n, from) = socket.recv_from(&mut buf).await?;
                if from == to && wire.open(&mut buf[..n]).is_some_and(|p| p.starts_with(&session.to_be_bytes())) {
                    return io::Result::Ok(());
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(1), answered).await??;
        Ok((socket, to))
    }

    /// 系统现在会从哪个地址去服务端。
    fn route(&self) -> Option<IpAddr> {
        let any = if self.server.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let s = std::net::UdpSocket::bind(any).ok()?;
        s.connect(self.server).ok()?;
        Some(s.local_addr().ok()?.ip())
    }

    /// 断了的路径换套接字，连着不通就越换越慢；`follow` 时系统换了网络也全部换掉。
    async fn watch(self, follow: bool) {
        if self.make.is_none() {
            return;
        }
        let mut route = follow.then(|| self.route()).flatten();
        let mut next = vec![(Instant::now(), Duration::from_secs(1)); self.sockets.len()];
        let mut dead: Vec<u8> = Vec::new();
        // 走着 TCP 的路径下次何时试 UDP、之后再隔多久
        let mut back: Vec<Option<(Instant, Duration)>> = vec![None; self.sockets.len()];
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tick.tick().await;
            if follow
                && let Some(now) = self.route()
                && route.replace(now) != Some(now)
            {
                let _ = self.rebind().await;
                continue;
            }
            {
                let mut core = self.core.lock().await;
                dead.append(&mut core.dead);
                dead.sort_unstable();
                dead.dedup();
                dead.retain(|&id| !core.paths.paths[id as usize].active);
            }
            let now = Instant::now();
            for id in std::mem::take(&mut dead) {
                let (at, wait) = &mut next[id as usize];
                if now < *at {
                    dead.push(id);
                    continue;
                }
                // 上次换过之后好了一阵的，从头算
                *wait = if now - *at > Duration::from_secs(60) { Duration::from_secs(1) } else { (*wait * 2).min(Duration::from_secs(30)) };
                *at = now + *wait;
                let _ = self.replace(id, Why::Dead).await;
            }
            for (id, plan) in back.iter_mut().enumerate() {
                if !self.sockets.get(id).is_tcp() {
                    *plan = None;
                    continue;
                }
                let (at, wait) = plan.get_or_insert((now + UDP_AGAIN.0, UDP_AGAIN.0));
                if now >= *at {
                    let _ = self.replace(id as u8, Why::Back).await;
                    *wait = (*wait * 2).min(UDP_AGAIN.1);
                    *at = Instant::now() + *wait;
                }
            }
        }
    }
}

/// Tsubasa 客户端会话。
pub struct TsubasaClient {
    _tasks: tokio::task::JoinSet<()>,
    rebinder: Rebinder,
    core: Arc<Mutex<SessionCore>>,
    path: Arc<Path>,
    pub(super) stripes: bool,
    sockets: Arc<Sockets>,
    rx_app: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl TsubasaClient {
    /// 连接到 Tsubasa 服务端（支持多路径 socket）。
    /// 设备换了网络、或线路断了会自动换套接字，会话不断。
    pub async fn connect(server_addr: SocketAddr, cfg: TsubasaConfig) -> io::Result<Self> {
        let any: SocketAddr = if server_addr.is_ipv6() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
        let client = Self::connect_over(
            server_addr,
            cfg,
            Maker::Any(Arc::new(move || Socket::bind(any))),
            Some(Arc::new(move || Box::pin(TcpStream::connect(server_addr)))),
        )
        .await?;
        Ok(client)
    }

    /// 套接字由调用方的 `make` 造（比如绑到指定网卡），建连时造 `cfg.paths` 个，线路断了会再造新的来换。
    /// 设备换了网络时调用 [`Self::rebind`]。
    pub async fn connect_with(
        server_addr: SocketAddr,
        cfg: TsubasaConfig,
        make: impl Fn() -> io::Result<UdpSocket> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Self::connect_over(server_addr, cfg, Maker::Given(Arc::new(move || make().map(Socket::Udp))), None).await
    }

    /// 同 [`Self::connect_with`]，另外给出怎样连一条到服务端的 TCP：UDP 不通时改走它，通了再换回来。
    pub async fn connect_with_tcp<F>(
        server_addr: SocketAddr,
        cfg: TsubasaConfig,
        make: impl Fn() -> io::Result<UdpSocket> + Send + Sync + 'static,
        dial: impl Fn() -> F + Send + Sync + 'static,
    ) -> io::Result<Self>
    where
        F: Future<Output = io::Result<TcpStream>> + Send + 'static,
    {
        Self::connect_over(server_addr, cfg, Maker::Given(Arc::new(move || make().map(Socket::Udp))), Some(Arc::new(move || Box::pin(dial())))).await
    }

    /// 服务端报来的真实端口会让测试绕过中间的转发。
    #[cfg(test)]
    pub(super) async fn forget_ports(&self) {
        self.core.lock().await.server_ports.clear();
    }

    /// 现在是不是走着 TCP。
    pub fn over_tcp(&self) -> bool {
        (0..self.sockets.len()).any(|i| self.sockets.get(i).is_tcp())
    }

    /// 用调用方准备好的套接字建连，数量要等于 `cfg.paths`。套接字固定，线路断了不会自己换；要能换用 [`Self::connect_with`]。
    pub async fn connect_with_sockets(server_addr: SocketAddr, cfg: TsubasaConfig, sockets: Vec<UdpSocket>) -> io::Result<Self> {
        Self::connect_over(server_addr, cfg, Maker::Fixed(sockets.into_iter().map(Socket::Udp).collect()), None).await
    }

    /// 给每条路径换一个新套接字：设备换了网络时调用，会话不断。
    pub async fn rebind(&self) -> io::Result<()> {
        self.rebinder.rebind().await
    }

    pub(super) fn rebinder(&self) -> Rebinder {
        self.rebinder.clone()
    }

    async fn open_plain(socket: &Socket, server_addr: SocketAddr, cfg: TsubasaConfig) -> io::Result<SessionCore> {
        let wire = Wire::obfs(&cfg);
        let caps = offered(&cfg);

        // 握手重试（指数退避：250ms, 500ms, 1s, 2s, 4s）
        let mut wait_ms = 250u64;
        let mut keys_opt = None;
        // 发过的每一次都留着：时延比重发间隔长时，先到的是前面某次的应答
        let mut asked = Vec::new();
        let mut buf = vec![0u8; 2048];

        for _attempt in 0..5 {
            let (attempt, init_pkt) = match cfg.inbound_psk {
                Some(ipsk) => build_handshake_init_eih(&ipsk, &cfg.psk, caps),
                None => build_handshake_init(&cfg.psk, caps),
            };
            asked.push(attempt);
            socket.send_to(&wire.wrap(init_pkt), server_addr).await?;

            let deadline = tokio::time::sleep(Duration::from_millis(wait_ms));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    res = socket.recv_from(&mut buf) => {
                        let (n, from) = res?;
                        if from != server_addr {
                            continue;
                        }
                        let Some(raw) = wire.open(&mut buf[..n]) else { continue };
                        if let Some(k) = asked.iter().find_map(|a| parse_handshake_response(&cfg.psk, a, raw)) {
                            keys_opt = Some(k);
                            break;
                        }
                    }
                }
            }
            if keys_opt.is_some() {
                break;
            }
            wait_ms = (wait_ms * 2).min(2000);
        }

        let keys = keys_opt.ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "tsubasa handshake timed out"))?;
        Ok(SessionCore::new(true, keys, server_addr, cfg, wire))
    }

    /// 装成浏览器打开 `name`。没回音时重发的间隔也照浏览器的来。
    async fn open_quic(socket: &Socket, server_addr: SocketAddr, cfg: TsubasaConfig, name: &str) -> io::Result<SessionCore> {
        if name.is_empty() || name.len() > 100 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "look: not a host name"));
        }
        let mut opening = Opening::new(name, &cfg.psk, cfg.inbound_psk.as_ref(), offered(&cfg));
        let mut buf = vec![0u8; 2048];
        for wait in [300, 600, 1200, 1200, 1200, 1200] {
            for d in opening.flight() {
                socket.send_to(&d, server_addr).await?;
            }
            let until = Instant::now() + Duration::from_millis(wait);
            while let Ok(got) = tokio::time::timeout_at(until, socket.recv_from(&mut buf)).await {
                let (n, from) = got?;
                if from != server_addr {
                    continue;
                }
                if let Some(o) = opening.on_datagram(&buf[..n]) {
                    socket.send_to(&opening.farewell(&o.look), server_addr).await?;
                    return Ok(SessionCore::new(true, o.keys, server_addr, cfg, Wire::Quic(o.look)).with_hybrid(o.hybrid));
                }
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "tsubasa handshake timed out"))
    }

    pub(super) async fn connect_over(server_addr: SocketAddr, cfg: TsubasaConfig, maker: Maker, dial: Option<Dial>) -> io::Result<Self> {
        let dial = dial.filter(|_| cfg.tcp);
        let num_paths = cfg.paths.clamp(1, MAX_PATHS);
        let (mut sockets, make, follow) = match maker {
            Maker::Fixed(s) => (s, None, false),
            Maker::Given(m) => ((0..num_paths).map(|_| m()).collect::<io::Result<_>>()?, Some(m), false),
            Maker::Any(m) => ((0..num_paths).map(|_| m()).collect::<io::Result<_>>()?, Some(m), true),
        };
        if sockets.len() != num_paths {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "wrong socket count"));
        }
        let mut tasks = tokio::task::JoinSet::new();
        let mut first = Some(sockets.remove(0));
        let open = move |socket: Socket, cfg: TsubasaConfig| async move {
            let core = match cfg.look.clone() {
                Some(name) => Self::open_quic(&socket, server_addr, cfg, &name).await?,
                None => Self::open_plain(&socket, server_addr, cfg).await?,
            };
            io::Result::Ok((socket, core))
        };
        let udp = first_of(|| {
            let socket = first.take().or_else(|| make.as_ref()?().ok())?;
            Some(open(socket, cfg.clone()))
        });
        let tcp = async { open(dialed(dial.clone(), server_addr).await?, cfg.clone()).await };
        let (socket, mut core_state) = either(udp, tcp).await?;
        sockets.insert(0, socket);
        let wire = core_state.wire.clone();
        // 初始化客户端多路径
        for (pid, path) in core_state.paths.paths.iter_mut().enumerate().take(num_paths).skip(1) {
            path.peer_addr = Some(server_addr);
            path.local_socket_idx = pid;
            path.active = true;
        }
        let pq_flight = core_state.build_pq_flight();
        let ports_query = core_state.seal_frame(0, &Frame::PortsQuery { carry: num_paths as u8 });

        let (path, stripes) = (core_state.account.clone(), core_state.stripes);
        let core = Arc::new(Mutex::new(core_state));
        let sockets = Arc::new(Sockets::new(sockets));

        for (sidx, peer, wire) in pq_flight {
            if let Some(addr) = peer {
                let _ = sockets.send(sidx, &wire, addr).await;
            }
        }
        let _ = sockets.send(0, &ports_query.2, server_addr).await;

        let (tx_app, rx_app) = mpsc::channel(1024);

        // 为每个 socket 启动接收任务
        for sock_idx in 0..sockets.len() {
            let core_c = core.clone();
            let sockets_c = sockets.clone();
            let tx_c = tx_app.clone();
            let wire_c = wire.clone();
            let mut rx = sockets.receiver(sock_idx);
            tasks.spawn(async move {
                let mut rbuf = vec![0u8; 4096];
                loop {
                    let res = tokio::select! {
                        r = rx.recv_from(&mut rbuf) => r,
                        // 会话句柄已丢弃：结束任务，放掉套接字
                        _ = tx_c.closed() => return,
                    };
                    // UDP 上的错误多是某次发送的 ICMP 回应（如对端端口不可达），不代表套接字坏了
                    let Ok((n, from)) = res else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    };
                    let Some(raw) = wire_c.open(&mut rbuf[..n]) else { continue };
                    let (deliveries, replies) = {
                        let mut g = core_c.lock().await;
                        g.handle_packet(raw, from, sock_idx)
                    };
                    for d in deliveries {
                        if tx_c.send(d).await.is_err() {
                            return;
                        }
                    }
                    for (sidx, peer, pkt) in replies {
                        let addr = peer.unwrap_or(server_addr);
                        let _ = sockets_c.send(sidx, &pkt, addr).await;
                    }
                }
            });
        }

        // 周期性维护任务
        {
            let core_c = core.clone();
            let sockets_c = sockets.clone();
            let tx_c = tx_app;
            tasks.spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(10));
                loop {
                    interval.tick().await;
                    if tx_c.is_closed() {
                        return;
                    }
                    let (deliveries, outgoing) = {
                        let mut g = core_c.lock().await;
                        g.poll_periodic()
                    };
                    for d in deliveries {
                        if tx_c.send(d).await.is_err() {
                            return;
                        }
                    }
                    for (sidx, peer, pkt) in outgoing {
                        let addr = peer.unwrap_or(server_addr);
                        let _ = sockets_c.send(sidx, &pkt, addr).await;
                    }
                }
            });
        }

        let rebinder = Rebinder { core: core.clone(), sockets: sockets.clone(), server: server_addr, make, dial };
        tasks.spawn(rebinder.clone().watch(follow));

        // 后量子密钥交换完成前不能发业务数据，等它完成再返回
        tokio::time::timeout(Duration::from_secs(5), async {
            while !core.lock().await.is_pq_ready() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Tsubasa PQ handshake timed out"))?;
        Ok(Self { _tasks: tasks, core, path, stripes, sockets, rebinder, rx_app: Mutex::new(rx_app) })
    }

    /// 闲置时发一个保活包，对端会应答；太久没有任何回音则返回 `TimedOut`。每隔几秒调用一次。
    pub(super) async fn check_liveness(&self) -> io::Result<()> {
        let (idx, peer, wire) = {
            let mut core = self.core.lock().await;
            let idle = core.last_rx.elapsed();
            if idle >= Duration::from_secs(40) {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "Tsubasa peer stopped responding"));
            }
            // NAT 的 UDP 映射常见 30 秒过期
            if idle < Duration::from_secs(20) {
                return Ok(());
            }
            let main = core.main_path;
            core.seal_frame(main, &Frame::Keepalive(KeepaliveKind::Empty))
        };
        if let Some(addr) = peer {
            self.sockets.send(idx, &wire, addr).await?;
        }
        Ok(())
    }

    /// 发送一个应用层 UDP 数据报。
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        let outgoing = self.core.lock().await.send_datagram(data, true);
        send_packets(&self.sockets, outgoing).await
    }

    /// 交给可靠流层使用：收到就递交，不为缺口等待；缺的由流层重传，不再另外用 HARQ 补一遍。
    pub(super) async fn stream_mode(&self) {
        let mut core = self.core.lock().await;
        core.reorder.disable();
        core.cfg.harq = false;
        if core.stripes {
            // 条带自己有冗余
            core.cfg.fec = false;
        }
    }

    /// 替流层发一个包。`data` 表示里面是数据；确认之类不占发送窗口。
    pub(super) async fn send_stream(&self, pkt: &[u8], data: bool) -> io::Result<()> {
        let outgoing = {
            let mut core = self.core.lock().await;
            core.send_datagram(pkt, data)
        };
        send_packets(&self.sockets, outgoing).await
    }

    pub(super) fn path(&self) -> Arc<Path> {
        self.path.clone()
    }

    /// 接收一个已解密、纠错并重排后的应用层 UDP 数据报。
    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        let mut rx = self.rx_app.lock().await;
        rx.recv().await.ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "tsubasa session closed"))
    }
}

/// 服务端单客户端会话句柄。
pub struct TsubasaServerStream {
    user_id: u64,
    session_id: u32,
    peer_addr: SocketAddr,
    core: Arc<Mutex<SessionCore>>,
    path: Arc<Path>,
    pub(super) stripes: bool,
    sockets: Arc<Sockets>,
    rx_app: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl TsubasaServerStream {
    pub fn user_id(&self) -> u64 {
        self.user_id
    }

    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        let outgoing = self.core.lock().await.send_datagram(data, true);
        send_packets(&self.sockets, outgoing).await
    }

    /// 交给可靠流层使用：收到就递交，不为缺口等待；缺的由流层重传，不再另外用 HARQ 补一遍。
    pub(super) async fn stream_mode(&self) {
        let mut core = self.core.lock().await;
        core.reorder.disable();
        core.cfg.harq = false;
        if core.stripes {
            // 条带自己有冗余
            core.cfg.fec = false;
        }
    }

    /// 替流层发一个包。`data` 表示里面是数据；确认之类不占发送窗口。
    pub(super) async fn send_stream(&self, pkt: &[u8], data: bool) -> io::Result<()> {
        let outgoing = {
            let mut core = self.core.lock().await;
            core.send_datagram(pkt, data)
        };
        send_packets(&self.sockets, outgoing).await
    }

    pub(super) fn path(&self) -> Arc<Path> {
        self.path.clone()
    }

    pub async fn recv(&self) -> Option<Vec<u8>> {
        self.rx_app.lock().await.recv().await
    }
}

/// 握手之后客户端一直没用的会话留这么久。
const UNUSED_FOR: Duration = Duration::from_secs(10);

struct ServerSessionEntry {
    core: Arc<Mutex<SessionCore>>,
    tx_app: mpsc::Sender<Vec<u8>>,
    /// 客户端还没在这个会话上发过东西。它可能重发过握手、用的是另一个应答；等它真用了再交给应用。
    unused: Option<(SocketAddr, TsubasaServerStream)>,
}

#[derive(Clone)]
struct UserRegistry {
    inbound_psk: [u8; 32],
    by_tag: HashMap<[u8; 8], (u64, [u8; 32])>,
    users: Vec<(u64, [u8; 32])>,
}

impl UserRegistry {
    fn new(inbound_psk: [u8; 32], entries: Vec<(u64, [u8; 32])>) -> Self {
        let mut by_tag = HashMap::with_capacity(entries.len());
        for &(uid, psk) in &entries {
            by_tag.insert(user_hint_tag(&psk), (uid, psk));
        }
        let mut users = entries;
        if !users.iter().any(|&(uid, _)| uid == 0) {
            users.push((0, inbound_psk));
        }
        Self { inbound_psk, by_tag, users }
    }

    /// QUIC 样子的握手：是哪个用户，和客户端的能力。
    fn admit(&self, hello: &Hello, now: u64) -> Option<(u64, [u8; 32], u64)> {
        let hinted = self.by_tag.get(&hello.tag(&self.inbound_psk));
        hinted.into_iter().chain(&self.users).find_map(|&(uid, psk)| Some((uid, psk, hello.authenticate(&psk, now)?)))
    }

    fn authenticate(&self, raw: &[u8], now: u64) -> Option<(u64, [u8; 32], ParsedInit)> {
        if let Some((tag, body)) = unmask_eih_tag(&self.inbound_psk, raw)
            && let Some(&(uid, psk)) = self.by_tag.get(&tag)
            && let Some(init) = parse_handshake_init(&psk, body, now)
        {
            return Some((uid, psk, init));
        }
        for &(uid, psk) in &self.users {
            if let Some(init) = parse_handshake_init(&psk, raw, now) {
                return Some((uid, psk, init));
            }
        }
        None
    }
}

/// Tsubasa 多客户端、多端口 UDP 服务端。
/// 丢弃时停掉收包任务和全部会话：会话流随即结束（`recv` 返回 `None`），
/// 应用手里的 `TsubasaServerStream` 也都放掉后，监听端口随之释放，可以立刻用新配置重新绑定。
pub struct TsubasaServer {
    rx_accept: Mutex<mpsc::Receiver<TsubasaServerStream>>,
    closed: Arc<AtomicBool>,
    recv_tasks: Vec<AbortHandle>,
    registry: Arc<std::sync::RwLock<UserRegistry>>,
}

/// QUIC 样子的会话，按连接编号找。
type Cids = Arc<std::sync::Mutex<HashMap<Cid, (u32, Short)>>>;

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 开新会话要用的东西。
struct Host {
    cfg: TsubasaConfig,
    ports: Vec<u16>,
    sockets: Arc<Sockets>,
    sessions: Arc<Mutex<HashMap<u32, ServerSessionEntry>>>,
    cids: Cids,
    closed: Arc<AtomicBool>,
}

impl Host {
    /// 0 是握手；混淆的包可能以 TLS 记录头 17 03 03 开头，避开免得认错。
    fn new_id(&self) -> u32 {
        loop {
            let id = rand::rng().random::<u32>();
            if id != 0 && id >> 8 != 0x170303 {
                return id;
            }
        }
    }

    /// 开始一个会话。客户端用了它才交给应用。
    async fn start(&self, mut core: SessionCore, user_id: u64, from: SocketAddr, sock_idx: usize) {
        let sid = core.session_id;
        core.paths.paths[0].local_socket_idx = sock_idx;
        core.server_ports = self.ports.clone();
        let ids = if let Wire::Quic(q) = &core.wire { q.cids.to_vec() } else { Vec::new() };
        let (path, stripes) = (core.account.clone(), core.stripes);
        let core = Arc::new(Mutex::new(core));
        let (tx_app, rx_app) = mpsc::channel(4096);
        let stream = TsubasaServerStream {
            user_id,
            session_id: sid,
            peer_addr: from,
            core: core.clone(),
            path,
            stripes,
            sockets: self.sockets.clone(),
            rx_app: Mutex::new(rx_app),
        };
        let entry = ServerSessionEntry { core: core.clone(), tx_app: tx_app.clone(), unused: Some((from, stream)) };
        self.sessions.lock().await.insert(sid, entry);

        let (sockets, sessions, cids, closed) = (self.sockets.clone(), self.sessions.clone(), self.cids.clone(), self.closed.clone());
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(10));
            loop {
                interval.tick().await;
                // 服务端或会话句柄已丢弃：结束会话，放掉套接字
                if closed.load(Ordering::Relaxed) || tx_app.is_closed() {
                    break;
                }
                let (deliveries, outgoing, expired) = {
                    let mut g = core.lock().await;
                    let (d, o) = g.poll_periodic();
                    let limit = if g.paths.paths[0].rx_packets == 0 { UNUSED_FOR } else { Duration::from_secs(180) };
                    (d, o, g.last_rx.elapsed() > limit)
                };
                if expired {
                    break;
                }
                for d in deliveries {
                    let _ = tx_app.try_send(d);
                }
                for (sidx, peer, pkt) in outgoing {
                    if let Some(addr) = peer {
                        let _ = sockets.send(sidx, &pkt, addr).await;
                    }
                }
            }
            sessions.lock().await.remove(&sid);
            let mut cids = lock(&cids);
            for id in ids {
                cids.remove(&id);
            }
        });
    }
}

impl Drop for TsubasaServer {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Relaxed);
        for t in &self.recv_tasks {
            t.abort();
        }
    }
}

impl TsubasaServer {
    /// 绑定一个或多个 UDP 监听地址（支持端口范围如 `:15300-15307`）。
    /// 配置（PSK、混淆等）在绑定时固定；要换配置，丢弃旧服务端后重新绑定。
    pub async fn bind(listen_addrs: Vec<SocketAddr>, cfg: TsubasaConfig) -> io::Result<Self> {
        Self::bind_multi(listen_addrs, cfg, Vec::new()).await
    }

    /// 绑定服务端并初始化多用户密钥表（支持 O(1) EIH 提示查找及独立用户密码）。
    pub async fn bind_multi(listen_addrs: Vec<SocketAddr>, cfg: TsubasaConfig, users: Vec<(u64, [u8; 32])>) -> io::Result<Self> {
        if listen_addrs.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "at least one listen address required"));
        }
        let mut sockets = Vec::with_capacity(listen_addrs.len());
        for addr in listen_addrs {
            sockets.push(Socket::bind(addr)?);
        }
        if cfg.tcp {
            for i in 0..sockets.len() {
                // 端口号可能被别的程序的 TCP 占着：只收 UDP
                if let Ok(hub) = Hub::bind(sockets[i].local_addr()?, cfg.site.clone()) {
                    sockets.push(Socket::Hub(hub));
                }
            }
        }
        Self::serve(sockets, cfg, users)
    }

    pub(super) fn serve(sockets: Vec<Socket>, cfg: TsubasaConfig, users: Vec<(u64, [u8; 32])>) -> io::Result<Self> {
        let ports = sockets.iter().filter(|s| !matches!(s, Socket::Hub(_))).map(|s| s.local_addr().map(|a| a.port())).collect::<io::Result<Vec<_>>>()?;
        let sockets = Arc::new(Sockets::new(sockets));
        let sessions: Arc<Mutex<HashMap<u32, ServerSessionEntry>>> = Arc::new(Mutex::new(HashMap::new()));
        let replay = Arc::new(Mutex::new(HandshakeReplayCache::new()));
        // 混不混淆由客户端决定，两种都认，按它用的那种回
        let obfs = Obfuscator::new(&cfg.psk, cfg.prefix_style);
        let (tx_accept, rx_accept) = mpsc::channel(128);
        let closed = Arc::new(AtomicBool::new(false));
        let mut recv_tasks = Vec::with_capacity(sockets.len());
        let registry = Arc::new(std::sync::RwLock::new(UserRegistry::new(cfg.psk, users)));
        let cids: Cids = Arc::default();
        let (site, budget) = (Site::default(), Arc::new(Budget::new()));
        if let Some(name) = cfg.site.clone() {
            recv_tasks.push(tokio::spawn(site.clone().follow(name)).abort_handle());
        }

        for sock_idx in 0..sockets.len() {
            let sockets_c = sockets.clone();
            let sessions_c = sessions.clone();
            let replay_c = replay.clone();
            let cids_c = cids.clone();
            let obfs_c = obfs.clone();
            let tx_accept_c = tx_accept.clone();
            let registry_c = registry.clone();
            let mut door = Door::new(site.clone(), budget.clone(), sockets.clone(), sock_idx);
            let host = Host {
                cfg: cfg.clone(),
                ports: ports.clone(),
                sockets: sockets.clone(),
                sessions: sessions.clone(),
                cids: cids.clone(),
                closed: closed.clone(),
            };

            let mut rx = sockets.receiver(sock_idx);
            let task = tokio::spawn(async move {
                let mut rbuf = vec![0u8; 4096];
                let mut tick = tokio::time::interval(TICK);
                loop {
                    let got = tokio::select! {
                        r = rx.recv_from(&mut rbuf) => r,
                        _ = tick.tick() => {
                            for (to, flight) in door.tick() {
                                for d in flight {
                                    let _ = sockets_c.send(sock_idx, &d, to).await;
                                }
                            }
                            continue;
                        }
                    };
                    // 某次发送引来的 ICMP 错误会从这里冒出来，不能因此停掉整个端口
                    let Ok((n, from)) = got else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    };
                    let Some(&[b0, b1, b2, b3]) = rbuf[..n].first_chunk::<4>() else { continue };
                    let plain = [b0, b1, b2, b3] == [0; 4] || sessions_c.lock().await.contains_key(&u32::from_be_bytes([b0, b1, b2, b3]));
                    // QUIC 样子的：短包头按连接编号认会话，长包头是握手
                    let look = short_cid(&rbuf[..n]).filter(|_| !plain).and_then(|c| lock(&cids_c).get(&c).cloned());
                    if !plain && look.is_none() && b0 & 0x80 != 0 {
                        match door.on_long(from, &rbuf[..n]) {
                            Visit::Hello(hello) => {
                                let now = unix_now_secs();
                                let auth = registry_c.read().unwrap().admit(&hello, now);
                                let fresh = auth.is_some() && replay_c.lock().await.check_and_insert(hello.eph, now);
                                let id = host.new_id();
                                let opened = match auth.filter(|_| fresh) {
                                    Some((uid, psk, caps)) => door
                                        .admitted(from)
                                        .and_then(|(dcid, seen)| hello.accept(&psk, caps & offered(&host.cfg), id, &dcid).map(|(o, r)| (uid, o, r, seen))),
                                    None => {
                                        door.stranger(from);
                                        None
                                    }
                                };
                                if let Some((uid, o, mut reply, seen)) = opened {
                                    // 会话先备好，再应答
                                    lock(&host.cids).extend(o.look.cids.iter().map(|c| (*c, (id, o.look.clone()))));
                                    let core = SessionCore::new(false, o.keys, from, host.cfg.clone(), Wire::Quic(o.look)).with_hybrid(o.hybrid);
                                    host.start(core, uid, from, sock_idx).await;
                                    for d in reply.flight(seen) {
                                        let _ = sockets_c.send(sock_idx, &d, from).await;
                                    }
                                    door.welcome(from, reply);
                                }
                            }
                            Visit::Again(flight) => {
                                for d in flight {
                                    let _ = sockets_c.send(sock_idx, &d, from).await;
                                }
                            }
                            Visit::Handled => {}
                        }
                        continue;
                    }
                    let raw = if plain {
                        &mut rbuf[..n]
                    } else if let Some((id, look)) = look {
                        match look.open(&mut rbuf[..n]) {
                            Some(v) if v[..4] == id.to_be_bytes() => v,
                            _ => continue,
                        }
                    } else {
                        door.on_other(from, &rbuf[..n]);
                        match obfs_c.unwrap_in_place(&mut rbuf[..n]) {
                            Some(v) => v,
                            None => continue,
                        }
                    };

                    // 1. 握手请求（前 4 字节为 0）
                    if raw.len() >= HANDSHAKE_MIN_LEN && raw[..4] == [0, 0, 0, 0] {
                        let now = unix_now_secs();
                        let auth = {
                            let rg = registry_c.read().unwrap();
                            rg.authenticate(raw, now)
                        };
                        let Some((user_id, matched_psk, init)) = auth else {
                            continue; // 抗探测静默丢弃
                        };
                        {
                            let mut rg = replay_c.lock().await;
                            if !rg.check_and_insert(init.eph_c_pk, now) {
                                continue;
                            }
                        }
                        let sid = host.new_id();
                        let server_caps = offered(&host.cfg);
                        match build_handshake_response(&matched_psk, &init, server_caps, sid) {
                            Ok((keys, resp_pkt)) => {
                                let wire = if plain { resp_pkt } else { obfs_c.wrap(&resp_pkt) };
                                let _ = sockets_c.send(sock_idx, &wire, from).await;

                                let wire = if plain { Wire::Plain } else { Wire::Obfs(obfs_c.clone()) };
                                host.start(SessionCore::new(false, keys, from, host.cfg.clone(), wire), user_id, from, sock_idx).await;
                            }
                            Err((_, _, refuse_pkt)) => {
                                let wire = if plain { refuse_pkt } else { obfs_c.wrap(&refuse_pkt) };
                                let _ = sockets_c.send(sock_idx, &wire, from).await;
                            }
                        }
                        continue;
                    }

                    // 2. 数据包路由到对应 session_id
                    if raw.len() < PACKET_OVERHEAD {
                        continue;
                    }
                    let sid = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                    let entry_opt = {
                        let sg = sessions_c.lock().await;
                        sg.get(&sid).map(|e| (e.core.clone(), e.tx_app.clone()))
                    };
                    let Some((core_arc, tx_app)) = entry_opt else {
                        continue;
                    };

                    let (deliveries, replies, first) = {
                        let mut g = core_arc.lock().await;
                        let before = g.paths.paths[0].rx_packets;
                        let (d, r) = g.handle_packet(raw, from, sock_idx);
                        (d, r, before == 0 && g.paths.paths[0].rx_packets > 0)
                    };
                    if first {
                        let mut sg = sessions_c.lock().await;
                        let used = sg.get_mut(&sid).and_then(|e| e.unused.take());
                        if let Some((peer, stream)) = used {
                            // 同一个客户端重发握手留下的其他会话，不会再用了
                            sg.retain(|_, e| e.unused.as_ref().is_none_or(|(p, _)| *p != peer));
                            // 排队的新会话太多：放弃这个，客户端会重新握手
                            let _ = tx_accept_c.try_send(stream);
                        }
                    }
                    // 应用来不及收就丢，和线路丢包一样；等它会卡住同端口的所有会话
                    for d in deliveries {
                        let _ = tx_app.try_send(d);
                    }
                    for (sidx, peer, pkt) in replies {
                        if let Some(addr) = peer {
                            let _ = sockets_c.send(sidx, &pkt, addr).await;
                        }
                    }
                }
            });
            recv_tasks.push(task.abort_handle());
        }

        Ok(Self { rx_accept: Mutex::new(rx_accept), closed, recv_tasks, registry })
    }

    /// 热更新多用户密钥列表，不断开现有会话。
    pub fn set_users(&self, users: Vec<(u64, [u8; 32])>) {
        let mut guard = self.registry.write().unwrap();
        *guard = UserRegistry::new(guard.inbound_psk, users);
    }

    /// 等待并接受下一个通过认证的客户端会话。
    pub async fn accept(&self) -> io::Result<TsubasaServerStream> {
        self.rx_accept.lock().await.recv().await.ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "tsubasa server closed"))
    }
}
