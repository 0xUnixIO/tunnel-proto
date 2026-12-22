//! Tsubasa 异步会话层：`TsubasaClient` 与 `TsubasaServer`（多路径、FEC+HARQ、Drop-Window 探测、PQ 升级）。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rand::RngExt;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio::task::AbortHandle;

use super::calib::Calibrator;
use super::crypto::{CAP_PQ, CachedAeadKey, HandshakeReplayCache, PACKET_OVERHEAD, derive_psk, unix_now_secs, unpack_counter};
use super::fec::{FecDecoder, FecEncoder, adaptive_repairs};
use super::frame::{FECCFG_FLAG_HARQ, FragReassembler, Frame, KeepaliveKind};
use super::handshake::{
    HANDSHAKE_MAX_LEN, HANDSHAKE_MIN_LEN, KEM_CHUNK_LEN, MLKEM_CT_LEN, MLKEM_EK_LEN, ParsedInit, SessionKeys, build_handshake_init, build_handshake_init_eih,
    build_handshake_response, derive_pq_keys, mlkem_decapsulate, mlkem_encapsulate, mlkem_keygen, parse_handshake_init, parse_handshake_response,
    unmask_eih_tag, user_hint_tag,
};
use super::obfs::{OBFS_OVERHEAD, Obfuscator, PrefixStyle};
use super::paths::{MAX_PATHS, PathTable};
use super::reorder::{DEFAULT_REORDER_HOLD, ReorderBuffer};
use super::shaping::{ShapeConfig, ShapingPolicy};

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
    pub obfs: bool,
    pub prefix_style: PrefixStyle,
    pub pq: bool,
    pub calibrate: bool,
    pub shaping_policy: ShapingPolicy,
    pub initial_shape: ShapeConfig,
    pub paths: usize,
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
            pq: true,
            calibrate: true,
            shaping_policy: ShapingPolicy::Auto,
            initial_shape: ShapeConfig::default(),
            paths: 1,
        }
    }
}

/// 套接字缓冲想要的大小。系统默认约 200 KB，只够存两百来个包，一次突发就会丢；
/// 实际能给多少受系统上限（Linux 的 `net.core.rmem_max`）限制。
const SOCKET_BUFFER: usize = 4 << 20;

fn grow_buffers(s: &UdpSocket) {
    let s = socket2::SockRef::from(s);
    let _ = s.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = s.set_send_buffer_size(SOCKET_BUFFER);
}

/// 依次发出，返回第一个之外的字节数。
async fn send_packets(sockets: &[UdpSocket], packets: Vec<OutgoingPacket>) -> io::Result<usize> {
    let mut extra = 0;
    for (i, (sidx, peer, pkt)) in packets.into_iter().enumerate() {
        if let Some(addr) = peer {
            sockets[sidx % sockets.len()].send_to(&pkt, addr).await?;
        }
        if i > 0 {
            extra += pkt.len();
        }
    }
    Ok(extra)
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

/// 协议会话核心状态机（客户端与服务端共用）。
struct SessionCore {
    is_client: bool,
    session_id: u32,
    cfg: TsubasaConfig,
    obfs: Option<Obfuscator>,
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
    tx_seq: u32,
    next_msg_id: u16,
    peer_repairs: usize,
    peer_harq: bool,
    /// 线路正在排队：此时丢包是塞出来的，加冗余只会更塞。
    congested: bool,
    last_fec_flush: Instant,
    last_periodic: Instant,
    last_rx: Instant,
    server_ports: Vec<u16>,
}

impl SessionCore {
    fn new(is_client: bool, keys: SessionKeys, initial_peer: SocketAddr, cfg: TsubasaConfig) -> Self {
        let mut shape = cfg.initial_shape;
        shape.outer_overhead = if cfg.obfs { OBFS_OVERHEAD as u16 } else { 0 };
        let obfs = cfg.obfs.then(|| Obfuscator::new(&cfg.psk, cfg.prefix_style));

        let (tx0, rx0) = if is_client { (keys.key_c2s, keys.key_s2c) } else { (keys.key_s2c, keys.key_c2s) };
        let pq = keys.chain.map(|chain| if is_client { PqExchangeState::new_client(chain) } else { PqExchangeState::new_server(chain) });

        let calibrator = if is_client && cfg.calibrate { Some(Calibrator::new(shape.effective_largest() as u16)) } else { None };

        Self {
            is_client,
            session_id: keys.session_id,
            obfs,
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
            tx_seq: 0,
            next_msg_id: 1,
            peer_repairs: cfg.fec_min,
            peer_harq: cfg.harq,
            congested: false,
            last_fec_flush: Instant::now(),
            last_periodic: Instant::now(),
            last_rx: Instant::now(),
            server_ports: Vec::new(),
            cfg,
        }
    }

    fn is_pq_ready(&self) -> bool {
        self.pq.as_ref().is_none_or(|p| p.completed)
    }

    /// 封包单个帧为可发送的线缆字节（含整形填充、AEAD 与可选混淆）。
    fn seal_frame(&mut self, path_id: u8, frame: &Frame) -> OutgoingPacket {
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
        let wire = match &self.obfs {
            Some(o) => o.wrap(&pkt),
            None => pkt,
        };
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
    fn send_datagram(&mut self, data: &[u8]) -> Vec<OutgoingPacket> {
        if !self.is_pq_ready() {
            // PQ 未完成前不发送业务帧（PROTOCOL.md 第 6 节）
            return Vec::new();
        }
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let frames = self.shape.packetize_datagram(seq, &mut self.next_msg_id, data, self.cfg.shaping_policy);
        let path_id = self.paths.best_path_id();
        let mut out = Vec::new();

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
        out
    }

    fn flush_fec_inner(&mut self, path_id: u8) -> Vec<OutgoingPacket> {
        let k = self.fec_enc.pending_count();
        if k == 0 {
            return Vec::new();
        }
        // 按自己发送方向的丢包率和这一批的实际大小定冗余；还没有报告时按对端要求的
        let num_repairs = match self.paths.tx_loss() {
            _ if self.congested => self.cfg.fec_min,
            Some(loss) => adaptive_repairs(loss, k, self.cfg.fec_min, self.cfg.fec_target),
            None => self.peer_repairs.min(k).max(self.cfg.fec_min),
        };
        let Some((gen_id, k_u16, e_u16, repairs)) = self.fec_enc.flush(num_repairs) else {
            return Vec::new();
        };
        self.last_fec_flush = Instant::now();
        repairs
            .into_iter()
            .map(|(seed, coded)| {
                let f = Frame::FecRepair { generation: gen_id, k: k_u16, e: e_u16, seed, coded };
                self.seal_frame(path_id, &f)
            })
            .collect()
    }

    /// 处理一个已解混淆的数据包（原地解密），返回 `(递交上层的数据报, 需要回复的网络包)`。
    fn handle_packet(&mut self, raw_pkt: &mut [u8], from_addr: SocketAddr) -> (Vec<Vec<u8>>, Vec<OutgoingPacket>) {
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
        let is_ack_only = matches!(frame, Frame::Ack { .. });
        if !self.paths.paths[path_id as usize].accept_rx(counter, pkt_len, from_addr, is_ack_only) {
            return (Vec::new(), Vec::new());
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
                    let (next_req, done) = cal.on_probe(round, size);
                    if let Some((r, probes)) = next_req {
                        replies.push(self.seal_frame(0, &Frame::ProbeReq { round: r, probes }));
                    }
                    if let Some(res) = done {
                        self.shape.low = res.low;
                        self.shape.high = res.high;
                        self.shape.largest = res.largest;
                        replies.push(self.seal_frame(0, &Frame::ShapeCfg { low: res.low, high: res.high, largest: res.largest }));
                    }
                }
            }
            Frame::ShapeCfg { low, high, largest } => {
                self.shape.low = low;
                self.shape.high = high;
                if largest > 0 {
                    self.shape.largest = largest;
                }
            }
            Frame::Ack { path, counter, packets, bytes: _, received_at: _, held } => {
                if (path as usize) < MAX_PATHS {
                    self.paths.paths[path as usize].on_ack(counter, packets, held);
                    if self.cfg.fec {
                        // 对端往这边发的丢包率，决定要对端加多少冗余
                        let loss = self.paths.rx_loss();
                        let req_repairs = adaptive_repairs(loss, self.cfg.fec_gen, self.cfg.fec_min, self.cfg.fec_target);
                        let loss_u16 = (loss.clamp(0.0, 1.0) * 65535.0) as u16;
                        let flags = if self.cfg.harq { FECCFG_FLAG_HARQ } else { 0 };
                        replies.push(self.seal_frame(path_id, &Frame::FecCfg { repairs: req_repairs as u16, loss: loss_u16, flags }));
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
            let best = self.paths.best_path_id();
            outgoing.extend(self.flush_fec_inner(best));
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

        if self.last_periodic.elapsed() < Duration::from_millis(100) {
            return (deliveries, outgoing);
        }
        self.last_periodic = Instant::now();

        // 4. HARQ NACK
        if self.cfg.fec && self.cfg.harq && self.is_pq_ready() {
            let nacks = self.fec_dec.pending_nacks(3);
            if !nacks.is_empty() {
                let best = self.paths.best_path_id();
                outgoing.push(self.seal_frame(best, &Frame::Nack { entries: nacks }));
            }
        }

        // 5. 发送待回报路径的 ACK
        let epoch = self.paths.epoch;
        let mut acks_to_send = Vec::new();
        for p in &mut self.paths.paths {
            if p.ack_needed
                && let Some(rx_at) = p.rx_last_at
            {
                let received_at = rx_at.duration_since(epoch).as_micros() as u64;
                let held = rx_at.elapsed().as_micros().min(u32::MAX as u128) as u32;
                acks_to_send.push((p.id, Frame::Ack { path: p.id, counter: p.rx_last_counter, packets: p.rx_packets, bytes: p.rx_bytes, received_at, held }));
                p.ack_needed = false;
            }
        }
        for (pid, ack_frame) in acks_to_send {
            outgoing.push(self.seal_frame(pid, &ack_frame));
        }

        // 6. Calibrator 轮询
        if self.is_pq_ready()
            && let Some(cal) = &mut self.calibrator
        {
            let (req, done) = cal.poll();
            if let Some((round, probes)) = req {
                outgoing.push(self.seal_frame(0, &Frame::ProbeReq { round, probes }));
            }
            if let Some(res) = done {
                self.shape.low = res.low;
                self.shape.high = res.high;
                self.shape.largest = res.largest;
                outgoing.push(self.seal_frame(0, &Frame::ShapeCfg { low: res.low, high: res.high, largest: res.largest }));
            }
        }

        (deliveries, outgoing)
    }
}

/// Tsubasa 客户端会话。
pub struct TsubasaClient {
    _tasks: tokio::task::JoinSet<()>,
    core: Arc<Mutex<SessionCore>>,
    sockets: Arc<Vec<UdpSocket>>,
    rx_app: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl TsubasaClient {
    /// 连接到 Tsubasa 服务端（支持多路径 socket）。
    pub async fn connect(server_addr: SocketAddr, cfg: TsubasaConfig) -> io::Result<Self> {
        let num_paths = cfg.paths.clamp(1, MAX_PATHS);
        let bind_addr: SocketAddr = if server_addr.is_ipv6() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
        let mut sockets = Vec::with_capacity(num_paths);
        for _ in 0..num_paths {
            let s = UdpSocket::bind(bind_addr).await?;
            grow_buffers(&s);
            sockets.push(s);
        }

        Self::connect_with_sockets(server_addr, cfg, sockets).await
    }

    /// 用调用方准备好的套接字建连（比如已绑到指定网卡），数量要等于 `cfg.paths`。
    pub async fn connect_with_sockets(server_addr: SocketAddr, cfg: TsubasaConfig, sockets: Vec<UdpSocket>) -> io::Result<Self> {
        let num_paths = cfg.paths.clamp(1, MAX_PATHS);
        if sockets.len() != num_paths {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "wrong socket count"));
        }
        let mut tasks = tokio::task::JoinSet::new();
        let obfs = cfg.obfs.then(|| Obfuscator::new(&cfg.psk, cfg.prefix_style));
        let caps = if cfg.pq { CAP_PQ } else { 0 };

        // 握手重试（指数退避：250ms, 500ms, 1s, 2s, 4s）
        let mut wait_ms = 250u64;
        let mut keys_opt = None;
        let mut buf = vec![0u8; 2048];

        for _attempt in 0..5 {
            let (pending, init_pkt) = match cfg.inbound_psk {
                Some(ipsk) => build_handshake_init_eih(&ipsk, &cfg.psk, caps),
                None => build_handshake_init(&cfg.psk, caps),
            };
            let wire = match &obfs {
                Some(o) => o.wrap(&init_pkt),
                None => init_pkt,
            };
            sockets[0].send_to(&wire, server_addr).await?;

            let deadline = tokio::time::sleep(Duration::from_millis(wait_ms));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    res = sockets[0].recv_from(&mut buf) => {
                        let (n, from) = res?;
                        if from != server_addr {
                            continue;
                        }
                        let raw = match &obfs {
                            Some(o) => match o.unwrap(&buf[..n]) {
                                Some(v) => v,
                                None => continue,
                            },
                            None => buf[..n].to_vec(),
                        };
                        if let Some(k) = parse_handshake_response(&cfg.psk, &pending, &raw) {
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
        let mut core_state = SessionCore::new(true, keys, server_addr, cfg);
        // 初始化客户端多路径
        for (pid, path) in core_state.paths.paths.iter_mut().enumerate().take(num_paths).skip(1) {
            path.peer_addr = Some(server_addr);
            path.local_socket_idx = pid;
            path.active = true;
        }
        let pq_flight = core_state.build_pq_flight();
        let ports_query = core_state.seal_frame(0, &Frame::PortsQuery { carry: num_paths as u8 });

        let core = Arc::new(Mutex::new(core_state));
        let sockets = Arc::new(sockets);

        for (sidx, peer, wire) in pq_flight {
            if let Some(addr) = peer {
                let _ = sockets[sidx % sockets.len()].send_to(&wire, addr).await;
            }
        }
        let _ = sockets[0].send_to(&ports_query.2, server_addr).await;

        let (tx_app, rx_app) = mpsc::channel(1024);

        // 为每个 socket 启动接收任务
        for sock_idx in 0..sockets.len() {
            let core_c = core.clone();
            let sockets_c = sockets.clone();
            let tx_c = tx_app.clone();
            let obfs_c = obfs.clone();
            tasks.spawn(async move {
                let mut rbuf = vec![0u8; 4096];
                loop {
                    let res = tokio::select! {
                        r = sockets_c[sock_idx].recv_from(&mut rbuf) => r,
                        // 会话句柄已丢弃：结束任务，放掉套接字
                        _ = tx_c.closed() => return,
                    };
                    // UDP 上的错误多是某次发送的 ICMP 回应（如对端端口不可达），不代表套接字坏了
                    let Ok((n, from)) = res else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    };
                    let raw = match &obfs_c {
                        Some(o) => match o.unwrap_in_place(&mut rbuf[..n]) {
                            Some(v) => v,
                            None => continue,
                        },
                        None => &mut rbuf[..n],
                    };
                    let (deliveries, replies) = {
                        let mut g = core_c.lock().await;
                        g.handle_packet(raw, from)
                    };
                    for d in deliveries {
                        if tx_c.send(d).await.is_err() {
                            return;
                        }
                    }
                    for (sidx, peer, pkt) in replies {
                        let addr = peer.unwrap_or(server_addr);
                        let _ = sockets_c[sidx % sockets_c.len()].send_to(&pkt, addr).await;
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
                        let _ = sockets_c[sidx % sockets_c.len()].send_to(&pkt, addr).await;
                    }
                }
            });
        }

        // 后量子密钥交换完成前不能发业务数据，等它完成再返回
        tokio::time::timeout(Duration::from_secs(5), async {
            while !core.lock().await.is_pq_ready() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Tsubasa PQ handshake timed out"))?;
        Ok(Self { _tasks: tasks, core, sockets, rx_app: Mutex::new(rx_app) })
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
            core.seal_frame(0, &Frame::Keepalive(KeepaliveKind::Empty))
        };
        if let Some(addr) = peer {
            self.sockets[idx % self.sockets.len()].send_to(&wire, addr).await?;
        }
        Ok(())
    }

    /// 发送一个应用层 UDP 数据报。
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        let outgoing = self.core.lock().await.send_datagram(data);
        send_packets(&self.sockets, outgoing).await.map(|_| ())
    }

    /// 交给可靠流层使用：收到就递交，不为缺口等待；缺的由流层重传，不再另外用 HARQ 补一遍。
    pub(super) async fn stream_mode(&self) {
        let mut core = self.core.lock().await;
        core.reorder.disable();
        core.cfg.harq = false;
    }

    /// 发送一个数据报，返回随它发出的冗余包的字节数。`congested` 表示线路正在排队。
    pub(super) async fn send_stream(&self, data: &[u8], congested: bool) -> io::Result<usize> {
        let outgoing = {
            let mut core = self.core.lock().await;
            core.congested = congested;
            core.send_datagram(data)
        };
        send_packets(&self.sockets, outgoing).await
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
    sockets: Arc<Vec<UdpSocket>>,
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
        let outgoing = self.core.lock().await.send_datagram(data);
        send_packets(&self.sockets, outgoing).await.map(|_| ())
    }

    /// 交给可靠流层使用：收到就递交，不为缺口等待；缺的由流层重传，不再另外用 HARQ 补一遍。
    pub(super) async fn stream_mode(&self) {
        let mut core = self.core.lock().await;
        core.reorder.disable();
        core.cfg.harq = false;
    }

    /// 发送一个数据报，返回随它发出的冗余包的字节数。`congested` 表示线路正在排队。
    pub(super) async fn send_stream(&self, data: &[u8], congested: bool) -> io::Result<usize> {
        let outgoing = {
            let mut core = self.core.lock().await;
            core.congested = congested;
            core.send_datagram(data)
        };
        send_packets(&self.sockets, outgoing).await
    }

    pub async fn recv(&self) -> Option<Vec<u8>> {
        self.rx_app.lock().await.recv().await
    }
}

struct ServerSessionEntry {
    core: Arc<Mutex<SessionCore>>,
    tx_app: mpsc::Sender<Vec<u8>>,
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
        let mut ports = Vec::with_capacity(listen_addrs.len());
        for addr in listen_addrs {
            let s = UdpSocket::bind(addr).await?;
            grow_buffers(&s);
            ports.push(s.local_addr()?.port());
            sockets.push(s);
        }
        let sockets = Arc::new(sockets);
        let sessions: Arc<Mutex<HashMap<u32, ServerSessionEntry>>> = Arc::new(Mutex::new(HashMap::new()));
        let replay = Arc::new(Mutex::new(HandshakeReplayCache::new()));
        let obfs = cfg.obfs.then(|| Obfuscator::new(&cfg.psk, cfg.prefix_style));
        let (tx_accept, rx_accept) = mpsc::channel(128);
        let closed = Arc::new(AtomicBool::new(false));
        let mut recv_tasks = Vec::with_capacity(sockets.len());
        let registry = Arc::new(std::sync::RwLock::new(UserRegistry::new(cfg.psk, users)));

        for sock_idx in 0..sockets.len() {
            let closed_c = closed.clone();
            let sockets_c = sockets.clone();
            let sessions_c = sessions.clone();
            let replay_c = replay.clone();
            let cfg_c = cfg.clone();
            let obfs_c = obfs.clone();
            let ports_c = ports.clone();
            let tx_accept_c = tx_accept.clone();
            let registry_c = registry.clone();

            let task = tokio::spawn(async move {
                let mut rbuf = vec![0u8; 4096];
                loop {
                    // 某次发送引来的 ICMP 错误会从这里冒出来，不能因此停掉整个端口
                    let Ok((n, from)) = sockets_c[sock_idx].recv_from(&mut rbuf).await else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    };
                    let raw = match &obfs_c {
                        Some(o) => match o.unwrap_in_place(&mut rbuf[..n]) {
                            Some(v) => v,
                            None => continue,
                        },
                        None => &mut rbuf[..n],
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
                        let sid = {
                            let mut s = rand::rng().random::<u32>();
                            if s == 0 {
                                s = 1;
                            }
                            s
                        };
                        let server_caps = if cfg_c.pq { CAP_PQ } else { 0 };
                        match build_handshake_response(&matched_psk, &init, server_caps, sid) {
                            Ok((keys, resp_pkt)) => {
                                let wire = match &obfs_c {
                                    Some(o) => o.wrap(&resp_pkt),
                                    None => resp_pkt,
                                };
                                let _ = sockets_c[sock_idx].send_to(&wire, from).await;

                                let mut core_state = SessionCore::new(false, keys, from, cfg_c.clone());
                                core_state.paths.paths[0].local_socket_idx = sock_idx;
                                core_state.server_ports = ports_c.clone();
                                let core_arc = Arc::new(Mutex::new(core_state));
                                let (tx_app, rx_app) = mpsc::channel(4096);

                                {
                                    let mut sg = sessions_c.lock().await;
                                    sg.insert(sid, ServerSessionEntry { core: core_arc.clone(), tx_app: tx_app.clone() });
                                }

                                // 启动该会话的周期维护任务
                                let core_p = core_arc.clone();
                                let sockets_p = sockets_c.clone();
                                let sessions_p = sessions_c.clone();
                                let closed_p = closed_c.clone();
                                tokio::spawn(async move {
                                    let mut interval = tokio::time::interval(Duration::from_millis(10));
                                    loop {
                                        interval.tick().await;
                                        // 服务端或会话句柄已丢弃：结束会话，放掉套接字
                                        if closed_p.load(Ordering::Relaxed) || tx_app.is_closed() {
                                            sessions_p.lock().await.remove(&sid);
                                            return;
                                        }
                                        let (deliveries, outgoing, expired) = {
                                            let mut g = core_p.lock().await;
                                            let (d, o) = g.poll_periodic();
                                            let exp = g.last_rx.elapsed() > Duration::from_secs(180);
                                            (d, o, exp)
                                        };
                                        if expired {
                                            sessions_p.lock().await.remove(&sid);
                                            break;
                                        }
                                        for d in deliveries {
                                            let _ = tx_app.try_send(d);
                                        }
                                        for (sidx, peer, pkt) in outgoing {
                                            if let Some(addr) = peer {
                                                let _ = sockets_p[sidx % sockets_p.len()].send_to(&pkt, addr).await;
                                            }
                                        }
                                    }
                                });

                                let stream = TsubasaServerStream {
                                    user_id,
                                    session_id: sid,
                                    peer_addr: from,
                                    core: core_arc,
                                    sockets: sockets_c.clone(),
                                    rx_app: Mutex::new(rx_app),
                                };
                                // 排队的新会话太多：放弃这个，客户端会重新握手
                                let _ = tx_accept_c.try_send(stream);
                            }
                            Err((_, _, refuse_pkt)) => {
                                let wire = match &obfs_c {
                                    Some(o) => o.wrap(&refuse_pkt),
                                    None => refuse_pkt,
                                };
                                let _ = sockets_c[sock_idx].send_to(&wire, from).await;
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

                    let (deliveries, replies) = {
                        let mut g = core_arc.lock().await;
                        let counter_peek = u64::from_be_bytes(raw[4..12].try_into().unwrap_or([0; 8]));
                        let (_, pid, _) = unpack_counter(counter_peek);
                        if (pid as usize) < MAX_PATHS {
                            g.paths.paths[pid as usize].local_socket_idx = sock_idx;
                        }
                        g.handle_packet(raw, from)
                    };
                    // 应用来不及收就丢，和线路丢包一样；等它会卡住同端口的所有会话
                    for d in deliveries {
                        let _ = tx_app.try_send(d);
                    }
                    for (sidx, peer, pkt) in replies {
                        if let Some(addr) = peer {
                            let _ = sockets_c[sidx % sockets_c.len()].send_to(&pkt, addr).await;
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
