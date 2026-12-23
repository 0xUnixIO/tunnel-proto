//! Tsubasa 帧编解码与分片重组（PROTOCOL.md 第 5 节）。

use std::collections::HashMap;
use std::time::Duration;

use tokio::time::Instant;

pub const FRAME_DATA: u8 = 0x01;
pub const FRAME_FRAG: u8 = 0x02;
pub const FRAME_KEEPALIVE: u8 = 0x03;
pub const FRAME_PROBEREQ: u8 = 0x04;
pub const FRAME_PROBE: u8 = 0x05;
pub const FRAME_SHAPECFG: u8 = 0x06;
pub const FRAME_FECDATA: u8 = 0x07;
pub const FRAME_FECREPAIR: u8 = 0x08;
pub const FRAME_FECCFG: u8 = 0x09;
pub const FRAME_ACK: u8 = 0x0A;
pub const FRAME_STATUS: u8 = 0x0B;
pub const FRAME_FECDATAR: u8 = 0x0C;
pub const FRAME_NACK: u8 = 0x0D;
pub const FRAME_KEM: u8 = 0x0E;
pub const FRAME_STREAM: u8 = 0x0F;
pub const FRAME_PORTS: u8 = 0x10;

pub const FECCFG_FLAG_HARQ: u8 = 1 << 0;
pub const FECCFG_FLAG_THIN_SKIP: u8 = 1 << 1;
pub const FECCFG_FLAG_UNMEASURED: u8 = 1 << 2;
pub const FECCFG_FLAG_WIDE_GEN: u8 = 1 << 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Data {
        seq: u32,
        data: Vec<u8>,
    },
    Frag {
        message: u16,
        seq: u32,
        offset: u16,
        total: u16,
        data: Vec<u8>,
    },
    Keepalive(KeepaliveKind),
    ProbeReq {
        round: u32,
        probes: Vec<(u16, u8)>,
    },
    Probe {
        round: u32,
        size: u16,
    },
    ShapeCfg {
        low: u16,
        high: u16,
        largest: u16,
    },
    FecData {
        generation: u32,
        index: u16,
        inner: Vec<u8>,
    },
    FecRepair {
        generation: u32,
        k: u16,
        e: u16,
        seed: u32,
        coded: Vec<u8>,
    },
    FecCfg {
        repairs: u16,
        loss: u16,
        flags: u8,
    },
    Ack {
        path: u8,
        counter: u64,
        packets: u64,
        bytes: u64,
        received_at: u64,
        held: u32,
    },
    Status {
        hop: u8,
        rtt_ms: u16,
        loss: u16,
        rate_kbps: u32,
        low: u16,
        high: u16,
    },
    FecDataR {
        generation: u32,
        index: u16,
        inner: Vec<u8>,
        repair_gen: u32,
        k: u16,
        e: u16,
        seed: u32,
        coded: Vec<u8>,
    },
    Nack {
        entries: Vec<(u32, u16, u8)>, // (generation, have, try)
    },
    Kem {
        kind: u8,
        n: u8,
        index: u8,
        seed: u32,
        data: Vec<u8>,
    },
    PortsQuery {
        carry: u8,
    },
    PortsReply {
        ports: Vec<u16>,
    },
    Unknown(u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeepaliveKind {
    Empty,
    SessionRedirect { new_session_id: u32 },
    MigrateProof { old_packet: Vec<u8> },
}

impl Frame {
    /// 编码为不带尾部填充的明文帧字节。
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Frame::Data { seq, data } => {
                out.push(FRAME_DATA);
                out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(data);
            }
            Frame::Frag { message, seq, offset, total, data } => {
                out.push(FRAME_FRAG);
                out.extend_from_slice(&message.to_be_bytes());
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&total.to_be_bytes());
                out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                out.extend_from_slice(data);
            }
            Frame::Keepalive(kind) => {
                out.push(FRAME_KEEPALIVE);
                match kind {
                    KeepaliveKind::Empty => {}
                    KeepaliveKind::SessionRedirect { new_session_id } => {
                        out.push(1);
                        out.extend_from_slice(&new_session_id.to_be_bytes());
                    }
                    KeepaliveKind::MigrateProof { old_packet } => {
                        out.push(2);
                        out.extend_from_slice(&(old_packet.len() as u16).to_be_bytes());
                        out.extend_from_slice(old_packet);
                    }
                }
            }
            Frame::ProbeReq { round, probes } => {
                out.push(FRAME_PROBEREQ);
                out.extend_from_slice(&round.to_be_bytes());
                let n = probes.len().min(u8::MAX as usize);
                out.push(n as u8);
                for &(size, count) in probes.iter().take(n) {
                    out.extend_from_slice(&size.to_be_bytes());
                    out.push(count);
                }
            }
            Frame::Probe { round, size } => {
                out.push(FRAME_PROBE);
                out.extend_from_slice(&round.to_be_bytes());
                out.extend_from_slice(&size.to_be_bytes());
            }
            Frame::ShapeCfg { low, high, largest } => {
                out.push(FRAME_SHAPECFG);
                out.extend_from_slice(&low.to_be_bytes());
                out.extend_from_slice(&high.to_be_bytes());
                out.extend_from_slice(&largest.to_be_bytes());
            }
            Frame::FecData { generation, index, inner } => {
                out.push(FRAME_FECDATA);
                out.extend_from_slice(&generation.to_be_bytes());
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(inner);
            }
            Frame::FecRepair { generation, k, e, seed, coded } => {
                out.push(FRAME_FECREPAIR);
                out.extend_from_slice(&generation.to_be_bytes());
                out.extend_from_slice(&k.to_be_bytes());
                out.extend_from_slice(&e.to_be_bytes());
                out.extend_from_slice(&seed.to_be_bytes());
                out.extend_from_slice(coded);
            }
            Frame::FecCfg { repairs, loss, flags } => {
                out.push(FRAME_FECCFG);
                out.extend_from_slice(&repairs.to_be_bytes());
                out.extend_from_slice(&loss.to_be_bytes());
                out.push(*flags);
            }
            Frame::Ack { path, counter, packets, bytes, received_at, held } => {
                out.push(FRAME_ACK);
                out.push(*path);
                out.extend_from_slice(&counter.to_be_bytes());
                out.extend_from_slice(&packets.to_be_bytes());
                out.extend_from_slice(&bytes.to_be_bytes());
                out.extend_from_slice(&received_at.to_be_bytes());
                out.extend_from_slice(&held.to_be_bytes());
            }
            Frame::Status { hop, rtt_ms, loss, rate_kbps, low, high } => {
                out.push(FRAME_STATUS);
                out.push(*hop);
                out.extend_from_slice(&rtt_ms.to_be_bytes());
                out.extend_from_slice(&loss.to_be_bytes());
                out.extend_from_slice(&rate_kbps.to_be_bytes());
                out.extend_from_slice(&low.to_be_bytes());
                out.extend_from_slice(&high.to_be_bytes());
            }
            Frame::FecDataR { generation, index, inner, repair_gen, k, e, seed, coded } => {
                out.push(FRAME_FECDATAR);
                out.extend_from_slice(&generation.to_be_bytes());
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
                out.extend_from_slice(inner);
                out.extend_from_slice(&repair_gen.to_be_bytes());
                out.extend_from_slice(&k.to_be_bytes());
                out.extend_from_slice(&e.to_be_bytes());
                out.extend_from_slice(&seed.to_be_bytes());
                out.extend_from_slice(coded);
            }
            Frame::Nack { entries } => {
                out.push(FRAME_NACK);
                let n = entries.len().min(u8::MAX as usize);
                out.push(n as u8);
                for &(gen_id, have, tries) in entries.iter().take(n) {
                    out.extend_from_slice(&gen_id.to_be_bytes());
                    out.extend_from_slice(&have.to_be_bytes());
                    out.push(tries);
                }
            }
            Frame::Kem { kind, n, index, seed, data } => {
                out.push(FRAME_KEM);
                out.push(*kind);
                out.push(*n);
                out.push(*index);
                out.extend_from_slice(&seed.to_be_bytes());
                out.push(data.len().min(u8::MAX as usize) as u8);
                out.extend_from_slice(&data[..data.len().min(u8::MAX as usize)]);
            }
            Frame::PortsQuery { carry } => {
                out.push(FRAME_PORTS);
                out.push(0);
                out.push(*carry);
            }
            Frame::PortsReply { ports } => {
                out.push(FRAME_PORTS);
                let n = ports.len().clamp(1, 64);
                out.push(n as u8);
                for &p in ports.iter().take(n) {
                    out.extend_from_slice(&p.to_be_bytes());
                }
            }
            Frame::Unknown(ty) => out.push(*ty),
        }
        out
    }

    /// 编码并填充零字节到指定明文长度 `target_pt_len`。
    pub fn encode_padded(&self, target_pt_len: usize) -> Vec<u8> {
        let mut buf = self.encode();
        if buf.len() < target_pt_len {
            buf.resize(target_pt_len, 0);
        }
        buf
    }

    /// 解码明文帧（自动忽略尾部零填充）。
    pub fn decode(buf: &[u8]) -> Option<Self> {
        let ty = *buf.first()?;
        let r = &buf[1..];
        match ty {
            FRAME_DATA => {
                if r.len() < 6 {
                    return None;
                }
                let len = u16::from_be_bytes([r[0], r[1]]) as usize;
                let seq = u32::from_be_bytes(r[2..6].try_into().ok()?);
                if r.len() < 6 + len {
                    return None;
                }
                Some(Frame::Data { seq, data: r[6..6 + len].to_vec() })
            }
            FRAME_FRAG => {
                if r.len() < 12 {
                    return None;
                }
                let message = u16::from_be_bytes([r[0], r[1]]);
                let seq = u32::from_be_bytes(r[2..6].try_into().ok()?);
                let offset = u16::from_be_bytes([r[6], r[7]]);
                let total = u16::from_be_bytes([r[8], r[9]]);
                let len = u16::from_be_bytes([r[10], r[11]]) as usize;
                if r.len() < 12 + len {
                    return None;
                }
                Some(Frame::Frag { message, seq, offset, total, data: r[12..12 + len].to_vec() })
            }
            FRAME_KEEPALIVE => {
                if r.is_empty() || r[0] == 0 {
                    return Some(Frame::Keepalive(KeepaliveKind::Empty));
                }
                match r[0] {
                    1 if r.len() >= 5 => {
                        let new_session_id = u32::from_be_bytes(r[1..5].try_into().ok()?);
                        Some(Frame::Keepalive(KeepaliveKind::SessionRedirect { new_session_id }))
                    }
                    2 if r.len() >= 3 => {
                        let n = u16::from_be_bytes([r[1], r[2]]) as usize;
                        if r.len() < 3 + n {
                            return None;
                        }
                        Some(Frame::Keepalive(KeepaliveKind::MigrateProof { old_packet: r[3..3 + n].to_vec() }))
                    }
                    _ => Some(Frame::Keepalive(KeepaliveKind::Empty)),
                }
            }
            FRAME_PROBEREQ => {
                if r.len() < 5 {
                    return None;
                }
                let round = u32::from_be_bytes(r[0..4].try_into().ok()?);
                let n = r[4] as usize;
                if r.len() < 5 + n * 3 {
                    return None;
                }
                let mut probes = Vec::with_capacity(n);
                for i in 0..n {
                    let off = 5 + i * 3;
                    let size = u16::from_be_bytes([r[off], r[off + 1]]);
                    let count = r[off + 2];
                    probes.push((size, count));
                }
                Some(Frame::ProbeReq { round, probes })
            }
            FRAME_PROBE => {
                if r.len() < 6 {
                    return None;
                }
                let round = u32::from_be_bytes(r[0..4].try_into().ok()?);
                let size = u16::from_be_bytes([r[4], r[5]]);
                Some(Frame::Probe { round, size })
            }
            FRAME_SHAPECFG => {
                if r.len() < 6 {
                    return None;
                }
                let low = u16::from_be_bytes([r[0], r[1]]);
                let high = u16::from_be_bytes([r[2], r[3]]);
                let largest = u16::from_be_bytes([r[4], r[5]]);
                Some(Frame::ShapeCfg { low, high, largest })
            }
            FRAME_FECDATA => {
                if r.len() < 6 {
                    return None;
                }
                let generation = u32::from_be_bytes(r[0..4].try_into().ok()?);
                let index = u16::from_be_bytes([r[4], r[5]]);
                let inner = Self::trim_inner_frame(&r[6..]);
                Some(Frame::FecData { generation, index, inner })
            }
            FRAME_FECREPAIR => {
                if r.len() < 12 {
                    return None;
                }
                let generation = u32::from_be_bytes(r[0..4].try_into().ok()?);
                let k = u16::from_be_bytes([r[4], r[5]]);
                let e = u16::from_be_bytes([r[6], r[7]]);
                let seed = u32::from_be_bytes(r[8..12].try_into().ok()?);
                let e_len = e as usize;
                if r.len() < 12 + e_len {
                    return None;
                }
                Some(Frame::FecRepair { generation, k, e, seed, coded: r[12..12 + e_len].to_vec() })
            }
            FRAME_FECCFG => {
                if r.len() < 5 {
                    return None;
                }
                let repairs = u16::from_be_bytes([r[0], r[1]]);
                let loss = u16::from_be_bytes([r[2], r[3]]);
                let flags = r[4];
                Some(Frame::FecCfg { repairs, loss, flags })
            }
            FRAME_ACK => {
                if r.len() < 37 {
                    return None;
                }
                let path = r[0];
                let counter = u64::from_be_bytes(r[1..9].try_into().ok()?);
                let packets = u64::from_be_bytes(r[9..17].try_into().ok()?);
                let bytes = u64::from_be_bytes(r[17..25].try_into().ok()?);
                let received_at = u64::from_be_bytes(r[25..33].try_into().ok()?);
                let held = u32::from_be_bytes(r[33..37].try_into().ok()?);
                Some(Frame::Ack { path, counter, packets, bytes, received_at, held })
            }
            FRAME_STATUS => {
                if r.len() < 13 {
                    return None;
                }
                let hop = r[0];
                let rtt_ms = u16::from_be_bytes([r[1], r[2]]);
                let loss = u16::from_be_bytes([r[3], r[4]]);
                let rate_kbps = u32::from_be_bytes(r[5..9].try_into().ok()?);
                let low = u16::from_be_bytes([r[9], r[10]]);
                let high = u16::from_be_bytes([r[11], r[12]]);
                Some(Frame::Status { hop, rtt_ms, loss, rate_kbps, low, high })
            }
            FRAME_FECDATAR => {
                if r.len() < 8 {
                    return None;
                }
                let generation = u32::from_be_bytes(r[0..4].try_into().ok()?);
                let index = u16::from_be_bytes([r[4], r[5]]);
                let inner_len = u16::from_be_bytes([r[6], r[7]]) as usize;
                let rest = &r[8..];
                if rest.len() < inner_len + 12 {
                    return None;
                }
                let inner = rest[..inner_len].to_vec();
                let r2 = &rest[inner_len..];
                let repair_gen = u32::from_be_bytes(r2[0..4].try_into().ok()?);
                let k = u16::from_be_bytes([r2[4], r2[5]]);
                let e = u16::from_be_bytes([r2[6], r2[7]]);
                let seed = u32::from_be_bytes(r2[8..12].try_into().ok()?);
                let e_len = e as usize;
                if r2.len() < 12 + e_len {
                    return None;
                }
                Some(Frame::FecDataR { generation, index, inner, repair_gen, k, e, seed, coded: r2[12..12 + e_len].to_vec() })
            }
            FRAME_NACK => {
                if r.is_empty() {
                    return None;
                }
                let n = r[0] as usize;
                if r.len() < 1 + n * 7 {
                    return None;
                }
                let mut entries = Vec::with_capacity(n);
                for i in 0..n {
                    let off = 1 + i * 7;
                    let gen_id = u32::from_be_bytes(r[off..off + 4].try_into().ok()?);
                    let have = u16::from_be_bytes([r[off + 4], r[off + 5]]);
                    let tries = r[off + 6];
                    entries.push((gen_id, have, tries));
                }
                Some(Frame::Nack { entries })
            }
            FRAME_KEM => {
                if r.len() < 8 {
                    return None;
                }
                let kind = r[0];
                let n = r[1];
                let index = r[2];
                let seed = u32::from_be_bytes(r[3..7].try_into().ok()?);
                let len = r[7] as usize;
                if r.len() < 8 + len {
                    return None;
                }
                Some(Frame::Kem { kind, n, index, seed, data: r[8..8 + len].to_vec() })
            }
            FRAME_PORTS => {
                if r.is_empty() {
                    return None;
                }
                if r[0] == 0 {
                    let carry = *r.get(1).unwrap_or(&0);
                    Some(Frame::PortsQuery { carry })
                } else {
                    let n = (r[0] as usize).min(64);
                    if r.len() < 1 + n * 2 {
                        return None;
                    }
                    let mut ports = Vec::with_capacity(n);
                    for i in 0..n {
                        let off = 1 + i * 2;
                        ports.push(u16::from_be_bytes([r[off], r[off + 1]]));
                    }
                    Some(Frame::PortsReply { ports })
                }
            }
            other => Some(Frame::Unknown(other)),
        }
    }

    /// 裁剪 FECDATA 内层帧（去除外层零填充），避免修复符号膨胀。
    fn trim_inner_frame(raw: &[u8]) -> Vec<u8> {
        if let Some(&ty) = raw.first() {
            match ty {
                FRAME_DATA if raw.len() >= 7 => {
                    let len = u16::from_be_bytes([raw[1], raw[2]]) as usize;
                    if 7 + len <= raw.len() {
                        return raw[..7 + len].to_vec();
                    }
                }
                FRAME_FRAG if raw.len() >= 13 => {
                    let len = u16::from_be_bytes([raw[11], raw[12]]) as usize;
                    if 13 + len <= raw.len() {
                        return raw[..13 + len].to_vec();
                    }
                }
                _ => {}
            }
        }
        raw.to_vec()
    }
}

/// 分片重组器：将多个 `FRAG` 帧按 `(message, seq)` 重组为完整应用层数据报。
pub struct FragReassembler {
    pending: HashMap<u16, FragEntry>,
    timeout: Duration,
}

struct FragEntry {
    seq: u32,
    total: usize,
    buf: Vec<u8>,
    received_bytes: usize,
    ranges: Vec<(usize, usize)>,
    created: Instant,
}

impl FragReassembler {
    pub fn new(timeout: Duration) -> Self {
        Self { pending: HashMap::new(), timeout }
    }

    /// 插入一个分片，若重组完成则返回 `(seq, datagram)`。
    pub fn insert(&mut self, message: u16, seq: u32, offset: u16, total: u16, data: &[u8]) -> Option<(u32, Vec<u8>)> {
        let now = Instant::now();
        self.pending.retain(|_, e| now.duration_since(e.created) < self.timeout);

        let total = total as usize;
        let offset = offset as usize;
        if total == 0 || offset + data.len() > total {
            return None;
        }

        let entry =
            self.pending.entry(message).or_insert_with(|| FragEntry { seq, total, buf: vec![0u8; total], received_bytes: 0, ranges: Vec::new(), created: now });

        if entry.seq != seq || entry.total != total {
            *entry = FragEntry { seq, total, buf: vec![0u8; total], received_bytes: 0, ranges: Vec::new(), created: now };
        }

        let end = offset + data.len();
        if !entry.ranges.iter().any(|&(s, e)| s == offset && e == end) {
            entry.buf[offset..end].copy_from_slice(data);
            entry.ranges.push((offset, end));
            entry.received_bytes += data.len();
        }

        if entry.received_bytes >= entry.total {
            let done = self.pending.remove(&message)?;
            return Some((done.seq, done.buf));
        }
        None
    }
}
