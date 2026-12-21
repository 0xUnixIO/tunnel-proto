//! Nyx 协议（TLS-Native 零冗余私有传输层）。
//!
//! 架构定位：
//! - **职责清晰，绝不叠补丁**：外层由调用方使用真实 TLS 1.3（客户端 uTLS 拟态，服务端 443 + 真实站点），
//!   一次性解决 X25519 前向安全、AEAD 加密、高熵特征与 UDP QoS 问题。
//! - **TLS Exporter 信道绑定**：鉴权与帧头掩码流直接绑定外层 TLS 1.3 `export_keying_material`，
//!   彻底免疫跨连接重放与假证书 MITM 劫持，且每条连接的帧头字节形态完全不同。
//! - **自适应变长微帧头（1~8B）+ 自适应 Padding**：小包帧头压缩至 1~2 字节，
//!   仅在前 N 帧注入随机填充打破 TLS-in-TLS 长度特征，大流量阶段零填充。

pub mod session;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{BufMut, BytesMut};
use rand::{Rng, RngExt};

/// 协议上下文标识，私有分支修改此字符串即可与公开版本产生完全不同的鉴权与掩码空间。
const AUTH_CONTEXT: &str = "nyx-http-auth-v2";
const MASK_C2S_CONTEXT: &str = "nyx-hdr-mask-c2s-v2";
const MASK_S2C_CONTEXT: &str = "nyx-hdr-mask-s2c-v2";

/// 完整帧头最大长度（Mode 11）。
pub const MAX_HEADER_LEN: usize = 8;
/// 单帧最大载荷（32 KiB）。
pub const MAX_PAYLOAD_LEN: usize = 32 * 1024;
/// 服务端读取 HTTP 握手头的最大字节数。
pub const MAX_HTTP_HEADER_LEN: usize = 4096;

pub const FLAG_DATA: u8 = 0x00;
pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_NOISE: u8 = 0x02;

/// 自适应 Padding 策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaddingPolicy {
    Adaptive { warmup_frames: u32, bulk_threshold: u64, min_pad: u8, max_pad: u8 },
    None,
    Range { min_pad: u8, max_pad: u8 },
}

impl Default for PaddingPolicy {
    fn default() -> Self {
        Self::Adaptive { warmup_frames: 5, bulk_threshold: 32 * 1024, min_pad: 64, max_pad: 255 }
    }
}

impl PaddingPolicy {
    pub fn pad_len(&self, frame_idx: u32, total_bytes: u64) -> usize {
        let (min, max) = match *self {
            Self::None => return 0,
            Self::Range { min_pad, max_pad } => (min_pad, max_pad),
            Self::Adaptive { warmup_frames, bulk_threshold, min_pad, max_pad } => {
                if frame_idx >= warmup_frames || total_bytes >= bulk_threshold {
                    return 0;
                }
                (min_pad, max_pad)
            }
        };
        if min >= max {
            return min as usize;
        }
        rand::rng().random_range(min..=max) as usize
    }
}

/// 握手伪装 HTTP 配置。
#[derive(Clone, Debug)]
pub struct HandshakeConfig<'a> {
    pub host: &'a str,
    pub path: &'a str,
    pub header_name: &'a str,
}

impl Default for HandshakeConfig<'_> {
    fn default() -> Self {
        Self { host: "cdn.example.com", path: "/api/v1/events", header_name: "X-Request-Id" }
    }
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// 鉴权失败、TLS 信道绑定不匹配或普通访客，携带已读原始字节供服务端原样回落。
    Fallback(Vec<u8>),
    InvalidFrame(&'static str),
}

impl Error {
    pub fn is_fallback(&self) -> bool {
        matches!(self, Self::Fallback(_))
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Fallback(_) => write!(f, "nyx unauthenticated request (fallback)"),
            Self::InvalidFrame(msg) => write!(f, "nyx invalid frame: {msg}"),
        }
    }
}

impl std::error::Error for Error {}

/// 防重放窗口，按分钟级时间片缓存已见过的 16 字节 Salt。
#[derive(Debug)]
pub struct ReplayCache {
    window_minutes: u64,
    inner: Mutex<ReplayState>,
}

#[derive(Debug, Default)]
struct ReplayState {
    seen: HashMap<[u8; 16], u64>,
    order: VecDeque<([u8; 16], u64)>,
}

impl ReplayCache {
    pub fn new(window_minutes: u64) -> Self {
        Self { window_minutes, inner: Mutex::new(ReplayState::default()) }
    }

    pub fn check_and_insert(&self, salt: [u8; 16], epoch: u64, now_epoch: u64) -> bool {
        if now_epoch.abs_diff(epoch) > self.window_minutes {
            return false;
        }
        let expire_before = now_epoch.saturating_sub(self.window_minutes);
        let mut guard = self.inner.lock().expect("replay cache poisoned");
        while let Some((_, ep)) = guard.order.front() {
            if *ep < expire_before {
                if let Some((old_salt, _)) = guard.order.pop_front() {
                    guard.seen.remove(&old_salt);
                }
            } else {
                break;
            }
        }
        if guard.seen.contains_key(&salt) {
            return false;
        }
        guard.seen.insert(salt, epoch);
        guard.order.push_back((salt, epoch));
        true
    }
}

pub fn current_epoch() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() / 60
}

/// 绑定外层 TLS Exporter 的客户端 HTTP 握手生成，返回本次连接随机 `salt`。
pub fn build_http_handshake(psk: &[u8], tls_exporter: &[u8; 32], cfg: &HandshakeConfig<'_>, epoch: u64, out: &mut BytesMut) -> [u8; 16] {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let tag = compute_auth_tag(psk, epoch, &salt, tls_exporter);

    let mut raw_token = [0u8; 32];
    raw_token[..16].copy_from_slice(&salt);
    raw_token[16..32].copy_from_slice(&tag);
    let token_b64 = URL_SAFE_NO_PAD.encode(raw_token);

    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\n{}: {}\r\nConnection: keep-alive\r\n\r\n",
        cfg.path, cfg.host, cfg.header_name, token_b64
    );
    out.extend_from_slice(req.as_bytes());
    salt
}

/// 校验 HTTP 头部动态凭证及 TLS Exporter 信道绑定，通过则返回 `Some(salt)`。
pub fn verify_http_handshake(
    psk: &[u8],
    tls_exporter: &[u8; 32],
    header_name: &str,
    raw_http: &[u8],
    now_epoch: u64,
    replay: &ReplayCache,
) -> Option<[u8; 16]> {
    let text = std::str::from_utf8(raw_http).ok()?;
    let mut token_str = None;
    for line in text.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(header_name)
        {
            token_str = Some(v.trim());
            break;
        }
    }
    let decoded = URL_SAFE_NO_PAD.decode(token_str?).ok()?;
    if decoded.len() != 32 {
        return None;
    }
    let salt: [u8; 16] = decoded[..16].try_into().expect("len 16");
    let recv_tag = &decoded[16..32];

    let min_ep = now_epoch.saturating_sub(replay.window_minutes);
    let max_ep = now_epoch.saturating_add(replay.window_minutes);
    let mut matched_epoch = None;
    for ep in min_ep..=max_ep {
        let expected = compute_auth_tag(psk, ep, &salt, tls_exporter);
        if constant_time_eq(&expected, recv_tag) {
            matched_epoch = Some(ep);
            break;
        }
    }
    let epoch = matched_epoch?;
    replay.check_and_insert(salt, epoch, now_epoch).then_some(salt)
}

fn compute_auth_tag(psk: &[u8], epoch: u64, salt: &[u8; 16], tls_exporter: &[u8; 32]) -> [u8; 16] {
    let auth_key = blake3::derive_key(AUTH_CONTEXT, psk);
    let mut hasher = blake3::Hasher::new_keyed(&auth_key);
    hasher.update(&epoch.to_be_bytes());
    hasher.update(salt);
    hasher.update(tls_exporter);
    let out = hasher.finalize();
    out.as_bytes()[..16].try_into().expect("len 16")
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 派生双向帧头动态掩码流（基于 BLAKE3 XOF，零堆分配）。
pub struct HeaderMasks {
    pub tx: blake3::OutputReader,
    pub rx: blake3::OutputReader,
}

impl HeaderMasks {
    pub fn derive(psk: &[u8], salt: &[u8; 16], tls_exporter: &[u8; 32], is_client: bool) -> Self {
        let mut ikm = Vec::with_capacity(psk.len() + 16 + 32);
        ikm.extend_from_slice(psk);
        ikm.extend_from_slice(salt);
        ikm.extend_from_slice(tls_exporter);

        let c2s_key = blake3::derive_key(MASK_C2S_CONTEXT, &ikm);
        let s2c_key = blake3::derive_key(MASK_S2C_CONTEXT, &ikm);

        let c2s_xof = blake3::Hasher::new_keyed(&c2s_key).finalize_xof();
        let s2c_xof = blake3::Hasher::new_keyed(&s2c_key).finalize_xof();
        if is_client { Self { tx: c2s_xof, rx: s2c_xof } } else { Self { tx: s2c_xof, rx: c2s_xof } }
    }
}

/// 按前缀模式编码 1~8 字节变长微帧头并原地异或动态掩码，随后写入载荷与随机 Padding。
#[inline]
pub fn encode_micro_frame(
    mask_stream: &mut blake3::OutputReader,
    last_stream_id: &mut Option<u32>,
    stream_id: u32,
    flags: u8,
    payload: &[u8],
    pad_len: usize,
    out: &mut BytesMut,
) -> Result<(), Error> {
    if payload.len() > MAX_PAYLOAD_LEN || pad_len > u8::MAX as usize || flags > 0x3F {
        return Err(Error::InvalidFrame("frame field out of range"));
    }

    let same_stream = *last_stream_id == Some(stream_id);
    out.clear();

    let hdr_len = if same_stream && flags == FLAG_DATA && pad_len == 0 && payload.len() < 64 {
        // Mode 00: 1B 极简微帧头 [00 | len(6)]
        out.put_u8(payload.len() as u8);
        1
    } else if same_stream && flags == FLAG_DATA && pad_len == 0 && payload.len() < 16384 {
        // Mode 01: 2B 短帧头 [01 | len_hi(6)] [len_lo(8)]
        let len = payload.len() as u16;
        out.put_u8(0x40 | ((len >> 8) as u8));
        out.put_u8((len & 0xFF) as u8);
        2
    } else if same_stream {
        // Mode 10: 4B 同流帧头 [10 | flags(6)] [pad_len(8)] [payload_len(16)]
        out.put_u8(0x80 | flags);
        out.put_u8(pad_len as u8);
        out.put_u16(payload.len() as u16);
        4
    } else {
        // Mode 11: 8B 完整帧头 [11 | flags(6)] [pad_len(8)] [payload_len(16)] [stream_id(32)]
        out.put_u8(0xC0 | flags);
        out.put_u8(pad_len as u8);
        out.put_u16(payload.len() as u16);
        out.put_u32(stream_id);
        *last_stream_id = Some(stream_id);
        8
    };

    let mut mask = [0u8; MAX_HEADER_LEN];
    mask_stream.fill(&mut mask[..hdr_len]);
    for (b, m) in out[..hdr_len].iter_mut().zip(&mask[..hdr_len]) {
        *b ^= *m;
    }

    out.reserve(payload.len() + pad_len);
    out.put_slice(payload);
    if pad_len > 0 {
        let start = out.len();
        out.resize(start + pad_len, 0);
        rand::rng().fill_bytes(&mut out[start..]);
    }
    Ok(())
}

/// 根据已解掩码的首字节确定后续帧头字节数（0 / 1 / 3 / 7）。
#[inline]
pub fn remaining_header_len(b0_unmasked: u8) -> usize {
    match b0_unmasked >> 6 {
        0b00 => 0,
        0b01 => 1,
        0b10 => 3,
        _ => 7,
    }
}

/// 解码已解掩码的 1~8 字节微帧头，返回 `(flags, pad_len, payload_len, stream_id)`。
#[inline]
pub fn decode_micro_header(b0: u8, rest: &[u8], last_stream_id: &mut Option<u32>) -> Result<(u8, usize, usize, u32), Error> {
    match b0 >> 6 {
        0b00 => {
            let sid = last_stream_id.ok_or(Error::InvalidFrame("micro header without active stream"))?;
            Ok((FLAG_DATA, 0, (b0 & 0x3F) as usize, sid))
        }
        0b01 => {
            let sid = last_stream_id.ok_or(Error::InvalidFrame("short header without active stream"))?;
            let len = (((b0 & 0x3F) as usize) << 8) | (rest[0] as usize);
            Ok((FLAG_DATA, 0, len, sid))
        }
        0b10 => {
            let sid = last_stream_id.ok_or(Error::InvalidFrame("same-stream header without active stream"))?;
            let flags = b0 & 0x3F;
            let pad_len = rest[0] as usize;
            let payload_len = u16::from_be_bytes([rest[1], rest[2]]) as usize;
            if payload_len > MAX_PAYLOAD_LEN {
                return Err(Error::InvalidFrame("payload exceeds MAX_PAYLOAD_LEN"));
            }
            Ok((flags, pad_len, payload_len, sid))
        }
        _ => {
            let flags = b0 & 0x3F;
            let pad_len = rest[0] as usize;
            let payload_len = u16::from_be_bytes([rest[1], rest[2]]) as usize;
            if payload_len > MAX_PAYLOAD_LEN {
                return Err(Error::InvalidFrame("payload exceeds MAX_PAYLOAD_LEN"));
            }
            let sid = u32::from_be_bytes([rest[3], rest[4], rest[5], rest[6]]);
            *last_stream_id = Some(sid);
            Ok((flags, pad_len, payload_len, sid))
        }
    }
}
