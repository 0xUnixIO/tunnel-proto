//! Tsubasa 密码学原语：Argon2id PSK 派生、HKDF-SHA256、AES-256-GCM、X25519、ReplayWindow。

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use hkdf::Hkdf;
use rand::Rng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

/// 协议版本 1。
pub const PROTOCOL_VERSION: u8 = 1;

/// 能力位：bit 0 = 后量子 ML-KEM-768 密钥交换。
pub const CAP_PQ: u64 = 1 << 0;
/// 流的数据按条带发（见 [`super::stripe`]），两端都支持才用。
pub const CAP_STRIPES: u64 = 1 << 1;

/// 滑动防重放窗口大小（位宽），容忍百包级网络乱序。
pub const REPLAY_WINDOW_BITS: u64 = 8128;

/// 数据包头部长度：`session_id(4) + counter(8)`。
pub const PACKET_HEADER_LEN: usize = 12;
/// AEAD Tag 长度。
pub const AEAD_TAG_LEN: usize = 16;
/// 数据包固定开销：`12 + 16 = 28` 字节。
pub const PACKET_OVERHEAD: usize = PACKET_HEADER_LEN + AEAD_TAG_LEN;

/// 从共享密码派生 32 字节 PSK（RFC 9106 Argon2id: t=3, m=64 MiB, p=4）。
pub fn derive_psk(password: &[u8]) -> [u8; 32] {
    let params = Params::new(64 * 1024, 3, 4, Some(32)).expect("valid argon2 params");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2.hash_password_into(password, b"tsubasa-psk-v1\x00\x00", &mut out).expect("argon2id derive");
    out
}

/// HKDF-SHA256 Extract。
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    prk.into()
}

/// HKDF-SHA256 Expand（32 字节）。
pub fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("valid prk len");
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm).expect("valid okm len");
    okm
}

/// 生成随机 X25519 密钥对。
pub fn generate_x25519_keypair() -> (StaticSecret, [u8; 32]) {
    let mut sk_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut sk_bytes);
    let sk = StaticSecret::from(sk_bytes);
    let pk = PublicKey::from(&sk).to_bytes();
    (sk, pk)
}

/// 计算 X25519 共享密钥。
pub fn x25519_dh(sk: &StaticSecret, peer_pk: &[u8; 32]) -> [u8; 32] {
    let pk = PublicKey::from(*peer_pk);
    sk.diffie_hellman(&pk).to_bytes()
}

/// AES-256-GCM 加密（基于 `aws-lc-rs` 硬件加速）。
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).expect("32-byte key");
    let less_safe = LessSafeKey::new(unbound);
    let mut in_out = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
    in_out.extend_from_slice(plaintext);
    less_safe.seal_in_place_append_tag(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut in_out).expect("aes-gcm seal");
    in_out
}

/// AES-256-GCM 解密（基于 `aws-lc-rs` 硬件加速）。
pub fn aead_open(key: &[u8; 32], nonce: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.len() < AEAD_TAG_LEN {
        return None;
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key).ok()?;
    let less_safe = LessSafeKey::new(unbound);
    let mut in_out = ciphertext.to_vec();
    let pt_len = less_safe.open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut in_out).ok()?.len();
    in_out.truncate(pt_len);
    Some(in_out)
}

/// 打包数据包 counter 字段：
/// bit 63: key_phase (0/1)
/// bits 62..56: path (0..15)
/// bits 55..0: number
#[inline]
pub fn pack_counter(phase: u8, path: u8, number: u64) -> u64 {
    ((phase as u64 & 1) << 63) | (((path as u64) & 0x7f) << 56) | (number & ((1u64 << 56) - 1))
}

/// 解包数据包 counter 字段 -> `(phase, path, number)`。
#[inline]
pub fn unpack_counter(counter: u64) -> (u8, u8, u64) {
    let phase = ((counter >> 63) & 1) as u8;
    let path = ((counter >> 56) & 0x7f) as u8;
    let number = counter & ((1u64 << 56) - 1);
    (phase, path, number)
}

/// 预展开密钥调度的 AES-256-GCM 会话密钥（避免每包重复展开密钥）。
pub struct CachedAeadKey {
    inner: LessSafeKey,
}

impl CachedAeadKey {
    pub fn new(key: &[u8; 32]) -> Self {
        let unbound = UnboundKey::new(&AES_256_GCM, key).expect("32-byte key");
        Self { inner: LessSafeKey::new(unbound) }
    }

    /// 封包数据帧到复用的 `out` 缓冲区。
    pub fn seal_packet_into(&self, session_id: u32, counter: u64, frame: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.reserve(PACKET_OVERHEAD + frame.len());
        out.extend_from_slice(&session_id.to_be_bytes());
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(frame);

        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_be_bytes());

        // split header (AAD) and plaintext+tag
        let (header, body) = out.split_at_mut(PACKET_HEADER_LEN);
        let mut body_vec = Vec::with_capacity(body.len() + AEAD_TAG_LEN);
        body_vec.extend_from_slice(body);
        self.inner.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&*header), &mut body_vec).expect("aes-gcm seal");
        out.truncate(PACKET_HEADER_LEN);
        out.extend_from_slice(&body_vec);
    }

    /// 封包数据帧并直接返回 `Vec<u8>`（零额外拷贝，使用 `seal_in_place_separate_tag`）。
    pub fn seal_packet(&self, session_id: u32, counter: u64, frame: &[u8]) -> Vec<u8> {
        let mut header = [0u8; PACKET_HEADER_LEN];
        header[..4].copy_from_slice(&session_id.to_be_bytes());
        header[4..12].copy_from_slice(&counter.to_be_bytes());

        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_be_bytes());

        let mut out = Vec::with_capacity(PACKET_OVERHEAD + frame.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(frame);

        let tag = self
            .inner
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&header), &mut out[PACKET_HEADER_LEN..])
            .expect("aes-gcm seal");
        out.extend_from_slice(tag.as_ref());
        out
    }

    /// 原地解密数据包，返回 `(session_id, counter, plaintext_range_end)`，明文位于 `&packet[PACKET_HEADER_LEN..end]`。
    pub fn open_packet_in_place<'a>(&self, packet: &'a mut [u8]) -> Option<(u32, u64, &'a [u8])> {
        if packet.len() < PACKET_OVERHEAD {
            return None;
        }
        let mut header = [0u8; PACKET_HEADER_LEN];
        header.copy_from_slice(&packet[..PACKET_HEADER_LEN]);
        let session_id = u32::from_be_bytes(header[..4].try_into().ok()?);
        let counter = u64::from_be_bytes(header[4..12].try_into().ok()?);

        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_be_bytes());

        let pt = self.inner.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(&header), &mut packet[PACKET_HEADER_LEN..]).ok()?;
        Some((session_id, counter, pt))
    }
}

/// 封包数据帧为网络数据包：`session_id(4) | counter(8) | AEAD(frame)`。
pub fn seal_data_packet(key: &[u8; 32], session_id: u32, counter: u64, frame: &[u8]) -> Vec<u8> {
    CachedAeadKey::new(key).seal_packet(session_id, counter, frame)
}

/// 解包网络数据包 -> `(session_id, counter, plaintext_frame)`。
/// 调用方应先校验 AEAD，通过后再调用 `ReplayWindow::accept`。
pub fn open_data_packet(key: &[u8; 32], packet: &[u8]) -> Option<(u32, u64, Vec<u8>)> {
    if packet.len() < PACKET_OVERHEAD {
        return None;
    }
    let mut buf = packet.to_vec();
    let (sid, ctr, pt) = CachedAeadKey::new(key).open_packet_in_place(&mut buf)?;
    Some((sid, ctr, pt.to_vec()))
}

/// 按 `(phase, path)` 维护的 8128 位防重放滑动窗口。
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    max_seq: u64,
    initialized: bool,
    bitmap: [u64; 127], // 127 * 64 = 8128
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self { max_seq: 0, initialized: false, bitmap: [0u64; 127] }
    }

    /// 检查 `seq` 是否在窗口内且未被接收过（不修改状态）。
    pub fn check(&self, seq: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if seq > self.max_seq {
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= REPLAY_WINDOW_BITS {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        (self.bitmap[word] & (1u64 << bit)) == 0
    }

    /// 标记 `seq` 为已接收（在 AEAD 校验成功后调用）。
    pub fn accept(&mut self, seq: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bitmap = [0u64; 127];
            self.bitmap[0] = 1;
            return true;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            self.shift_left(shift);
            self.max_seq = seq;
            self.bitmap[0] |= 1;
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= REPLAY_WINDOW_BITS {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        if (self.bitmap[word] & (1u64 << bit)) != 0 {
            return false;
        }
        self.bitmap[word] |= 1u64 << bit;
        true
    }

    fn shift_left(&mut self, shift: u64) {
        if shift >= REPLAY_WINDOW_BITS {
            self.bitmap = [0u64; 127];
            return;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = (shift % 64) as u32;
        if word_shift > 0 {
            for i in (word_shift..127).rev() {
                self.bitmap[i] = self.bitmap[i - word_shift];
            }
            self.bitmap[..word_shift].fill(0);
        }
        if bit_shift > 0 {
            for i in (1..127).rev() {
                self.bitmap[i] = (self.bitmap[i] << bit_shift) | (self.bitmap[i - 1] >> (64 - bit_shift));
            }
            self.bitmap[0] <<= bit_shift;
        }
    }
}

/// 握手防重放缓存：记录最近 240 秒内已接受的 `ephC`。
#[derive(Debug, Default)]
pub struct HandshakeReplayCache {
    seen: HashMap<[u8; 32], u64>,
}

impl HandshakeReplayCache {
    pub fn new() -> Self {
        Self { seen: HashMap::new() }
    }

    /// 检查 `eph_c` 是否未使用过，若有效则插入并清理过期条目。
    pub fn check_and_insert(&mut self, eph_c: [u8; 32], now_secs: u64) -> bool {
        self.seen.retain(|_, &mut ts| now_secs.saturating_sub(ts) <= 240);
        if self.seen.contains_key(&eph_c) {
            return false;
        }
        self.seen.insert(eph_c, now_secs);
        true
    }
}

/// 当前 Unix 秒数。
pub fn unix_now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// SHA-256 辅助函数。
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}
