//! Tsubasa 握手与后量子密钥交换（PROTOCOL.md 第 3、6 节）。

use ml_kem::kem::{Decapsulate, DecapsulationKey, EncapsulationKey};
use ml_kem::{B32, Ciphertext, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand::{Rng, RngExt};
use x25519_dalek::StaticSecret;

use super::crypto::{CAP_PQ, PROTOCOL_VERSION, aead_open, aead_seal, generate_x25519_keypair, hkdf_expand_32, hkdf_extract, sha256, unix_now_secs, x25519_dh};

/// 握手数据报随机长度范围 [128, 280]（避开常见丢包长度窗口）。
pub const HANDSHAKE_MIN_LEN: usize = 128;
pub const HANDSHAKE_MAX_LEN: usize = 280;

/// 握手时间戳最大允许偏差（秒）。
pub const HANDSHAKE_MAX_SKEW_SECS: u64 = 120;

/// ML-KEM-768 封装公钥与密文长度。
pub const MLKEM_EK_LEN: usize = 1184;
pub const MLKEM_CT_LEN: usize = 1088;
/// KEM 分片大小（每片 89 字节，正好装入 128..=280 字节的握手期数据报）。
pub const KEM_CHUNK_LEN: usize = 89;

const FIELD_VERSIONS: u8 = 1;
const FIELD_CAPABILITIES: u8 = 2;

/// 握手协商出的初始会话密钥。
#[derive(Clone, Debug)]
pub struct SessionKeys {
    pub session_id: u32,
    pub version: u8,
    pub capabilities: u64,
    pub key_c2s: [u8; 32],
    pub key_s2c: [u8; 32],
    pub chain: Option<[u8; 32]>,
}

/// 客户端待完成的握手状态。
pub struct PendingHandshake {
    pub eph_c_sk: StaticSecret,
    pub eph_c_pk: [u8; 32],
    pub min_ver: u8,
    pub max_ver: u8,
    pub capabilities: u64,
}

/// 服务端解析到的有效握手请求。
pub struct ParsedInit {
    pub eph_c_pk: [u8; 32],
    pub timestamp: u64,
    pub min_ver: u8,
    pub max_ver: u8,
    pub capabilities: u64,
}

/// 客户端构造 Handshake-init 数据报（128..=280 字节）。
pub fn build_handshake_init(psk: &[u8; 32], capabilities: u64) -> (PendingHandshake, Vec<u8>) {
    let (eph_c_sk, eph_c_pk) = generate_x25519_keypair();
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce);

    let total_len = rand::rng().random_range(HANDSHAKE_MIN_LEN..=HANDSHAKE_MAX_LEN);
    // 4(zero) + 32(ephC) + 12(nonce) + 16(tag) = 64 字节固定开销
    let pt_len = (total_len - 64).max(64);
    let mut pt = vec![0u8; pt_len];
    pt[..8].copy_from_slice(&unix_now_secs().to_be_bytes());
    let mut pos = 8;
    // versions field
    pt[pos] = FIELD_VERSIONS;
    pt[pos + 1] = 2;
    pt[pos + 2] = PROTOCOL_VERSION;
    pt[pos + 3] = PROTOCOL_VERSION;
    pos += 4;
    // capabilities field
    pt[pos] = FIELD_CAPABILITIES;
    pt[pos + 1] = 8;
    pt[pos + 2..pos + 10].copy_from_slice(&capabilities.to_le_bytes());

    let mut info = Vec::with_capacity(22 + 32);
    info.extend_from_slice(b"tsubasa-handshake-v1|");
    info.extend_from_slice(&eph_c_pk);
    let key = hkdf_expand_32(psk, &info);
    let sealed = aead_seal(&key, &nonce, &pt, &eph_c_pk);

    let mut pkt = Vec::with_capacity(4 + 32 + 12 + sealed.len());
    pkt.extend_from_slice(&[0u8; 4]);
    pkt.extend_from_slice(&eph_c_pk);
    pkt.extend_from_slice(&nonce);
    pkt.extend_from_slice(&sealed);

    let pending = PendingHandshake { eph_c_sk, eph_c_pk, min_ver: PROTOCOL_VERSION, max_ver: PROTOCOL_VERSION, capabilities };
    (pending, pkt)
}

/// 计算用户 PSK 的 8 字节匿名提示标签（仅与 `eph_c_pk || nonce` 混掩后才可出现在线）。
pub fn user_hint_tag(user_psk: &[u8; 32]) -> [u8; 8] {
    let mut buf = [0u8; 15 + 32];
    buf[..15].copy_from_slice(b"tsubasa-uid-v1|");
    buf[15..].copy_from_slice(user_psk);
    let digest = sha256(&buf);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest[..8]);
    tag
}

/// 构造带 O(1) 匿名 EIH 提示的 Handshake-init（当客户端同时持有入站密钥与用户密钥时使用）。
pub fn build_handshake_init_eih(inbound_psk: &[u8; 32], user_psk: &[u8; 32], capabilities: u64) -> (PendingHandshake, Vec<u8>) {
    let (pending, mut pkt) = build_handshake_init(user_psk, capabilities);
    let mut info = [0u8; 16 + 32 + 12];
    info[..16].copy_from_slice(b"tsubasa-eih-v1||");
    info[16..48].copy_from_slice(&pkt[4..36]);
    info[48..60].copy_from_slice(&pkt[36..48]);
    let mask = hkdf_expand_32(inbound_psk, &info);
    let tag = user_hint_tag(user_psk);
    let mut masked = [0u8; 8];
    for i in 0..8 {
        masked[i] = tag[i] ^ mask[i];
    }
    pkt.extend_from_slice(&masked);
    (pending, pkt)
}

/// 从带 EIH 提示的握手包中还原 8 字节 `user_hint_tag` 与剥除提示后的握手包切片。
pub fn unmask_eih_tag<'a>(inbound_psk: &[u8; 32], pkt: &'a [u8]) -> Option<([u8; 8], &'a [u8])> {
    if pkt.len() < HANDSHAKE_MIN_LEN + 8 || pkt[..4] != [0, 0, 0, 0] {
        return None;
    }
    let body = &pkt[..pkt.len() - 8];
    let eih = &pkt[pkt.len() - 8..];
    let mut info = [0u8; 16 + 32 + 12];
    info[..16].copy_from_slice(b"tsubasa-eih-v1||");
    info[16..48].copy_from_slice(&pkt[4..36]);
    info[48..60].copy_from_slice(&pkt[36..48]);
    let mask = hkdf_expand_32(inbound_psk, &info);
    let mut tag = [0u8; 8];
    for i in 0..8 {
        tag[i] = eih[i] ^ mask[i];
    }
    Some((tag, body))
}

/// 服务端解析并认证 Handshake-init。
pub fn parse_handshake_init(psk: &[u8; 32], pkt: &[u8], now_secs: u64) -> Option<ParsedInit> {
    if pkt.len() < HANDSHAKE_MIN_LEN || pkt[..4] != [0, 0, 0, 0] {
        return None;
    }
    let eph_c_pk: [u8; 32] = pkt[4..36].try_into().ok()?;
    let nonce: [u8; 12] = pkt[36..48].try_into().ok()?;
    let sealed = &pkt[48..];

    let mut info = Vec::with_capacity(21 + 32);
    info.extend_from_slice(b"tsubasa-handshake-v1|");
    info.extend_from_slice(&eph_c_pk);
    let key = hkdf_expand_32(psk, &info);

    let pt = aead_open(&key, &nonce, sealed, &eph_c_pk)?;
    if pt.len() < 64 {
        return None;
    }
    let timestamp = u64::from_be_bytes(pt[..8].try_into().ok()?);
    if now_secs.abs_diff(timestamp) > HANDSHAKE_MAX_SKEW_SECS {
        return None;
    }

    let (min_ver, max_ver, capabilities) = parse_init_fields(&pt[8..]);
    Some(ParsedInit { eph_c_pk, timestamp, min_ver, max_ver, capabilities })
}

/// 无共同版本时的拒绝响应：`(min_ver, max_ver, packet)`。
pub type HandshakeRefusal = (u8, u8, Vec<u8>);

/// 服务端构造 Handshake-response 并派生会话密钥。
pub fn build_handshake_response(psk: &[u8; 32], init: &ParsedInit, server_caps: u64, session_id: u32) -> Result<(SessionKeys, Vec<u8>), HandshakeRefusal> {
    let common_min = init.min_ver.max(PROTOCOL_VERSION);
    let common_max = init.max_ver.min(PROTOCOL_VERSION);
    if common_min > common_max {
        // 无共同版本：返回 session_id = 0 的拒绝包
        let mut eph_s_rand = [0u8; 32];
        let mut nonce = [0u8; 12];
        rand::rng().fill_bytes(&mut eph_s_rand);
        rand::rng().fill_bytes(&mut nonce);
        let pkt = encode_response_pkt(psk, &init.eph_c_pk, &eph_s_rand, &nonce, 0, &[PROTOCOL_VERSION, PROTOCOL_VERSION], 0);
        return Err((PROTOCOL_VERSION, PROTOCOL_VERSION, pkt));
    }

    let version = common_max;
    let negotiated_caps = init.capabilities & server_caps;
    let (eph_s_sk, eph_s_pk) = generate_x25519_keypair();
    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce);

    let pkt = encode_response_pkt(psk, &init.eph_c_pk, &eph_s_pk, &nonce, session_id, &[version], negotiated_caps);
    let keys = derive_session_keys(psk, &eph_s_sk, &init.eph_c_pk, &init.eph_c_pk, &eph_s_pk, version, negotiated_caps, session_id);
    Ok((keys, pkt))
}

fn encode_response_pkt(
    psk: &[u8; 32],
    eph_c_pk: &[u8; 32],
    eph_s_pk: &[u8; 32],
    nonce: &[u8; 12],
    session_id: u32,
    versions: &[u8],
    capabilities: u64,
) -> Vec<u8> {
    let total_len = rand::rng().random_range(HANDSHAKE_MIN_LEN..=HANDSHAKE_MAX_LEN);
    // 32(ephS) + 12(nonce) + 16(tag) = 60 字节固定开销
    let pt_len = (total_len - 60).max(68);
    let mut pt = vec![0u8; pt_len];
    pt[..8].copy_from_slice(&unix_now_secs().to_be_bytes());
    pt[8..12].copy_from_slice(&session_id.to_be_bytes());
    let mut pos = 12;
    pt[pos] = FIELD_VERSIONS;
    pt[pos + 1] = versions.len() as u8;
    pt[pos + 2..pos + 2 + versions.len()].copy_from_slice(versions);
    pos += 2 + versions.len();
    pt[pos] = FIELD_CAPABILITIES;
    pt[pos + 1] = 8;
    pt[pos + 2..pos + 10].copy_from_slice(&capabilities.to_le_bytes());

    let mut info = Vec::with_capacity(21 + 64);
    info.extend_from_slice(b"tsubasa-handshake-v1|");
    info.extend_from_slice(eph_c_pk);
    info.extend_from_slice(eph_s_pk);
    let key = hkdf_expand_32(psk, &info);
    let sealed = aead_seal(&key, nonce, &pt, eph_s_pk);

    let mut pkt = Vec::with_capacity(32 + 12 + sealed.len());
    pkt.extend_from_slice(eph_s_pk);
    pkt.extend_from_slice(nonce);
    pkt.extend_from_slice(&sealed);
    pkt
}

/// 客户端解析 Handshake-response 并派生会话密钥。
pub fn parse_handshake_response(psk: &[u8; 32], pending: &PendingHandshake, pkt: &[u8]) -> Option<SessionKeys> {
    if pkt.len() < HANDSHAKE_MIN_LEN {
        return None;
    }
    let eph_s_pk: [u8; 32] = pkt[..32].try_into().ok()?;
    let nonce: [u8; 12] = pkt[32..44].try_into().ok()?;
    let sealed = &pkt[44..];

    let mut info = Vec::with_capacity(21 + 64);
    info.extend_from_slice(b"tsubasa-handshake-v1|");
    info.extend_from_slice(&pending.eph_c_pk);
    info.extend_from_slice(&eph_s_pk);
    let key = hkdf_expand_32(psk, &info);

    let pt = aead_open(&key, &nonce, sealed, &eph_s_pk)?;
    if pt.len() < 68 {
        return None;
    }
    let session_id = u32::from_be_bytes(pt[8..12].try_into().ok()?);
    if session_id == 0 {
        return None;
    }
    let (version, server_caps) = parse_response_fields(&pt[12..])?;
    if version < pending.min_ver || version > pending.max_ver {
        return None;
    }
    let negotiated_caps = pending.capabilities & server_caps;
    Some(derive_session_keys(psk, &pending.eph_c_sk, &eph_s_pk, &pending.eph_c_pk, &eph_s_pk, version, negotiated_caps, session_id))
}

#[allow(clippy::too_many_arguments)]
fn derive_session_keys(
    psk: &[u8; 32],
    own_sk: &StaticSecret,
    peer_pk: &[u8; 32],
    eph_c_pk: &[u8; 32],
    eph_s_pk: &[u8; 32],
    version: u8,
    capabilities: u64,
    session_id: u32,
) -> SessionKeys {
    let dh = x25519_dh(own_sk, peer_pk);
    let prk = hkdf_extract(psk, &dh);

    let mut transcript = [0u8; 65];
    transcript[..32].copy_from_slice(eph_c_pk);
    transcript[32..64].copy_from_slice(eph_s_pk);
    transcript[64] = version;

    let mut info_c2s = Vec::with_capacity(20 + 65);
    info_c2s.extend_from_slice(b"tsubasa key c2s v0|");
    info_c2s.extend_from_slice(&transcript);
    let key_c2s = hkdf_expand_32(&prk, &info_c2s);

    let mut info_s2c = Vec::with_capacity(20 + 65);
    info_s2c.extend_from_slice(b"tsubasa key s2c v0|");
    info_s2c.extend_from_slice(&transcript);
    let key_s2c = hkdf_expand_32(&prk, &info_s2c);

    let chain = if (capabilities & CAP_PQ) != 0 {
        let mut info_chain = Vec::with_capacity(17 + 65 + 8);
        info_chain.extend_from_slice(b"tsubasa chain v1|");
        info_chain.extend_from_slice(&transcript);
        info_chain.extend_from_slice(&capabilities.to_le_bytes());
        Some(hkdf_expand_32(&prk, &info_chain))
    } else {
        None
    };

    SessionKeys { session_id, version, capabilities, key_c2s, key_s2c, chain }
}

fn parse_init_fields(mut data: &[u8]) -> (u8, u8, u64) {
    let mut min_ver = PROTOCOL_VERSION;
    let mut max_ver = PROTOCOL_VERSION;
    let mut caps = 0u64;
    while data.len() >= 2 {
        let ty = data[0];
        if ty == 0 {
            break;
        }
        let len = data[1] as usize;
        if data.len() < 2 + len {
            break;
        }
        let val = &data[2..2 + len];
        match ty {
            FIELD_VERSIONS if val.len() >= 2 => {
                min_ver = val[0];
                max_ver = val[1];
            }
            FIELD_CAPABILITIES if val.len() >= 8 => {
                caps = u64::from_le_bytes(val[..8].try_into().expect("len 8"));
            }
            _ => {}
        }
        data = &data[2 + len..];
    }
    (min_ver, max_ver, caps)
}

fn parse_response_fields(mut data: &[u8]) -> Option<(u8, u64)> {
    let mut ver = None;
    let mut caps = 0u64;
    while data.len() >= 2 {
        let ty = data[0];
        if ty == 0 {
            break;
        }
        let len = data[1] as usize;
        if data.len() < 2 + len {
            break;
        }
        let val = &data[2..2 + len];
        match ty {
            FIELD_VERSIONS if !val.is_empty() => {
                ver = Some(val[0]);
            }
            FIELD_CAPABILITIES if val.len() >= 8 => {
                caps = u64::from_le_bytes(val[..8].try_into().expect("len 8"));
            }
            _ => {}
        }
        data = &data[2 + len..];
    }
    ver.map(|v| (v, caps))
}

/// 生成 ML-KEM-768 密钥对，返回 `(decapsulation_key, encapsulation_key_bytes)`。
pub fn mlkem_keygen() -> (DecapsulationKey<MlKem768Params>, Vec<u8>) {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    rand::rng().fill_bytes(&mut d);
    rand::rng().fill_bytes(&mut z);
    let (dk, ek) = MlKem768::generate_deterministic(&B32::from(d), &B32::from(z));
    (dk, ek.as_bytes().to_vec())
}

/// 服务端使用客户端发送的 `ek`（1184 字节）封装，返回 `(ciphertext_bytes, shared_secret)`。
pub fn mlkem_encapsulate(ek_bytes: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    if ek_bytes.len() != MLKEM_EK_LEN {
        return None;
    }
    let arr: ml_kem::Encoded<EncapsulationKey<MlKem768Params>> = ek_bytes.try_into().ok()?;
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&arr);
    let mut m = [0u8; 32];
    rand::rng().fill_bytes(&mut m);
    let (ct, ss) = ek.encapsulate_deterministic(&B32::from(m)).ok()?;
    let ss_bytes: [u8; 32] = ss.as_slice().try_into().ok()?;
    Some((ct.as_slice().to_vec(), ss_bytes))
}

/// 客户端使用 `dk` 解封装 `ct`（1088 字节），返回 `shared_secret`。
pub fn mlkem_decapsulate(dk: &DecapsulationKey<MlKem768Params>, ct_bytes: &[u8]) -> Option<[u8; 32]> {
    if ct_bytes.len() != MLKEM_CT_LEN {
        return None;
    }
    let ct: Ciphertext<MlKem768> = ct_bytes.try_into().ok()?;
    let ss = dk.decapsulate(&ct).ok()?;
    ss.as_slice().try_into().ok()
}

/// 从后量子共享密钥派生 phase 1 会话密钥 `(key_c2s, key_s2c)`。
pub fn derive_pq_keys(chain: &[u8; 32], shared_secret: &[u8; 32], ek_bytes: &[u8], ct_bytes: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk2 = hkdf_extract(chain, shared_secret);
    let mut transcript = Vec::with_capacity(ek_bytes.len() + ct_bytes.len());
    transcript.extend_from_slice(ek_bytes);
    transcript.extend_from_slice(ct_bytes);
    let h = sha256(&transcript);

    let mut info_c2s = Vec::with_capacity(22 + 32);
    info_c2s.extend_from_slice(b"tsubasa key c2s pq v1|");
    info_c2s.extend_from_slice(&h);
    let key_c2s = hkdf_expand_32(&prk2, &info_c2s);

    let mut info_s2c = Vec::with_capacity(22 + 32);
    info_s2c.extend_from_slice(b"tsubasa key s2c pq v1|");
    info_s2c.extend_from_slice(&h);
    let key_s2c = hkdf_expand_32(&prk2, &info_s2c);

    (key_c2s, key_s2c)
}
