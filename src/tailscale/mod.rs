//! Tailscale 协议模块（纯协议实现，不绑定系统网卡）。
//!
//! 包含：
//! - [`derp`]：DERP v2 帧编解码与客户端会话
//! - [`noise`]：Tailscale TS2021 `Noise_IK_25519_ChaChaPoly_BLAKE2s` 握手与传输加密
//! - [`control`]：TS2021 控制面消息（`RegisterRequest`/`MapRequest`/`MapResponse`）
//! - [`wg`]：基于 `boringtun` 的 WireGuard 数据面封装/解封

pub mod control;
pub mod derp;
pub mod noise;
pub mod wg;

use std::fmt;

use rand::Rng;
use x25519_dalek::{PublicKey, StaticSecret};

/// 32 字节 X25519 公钥，用于节点密钥 / 机器密钥 / Disco 密钥。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key32(pub [u8; 32]);

impl Key32 {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for b in self.0 {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        let hex = s.trim();
        if hex.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
            let str_byte = std::str::from_utf8(chunk).ok()?;
            out[i] = u8::from_str_radix(str_byte, 16).ok()?;
        }
        Some(Self(out))
    }

    pub fn to_prefixed(&self, prefix: &str) -> String {
        format!("{prefix}{}", self.to_hex())
    }

    pub fn from_prefixed(s: &str, prefix: &str) -> Option<Self> {
        Self::from_hex(s.strip_prefix(prefix)?)
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key32({}..)", &self.to_hex()[..8])
    }
}

/// 生成一对随机 X25519 密钥 `(private, public)`。
pub fn generate_keypair() -> ([u8; 32], Key32) {
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    (secret.to_bytes(), Key32(public.to_bytes()))
}

pub fn public_from_private(priv_bytes: &[u8; 32]) -> Key32 {
    let secret = StaticSecret::from(*priv_bytes);
    Key32(PublicKey::from(&secret).to_bytes())
}
