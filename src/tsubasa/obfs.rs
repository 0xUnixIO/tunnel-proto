//! Tsubasa 流量混淆层（PROTOCOL.md 第 7 节）：
//! `prefix[5] | nonce[12] | AES-256-CTR(key, nonce || 0x00000000, datagram)`
//!
//! 使用 `aws-lc-rs` 硬件加速的 AES-256-CTR。

use aws_lc_rs::cipher::{AES_256, DecryptionContext, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use rand::Rng;
use sha2::{Digest, Sha256};

/// 混淆层固定开销：`prefix(5) + nonce(12) = 17` 字节。
pub const OBFS_OVERHEAD: usize = 17;

/// 混淆前缀风格。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PrefixStyle {
    /// 伪装为 TLS 1.2 Application Data 记录头：`0x17 0x03 0x03 | len(u16 BE)`。
    #[default]
    TlsRecord,
    /// 随机 5 字节。
    Random,
}

/// 混淆器（基于 PSK 派生的固定 AES-256-CTR 密钥）。
#[derive(Clone)]
pub struct Obfuscator {
    key: [u8; 32],
    style: PrefixStyle,
}

impl Obfuscator {
    pub fn new(psk: &[u8; 32], style: PrefixStyle) -> Self {
        let mut h = Sha256::new();
        h.update(b"tsubasa-obfs-v1\x00");
        h.update(psk);
        let key: [u8; 32] = h.finalize().into();
        Self { key, style }
    }

    /// 封装并加密整个 UDP 数据报。
    pub fn wrap(&self, datagram: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce);

        let mut out = Vec::with_capacity(OBFS_OVERHEAD + datagram.len());
        let body_len = 12 + datagram.len();
        match self.style {
            PrefixStyle::TlsRecord => {
                out.extend_from_slice(&[0x17, 0x03, 0x03]);
                out.extend_from_slice(&(body_len as u16).to_be_bytes());
            }
            PrefixStyle::Random => {
                let mut prefix = [0u8; 5];
                rand::rng().fill_bytes(&mut prefix);
                out.extend_from_slice(&prefix);
            }
        }
        out.extend_from_slice(&nonce);
        out.extend_from_slice(datagram);

        let mut iv = [0u8; 16];
        iv[..12].copy_from_slice(&nonce);
        let cipher_key = UnboundCipherKey::new(&AES_256, &self.key).expect("32-byte key");
        let enc_key = aws_lc_rs::cipher::EncryptingKey::ctr(cipher_key).expect("ctr key");
        let ctx = EncryptionContext::Iv128(FixedLength::from(iv));
        enc_key.less_safe_encrypt(&mut out[OBFS_OVERHEAD..], ctx).expect("aes-ctr encrypt");
        out
    }

    /// 原地解封装并解密 UDP 数据报，返回明文切片（零额外 `Vec` 分配）。
    pub fn unwrap_in_place<'a>(&self, packet: &'a mut [u8]) -> Option<&'a mut [u8]> {
        if packet.len() < OBFS_OVERHEAD {
            return None;
        }
        let mut iv = [0u8; 16];
        iv[..12].copy_from_slice(&packet[5..17]);
        let cipher_key = UnboundCipherKey::new(&AES_256, &self.key).ok()?;
        let dec_key = aws_lc_rs::cipher::DecryptingKey::ctr(cipher_key).ok()?;
        let ctx = DecryptionContext::Iv128(FixedLength::from(iv));
        let body = &mut packet[OBFS_OVERHEAD..];
        dec_key.decrypt(body, ctx).ok()?;
        Some(body)
    }

    /// 解封装并解密 UDP 数据报（丢弃 5 字节前缀）。
    pub fn unwrap(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < OBFS_OVERHEAD {
            return None;
        }
        let nonce = &packet[5..17];
        let mut body = packet[17..].to_vec();

        let mut iv = [0u8; 16];
        iv[..12].copy_from_slice(nonce);
        let cipher_key = UnboundCipherKey::new(&AES_256, &self.key).ok()?;
        let dec_key = aws_lc_rs::cipher::DecryptingKey::ctr(cipher_key).ok()?;
        let ctx = DecryptionContext::Iv128(FixedLength::from(iv));
        dec_key.decrypt(&mut body, ctx).ok()?;
        Some(body)
    }
}
