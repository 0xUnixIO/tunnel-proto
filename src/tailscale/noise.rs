//! Tailscale TS2021 控制面 `Noise_IK_25519_ChaChaPoly_BLAKE2s` 握手与加密传输流。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use blake2::{Blake2s256, Digest};
use bytes::{BufMut, BytesMut};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};

use super::Key32;

const NOISE_PROTOCOL: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const TS2021_PROLOGUE: &[u8] = b"Tailscale Control Protocol v1";
const MSG_TYPE_INIT: u8 = 1;
const MSG_TYPE_RESP: u8 = 2;
const MSG_TYPE_DATA: u8 = 4;
const TS2021_VERSION: u16 = 1;

/// 执行 TS2021 Noise_IK 客户端握手，返回双向加密的 [`NoiseStream`]。
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(mut io: S, machine_priv: &[u8; 32], control_pub: &Key32) -> io::Result<NoiseStream<S>> {
    let mut state = NoiseState::new_initiator(machine_priv, control_pub);
    let init_msg = state.write_init(&[])?;

    // TS2021 握手帧格式: version(u16 be) | type(u8) | len(u16 be) | payload
    let mut pkt = BytesMut::with_capacity(5 + init_msg.len());
    pkt.put_u16(TS2021_VERSION);
    pkt.put_u8(MSG_TYPE_INIT);
    pkt.put_u16(init_msg.len() as u16);
    pkt.put_slice(&init_msg);
    io.write_all(&pkt).await?;
    io.flush().await?;

    let (msg_type, body) = read_ts2021_frame(&mut io).await?;
    if msg_type != MSG_TYPE_RESP {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected ts2021 handshake response"));
    }
    let (tx_key, rx_key) = state.read_resp(&body)?;
    Ok(NoiseStream::new(io, tx_key, rx_key))
}

/// 服务端握手（用于测试或自建兼容端）。
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(mut io: S, control_priv: &[u8; 32]) -> io::Result<(NoiseStream<S>, Key32)> {
    let (msg_type, body) = read_ts2021_frame(&mut io).await?;
    if msg_type != MSG_TYPE_INIT {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected ts2021 handshake init"));
    }
    let mut state = NoiseState::new_responder(control_priv);
    let client_pub = state.read_init(&body)?;
    let (resp_msg, rx_key, tx_key) = state.write_resp(&[])?;

    let mut pkt = BytesMut::with_capacity(5 + resp_msg.len());
    pkt.put_u16(TS2021_VERSION);
    pkt.put_u8(MSG_TYPE_RESP);
    pkt.put_u16(resp_msg.len() as u16);
    pkt.put_slice(&resp_msg);
    io.write_all(&pkt).await?;
    io.flush().await?;

    Ok((NoiseStream::new(io, tx_key, rx_key), client_pub))
}

async fn read_ts2021_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await?;
    let _ver = u16::from_be_bytes([hdr[0], hdr[1]]);
    let msg_type = hdr[2];
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok((msg_type, body))
}

struct NoiseState {
    ck: [u8; 32],
    h: [u8; 32],
    s_priv: [u8; 32],
    s_pub: [u8; 32],
    rs: [u8; 32],
    re: [u8; 32],
    e_priv: [u8; 32],
}

impl NoiseState {
    fn init_symmetric() -> ([u8; 32], [u8; 32]) {
        let mut h = [0u8; 32];
        h.copy_from_slice(&Blake2s256::digest(NOISE_PROTOCOL));
        let ck = h;
        h = hash_two(&h, TS2021_PROLOGUE);
        (ck, h)
    }

    fn new_initiator(s_priv: &[u8; 32], rs: &Key32) -> Self {
        let (ck, mut h) = Self::init_symmetric();
        h = hash_two(&h, rs.as_bytes());
        let s_pub = super::public_from_private(s_priv).0;
        Self { ck, h, s_priv: *s_priv, s_pub, rs: *rs.as_bytes(), re: [0u8; 32], e_priv: [0u8; 32] }
    }

    fn new_responder(s_priv: &[u8; 32]) -> Self {
        let (ck, mut h) = Self::init_symmetric();
        let s_pub = super::public_from_private(s_priv).0;
        h = hash_two(&h, &s_pub);
        Self { ck, h, s_priv: *s_priv, s_pub, rs: [0u8; 32], re: [0u8; 32], e_priv: [0u8; 32] }
    }

    fn write_init(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let mut e_raw = [0u8; 32];
        rand::rng().fill_bytes(&mut e_raw);
        let e_sec = StaticSecret::from(e_raw);
        let e_pub = PublicKey::from(&e_sec).to_bytes();
        self.e_priv = e_sec.to_bytes();

        self.h = hash_two(&self.h, &e_pub);
        let (ck1, k1) = kdf2(&self.ck, &dh(&self.e_priv, &self.rs));
        self.ck = ck1;

        let enc_s = aead_encrypt(&k1, 0, &self.h, &self.s_pub)?;
        self.h = hash_two(&self.h, &enc_s);

        let (ck2, k2) = kdf2(&self.ck, &dh(&self.s_priv, &self.rs));
        self.ck = ck2;

        let enc_payload = aead_encrypt(&k2, 0, &self.h, payload)?;
        self.h = hash_two(&self.h, &enc_payload);

        let mut out = Vec::with_capacity(32 + enc_s.len() + enc_payload.len());
        out.extend_from_slice(&e_pub);
        out.extend_from_slice(&enc_s);
        out.extend_from_slice(&enc_payload);
        Ok(out)
    }

    fn read_init(&mut self, msg: &[u8]) -> io::Result<Key32> {
        if msg.len() < 32 + 48 + 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "short noise init"));
        }
        self.re.copy_from_slice(&msg[..32]);
        self.h = hash_two(&self.h, &self.re);

        let (ck1, k1) = kdf2(&self.ck, &dh(&self.s_priv, &self.re));
        self.ck = ck1;

        let s_plain = aead_decrypt(&k1, 0, &self.h, &msg[32..80])?;
        if s_plain.len() != 32 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid static key"));
        }
        self.rs.copy_from_slice(&s_plain);
        self.h = hash_two(&self.h, &msg[32..80]);

        let (ck2, k2) = kdf2(&self.ck, &dh(&self.s_priv, &self.rs));
        self.ck = ck2;

        let _ = aead_decrypt(&k2, 0, &self.h, &msg[80..])?;
        self.h = hash_two(&self.h, &msg[80..]);
        Ok(Key32(self.rs))
    }

    fn write_resp(&mut self, payload: &[u8]) -> io::Result<(Vec<u8>, [u8; 32], [u8; 32])> {
        let mut e_raw = [0u8; 32];
        rand::rng().fill_bytes(&mut e_raw);
        let e_sec = StaticSecret::from(e_raw);
        let e_pub = PublicKey::from(&e_sec).to_bytes();
        self.e_priv = e_sec.to_bytes();

        self.h = hash_two(&self.h, &e_pub);
        self.ck = kdf1(&self.ck, &dh(&self.e_priv, &self.re));
        self.ck = kdf1(&self.ck, &dh(&self.e_priv, &self.rs));

        let (ck_final, k) = kdf2(&self.ck, &[]);
        self.ck = ck_final;
        let enc_payload = aead_encrypt(&k, 0, &self.h, payload)?;
        self.h = hash_two(&self.h, &enc_payload);

        let (k_i2r, k_r2i) = kdf2(&self.ck, &[]);
        let mut out = Vec::with_capacity(32 + enc_payload.len());
        out.extend_from_slice(&e_pub);
        out.extend_from_slice(&enc_payload);
        Ok((out, k_i2r, k_r2i))
    }

    fn read_resp(&mut self, msg: &[u8]) -> io::Result<([u8; 32], [u8; 32])> {
        if msg.len() < 32 + 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "short noise resp"));
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(&msg[..32]);
        self.h = hash_two(&self.h, &re);

        self.ck = kdf1(&self.ck, &dh(&self.e_priv, &re));
        self.ck = kdf1(&self.ck, &dh(&self.s_priv, &re));

        let (ck_final, k) = kdf2(&self.ck, &[]);
        self.ck = ck_final;
        let _ = aead_decrypt(&k, 0, &self.h, &msg[32..])?;
        self.h = hash_two(&self.h, &msg[32..]);

        Ok(kdf2(&self.ck, &[]))
    }
}

pub struct NoiseStream<S> {
    io: S,
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_nonce: u64,
    rx_nonce: u64,
    rx_buf: BytesMut,
}

impl<S> NoiseStream<S> {
    fn new(io: S, tx_key: [u8; 32], rx_key: [u8; 32]) -> Self {
        Self { io, tx_key, rx_key, tx_nonce: 0, rx_nonce: 0, rx_buf: BytesMut::new() }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> NoiseStream<S> {
    pub async fn send_encrypted(&mut self, plain: &[u8]) -> io::Result<()> {
        let ct = aead_encrypt(&self.tx_key, self.tx_nonce, &[], plain)?;
        self.tx_nonce += 1;
        let mut pkt = BytesMut::with_capacity(5 + ct.len());
        pkt.put_u16(TS2021_VERSION);
        pkt.put_u8(MSG_TYPE_DATA);
        pkt.put_u16(ct.len() as u16);
        pkt.put_slice(&ct);
        self.io.write_all(&pkt).await?;
        self.io.flush().await
    }

    pub async fn recv_encrypted(&mut self) -> io::Result<Vec<u8>> {
        let (msg_type, body) = read_ts2021_frame(&mut self.io).await?;
        if msg_type != MSG_TYPE_DATA {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "expected ts2021 data frame"));
        }
        let plain = aead_decrypt(&self.rx_key, self.rx_nonce, &[], &body)?;
        self.rx_nonce += 1;
        Ok(plain)
    }

    /// 供需要 `AsyncRead` 缓冲语义的简单场景使用（单帧读取）。
    pub fn buffered_len(&self) -> usize {
        self.rx_buf.len()
    }
}

impl<S: Unpin> AsyncRead for NoiseStream<S> {
    fn poll_read(self: Pin<&mut Self>, _cx: &mut Context<'_>, _buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::new(io::ErrorKind::Unsupported, "use recv_encrypted on NoiseStream")))
    }
}

fn dh(priv_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> [u8; 32] {
    let sec = StaticSecret::from(*priv_bytes);
    let pk = PublicKey::from(*pub_bytes);
    sec.diffie_hellman(&pk).to_bytes()
}

fn hash_two(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for (i, &b) in key.iter().take(64).enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let mut inner = Blake2s256::new();
    inner.update(ipad);
    inner.update(data);
    let ih: [u8; 32] = inner.finalize().into();

    let mut outer = Blake2s256::new();
    outer.update(opad);
    outer.update(ih);
    outer.finalize().into()
}

fn kdf1(ck: &[u8; 32], ikm: &[u8]) -> [u8; 32] {
    let prk = hmac_blake2s(ck, ikm);
    hmac_blake2s(&prk, &[0x01])
}

fn kdf2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac_blake2s(ck, ikm);
    let t1 = hmac_blake2s(&prk, &[0x01]);
    let mut in2 = [0u8; 33];
    in2[..32].copy_from_slice(&t1);
    in2[32] = 0x02;
    let t2 = hmac_blake2s(&prk, &in2);
    (t1, t2)
}

fn aead_encrypt(key: &[u8; 32], counter: u64, ad: &[u8], plain: &[u8]) -> io::Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: ad }).map_err(|_| io::Error::other("noise encrypt failed"))
}

fn aead_decrypt(key: &[u8; 32], counter: u64, ad: &[u8], ct: &[u8]) -> io::Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    cipher.decrypt(Nonce::from_slice(&nonce), Payload { msg: ct, aad: ad }).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "noise decrypt failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailscale::generate_keypair;

    #[tokio::test]
    async fn ts2021_noise_ik_handshake_and_data_round_trip() {
        let (srv_priv, srv_pub) = generate_keypair();
        let (cli_priv, cli_pub) = generate_keypair();
        let (c_io, s_io) = tokio::io::duplex(16 * 1024);

        let (mut cli, (mut srv, got_cli_pub)) = tokio::try_join!(connect(c_io, &cli_priv, &srv_pub), accept(s_io, &srv_priv),).unwrap();
        assert_eq!(got_cli_pub, cli_pub);

        cli.send_encrypted(b"hello ts2021").await.unwrap();
        assert_eq!(srv.recv_encrypted().await.unwrap(), b"hello ts2021");

        srv.send_encrypted(b"map-response").await.unwrap();
        assert_eq!(cli.recv_encrypted().await.unwrap(), b"map-response");
    }
}
