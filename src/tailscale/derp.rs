//! Tailscale DERP v2 协议帧编解码与客户端/服务端握手。

use std::io;

use bytes::{BufMut, BytesMut};
use crypto_box::aead::Aead;
use crypto_box::{PublicKey as BoxPublicKey, SalsaBox, SecretKey as BoxSecretKey};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::Key32;

pub const MAGIC: &[u8; 8] = b"DERP\xF0\x9F\x94\x91"; // "DERP🔑"

pub const FRAME_SERVER_KEY: u8 = 0x01;
pub const FRAME_CLIENT_INFO: u8 = 0x02;
pub const FRAME_SERVER_INFO: u8 = 0x03;
pub const FRAME_SEND_PACKET: u8 = 0x04;
pub const FRAME_RECV_PACKET: u8 = 0x05;
pub const FRAME_KEEP_ALIVE: u8 = 0x06;
pub const FRAME_NOTE_PREFERRED: u8 = 0x07;
pub const FRAME_PING: u8 = 0x10;
pub const FRAME_PONG: u8 = 0x11;

pub const MAX_FRAME_LEN: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DerpFrame {
    ServerKey(Key32),
    ClientInfo { node_key: Key32, ciphertext: Vec<u8> },
    ServerInfo(Vec<u8>),
    SendPacket { dst: Key32, data: Vec<u8> },
    RecvPacket { src: Key32, data: Vec<u8> },
    KeepAlive,
    NotePreferred(bool),
    Ping([u8; 8]),
    Pong([u8; 8]),
    Unknown { kind: u8, payload: Vec<u8> },
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, kind: u8, payload: &[u8]) -> io::Result<()> {
    let mut hdr = [0u8; 5];
    hdr[0] = kind;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    w.write_all(&hdr).await?;
    if !payload.is_empty() {
        w.write_all(payload).await?;
    }
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<DerpFrame> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await?;
    let kind = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "derp frame too large"));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }

    match kind {
        FRAME_SERVER_KEY => {
            if payload.len() < 40 || &payload[..8] != MAGIC {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid derp server key"));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&payload[8..40]);
            Ok(DerpFrame::ServerKey(Key32(k)))
        }
        FRAME_CLIENT_INFO => {
            if payload.len() < 32 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short derp client info"));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&payload[..32]);
            Ok(DerpFrame::ClientInfo { node_key: Key32(k), ciphertext: payload[32..].to_vec() })
        }
        FRAME_SERVER_INFO => Ok(DerpFrame::ServerInfo(payload)),
        FRAME_SEND_PACKET => {
            if payload.len() < 32 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short derp send packet"));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&payload[..32]);
            Ok(DerpFrame::SendPacket { dst: Key32(k), data: payload[32..].to_vec() })
        }
        FRAME_RECV_PACKET => {
            if payload.len() < 32 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short derp recv packet"));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&payload[..32]);
            Ok(DerpFrame::RecvPacket { src: Key32(k), data: payload[32..].to_vec() })
        }
        FRAME_KEEP_ALIVE => Ok(DerpFrame::KeepAlive),
        FRAME_NOTE_PREFERRED => Ok(DerpFrame::NotePreferred(payload.first().copied().unwrap_or(0) != 0)),
        FRAME_PING if payload.len() == 8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(&payload);
            Ok(DerpFrame::Ping(b))
        }
        FRAME_PONG if payload.len() == 8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(&payload);
            Ok(DerpFrame::Pong(b))
        }
        _ => Ok(DerpFrame::Unknown { kind, payload }),
    }
}

/// DERP 客户端会话（在已升级为 DERP 的 TLS/TCP 流上运行）。
pub struct DerpClient<S> {
    io: S,
    server_key: Key32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> DerpClient<S> {
    /// 执行 DERP 握手：读取 `ServerKey`，用 NaCl Box 发送加密的 `ClientInfo`，等待 `ServerInfo`。
    pub async fn connect(mut io: S, node_priv: &[u8; 32]) -> io::Result<Self> {
        let DerpFrame::ServerKey(server_key) = read_frame(&mut io).await? else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "expected derp server key"));
        };

        let node_pub = super::public_from_private(node_priv);
        let box_sk = BoxSecretKey::from(*node_priv);
        let box_pk = BoxPublicKey::from(*server_key.as_bytes());
        let salsa = SalsaBox::new(&box_pk, &box_sk);

        let mut nonce_bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = crypto_box::Nonce::from_slice(&nonce_bytes);
        let info_json = br#"{"Version":2}"#;
        let sealed = salsa.encrypt(nonce, &info_json[..]).map_err(|_| io::Error::other("derp client info encrypt failed"))?;

        let mut payload = BytesMut::with_capacity(32 + 24 + sealed.len());
        payload.put_slice(node_pub.as_bytes());
        payload.put_slice(&nonce_bytes);
        payload.put_slice(&sealed);
        write_frame(&mut io, FRAME_CLIENT_INFO, &payload).await?;
        io.flush().await?;

        match read_frame(&mut io).await? {
            DerpFrame::ServerInfo(_) => {}
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "expected derp server info")),
        }

        Ok(Self { io, server_key })
    }

    pub fn server_key(&self) -> Key32 {
        self.server_key
    }

    pub async fn send_packet(&mut self, dst: Key32, packet: &[u8]) -> io::Result<()> {
        let mut buf = BytesMut::with_capacity(32 + packet.len());
        buf.put_slice(dst.as_bytes());
        buf.put_slice(packet);
        write_frame(&mut self.io, FRAME_SEND_PACKET, &buf).await?;
        self.io.flush().await
    }

    pub async fn send_keep_alive(&mut self) -> io::Result<()> {
        write_frame(&mut self.io, FRAME_KEEP_ALIVE, &[]).await?;
        self.io.flush().await
    }

    pub async fn send_note_preferred(&mut self, preferred: bool) -> io::Result<()> {
        write_frame(&mut self.io, FRAME_NOTE_PREFERRED, &[u8::from(preferred)]).await?;
        self.io.flush().await
    }

    pub async fn recv(&mut self) -> io::Result<DerpFrame> {
        loop {
            let frame = read_frame(&mut self.io).await?;
            if let DerpFrame::Ping(nonce) = frame {
                write_frame(&mut self.io, FRAME_PONG, &nonce).await?;
                self.io.flush().await?;
                continue;
            }
            return Ok(frame);
        }
    }

    pub fn into_split(self) -> (tokio::io::ReadHalf<S>, tokio::io::WriteHalf<S>) {
        tokio::io::split(self.io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailscale::generate_keypair;

    #[tokio::test]
    async fn derp_handshake_and_packet_round_trip() {
        let (srv_priv, srv_pub) = generate_keypair();
        let (cli_priv, cli_pub) = generate_keypair();
        let peer_pub = generate_keypair().1;

        let (c_io, mut s_io) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            let mut key_payload = BytesMut::with_capacity(40);
            key_payload.put_slice(MAGIC);
            key_payload.put_slice(srv_pub.as_bytes());
            write_frame(&mut s_io, FRAME_SERVER_KEY, &key_payload).await.unwrap();
            s_io.flush().await.unwrap();

            let DerpFrame::ClientInfo { node_key, ciphertext } = read_frame(&mut s_io).await.unwrap() else {
                panic!("expected client info");
            };
            assert_eq!(node_key, cli_pub);

            let box_sk = BoxSecretKey::from(srv_priv);
            let box_pk = BoxPublicKey::from(*node_key.as_bytes());
            let salsa = SalsaBox::new(&box_pk, &box_sk);
            let nonce = crypto_box::Nonce::from_slice(&ciphertext[..24]);
            let plain = salsa.decrypt(nonce, &ciphertext[24..]).unwrap();
            assert_eq!(plain, br#"{"Version":2}"#);

            write_frame(&mut s_io, FRAME_SERVER_INFO, br#"{"Version":2}"#).await.unwrap();
            s_io.flush().await.unwrap();

            let DerpFrame::SendPacket { dst, data } = read_frame(&mut s_io).await.unwrap() else {
                panic!("expected send packet");
            };
            assert_eq!(dst, peer_pub);
            assert_eq!(data, b"wg-encrypted-payload");

            let mut reply = BytesMut::with_capacity(32 + 5);
            reply.put_slice(peer_pub.as_bytes());
            reply.put_slice(b"reply");
            write_frame(&mut s_io, FRAME_RECV_PACKET, &reply).await.unwrap();
            s_io.flush().await.unwrap();
        });

        let mut cli = DerpClient::connect(c_io, &cli_priv).await.unwrap();
        assert_eq!(cli.server_key(), srv_pub);
        cli.send_packet(peer_pub, b"wg-encrypted-payload").await.unwrap();
        let DerpFrame::RecvPacket { src, data } = cli.recv().await.unwrap() else {
            panic!("expected recv packet");
        };
        assert_eq!(src, peer_pub);
        assert_eq!(data, b"reply");
        server_task.await.unwrap();
    }
}
