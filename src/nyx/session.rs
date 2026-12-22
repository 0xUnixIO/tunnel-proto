//! Nyx 异步会话（TLS Exporter 信道绑定 + 动态掩码变长微帧头）。

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

use super::{
    Error, FLAG_DATA, FLAG_FIN, FLAG_NOISE, HandshakeConfig, HeaderMasks, MAX_HEADER_LEN, MAX_HTTP_HEADER_LEN, MAX_PAYLOAD_LEN, PaddingPolicy, ReplayCache,
    build_http_handshake, current_epoch, decode_micro_header, encode_micro_frame, remaining_header_len, verify_http_handshake,
};

const HTTP_OK_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\n\r\n";

/// 接收到的单帧视图，借用 `NyxSession` 内部复用缓冲区，零拷贝。
#[derive(Debug)]
pub struct Frame<'a> {
    pub stream_id: u32,
    pub flags: u8,
    pub payload: &'a [u8],
}

/// Nyx 客户端/服务端通用会话。
pub struct NyxSession<S> {
    io: S,
    masks: HeaderMasks,
    padding: PaddingPolicy,
    tx_last_stream: Option<u32>,
    rx_last_stream: Option<u32>,
    tx_frames: u32,
    tx_payload_bytes: u64,
    awaiting_http_resp: bool,
    write_buf: BytesMut,
    rx_pending: BytesMut,
    frame_buf: BytesMut,
}

impl<S> NyxSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// 客户端握手：`tls_exporter` 由外层 TLS 1.3 `export_keying_material` 导出。
    pub async fn connect(mut io: S, psk: &[u8], tls_exporter: &[u8; 32], cfg: &HandshakeConfig<'_>, padding: PaddingPolicy) -> Result<Self, Error> {
        let mut hello = BytesMut::with_capacity(256);
        let salt = build_http_handshake(psk, tls_exporter, cfg, current_epoch(), &mut hello);
        io.write_all(&hello).await?;
        io.flush().await?;

        let masks = HeaderMasks::derive(psk, &salt, tls_exporter, true);
        Ok(Self::new(io, masks, padding, true, BytesMut::new()))
    }

    /// 服务端握手：校验动态凭证与 `tls_exporter` 信道绑定。
    /// 若返回 `Err(Error::Fallback(raw_bytes))`，调用方可将原始字节交给真实 Web 服务。
    pub async fn accept(
        mut io: S,
        psk: &[u8],
        tls_exporter: &[u8; 32],
        header_name: &str,
        replay: &ReplayCache,
        padding: PaddingPolicy,
    ) -> Result<Self, Error> {
        let mut buf = BytesMut::with_capacity(1024);
        let header_end = loop {
            if let Some(pos) = find_header_end(&buf) {
                break pos;
            }
            if buf.len() >= MAX_HTTP_HEADER_LEN {
                return Err(Error::Fallback(buf.to_vec()));
            }
            let prev_len = buf.len();
            buf.resize(prev_len + 512, 0);
            let n = io.read(&mut buf[prev_len..]).await?;
            buf.truncate(prev_len + n);
            if n == 0 {
                return Err(Error::Fallback(buf.to_vec()));
            }
        };

        let header_bytes = buf.split_to(header_end);
        let Some(salt) = verify_http_handshake(psk, tls_exporter, header_name, &header_bytes, current_epoch(), replay) else {
            let mut full = header_bytes.to_vec();
            full.extend_from_slice(&buf);
            return Err(Error::Fallback(full));
        };

        io.write_all(HTTP_OK_RESPONSE).await?;
        io.flush().await?;

        let masks = HeaderMasks::derive(psk, &salt, tls_exporter, false);
        Ok(Self::new(io, masks, padding, false, buf))
    }

    fn new(io: S, masks: HeaderMasks, padding: PaddingPolicy, awaiting_http_resp: bool, rx_pending: BytesMut) -> Self {
        Self {
            io,
            masks,
            padding,
            tx_last_stream: None,
            rx_last_stream: None,
            tx_frames: 0,
            tx_payload_bytes: 0,
            awaiting_http_resp,
            write_buf: BytesMut::with_capacity(MAX_HEADER_LEN + MAX_PAYLOAD_LEN + 256),
            rx_pending,
            frame_buf: BytesMut::with_capacity(MAX_PAYLOAD_LEN + 256),
        }
    }

    /// 发送一帧数据（超长自动按 `MAX_PAYLOAD_LEN` 分片）。
    pub async fn send_data(&mut self, stream_id: u32, data: &[u8]) -> Result<(), Error> {
        if data.is_empty() {
            return self.send_raw(stream_id, FLAG_DATA, &[]).await;
        }
        for chunk in data.chunks(MAX_PAYLOAD_LEN) {
            self.send_raw(stream_id, FLAG_DATA, chunk).await?;
        }
        Ok(())
    }

    /// 发送流结束标志（FIN）。
    pub async fn send_fin(&mut self, stream_id: u32) -> Result<(), Error> {
        self.send_raw(stream_id, FLAG_FIN, &[]).await
    }

    /// 发送干扰/保活帧（对端透明忽略）。
    pub async fn send_noise(&mut self, len: usize) -> Result<(), Error> {
        self.io.write_all_buf(&mut self.write_buf).await?;
        let pad_len = len.min(u8::MAX as usize);
        encode_micro_frame(&mut self.masks.tx, &mut self.tx_last_stream, 0, FLAG_NOISE, &[], pad_len, &mut self.write_buf)?;
        self.io.write_all_buf(&mut self.write_buf).await?;
        Ok(())
    }

    async fn send_raw(&mut self, stream_id: u32, flags: u8, payload: &[u8]) -> Result<(), Error> {
        // 上一次写到一半被取消的话，先把那一帧补完：掩码已经往前走了，不能丢
        self.io.write_all_buf(&mut self.write_buf).await?;
        let pad_len = self.padding.pad_len(self.tx_frames, self.tx_payload_bytes);
        self.tx_frames = self.tx_frames.saturating_add(1);
        self.tx_payload_bytes = self.tx_payload_bytes.saturating_add(payload.len() as u64);

        encode_micro_frame(&mut self.masks.tx, &mut self.tx_last_stream, stream_id, flags, payload, pad_len, &mut self.write_buf)?;
        self.io.write_all_buf(&mut self.write_buf).await?;
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<(), Error> {
        self.io.flush().await?;
        Ok(())
    }

    /// 接收下一帧业务数据或 FIN。
    pub async fn recv(&mut self) -> Result<Frame<'_>, Error> {
        if self.awaiting_http_resp {
            self.consume_http_response().await?;
            self.awaiting_http_resp = false;
        }

        loop {
            let mut b0_buf = [0u8; 1];
            self.read_exact_buffered(&mut b0_buf).await?;
            let mut m0 = [0u8; 1];
            self.masks.rx.fill(&mut m0);
            let b0 = b0_buf[0] ^ m0[0];

            let rem = remaining_header_len(b0);
            let mut rest = [0u8; MAX_HEADER_LEN - 1];
            if rem > 0 {
                self.read_exact_buffered(&mut rest[..rem]).await?;
                let mut m_rest = [0u8; MAX_HEADER_LEN - 1];
                self.masks.rx.fill(&mut m_rest[..rem]);
                for (b, m) in rest[..rem].iter_mut().zip(&m_rest[..rem]) {
                    *b ^= *m;
                }
            }

            let (flags, pad_len, payload_len, stream_id) = decode_micro_header(b0, &rest[..rem], &mut self.rx_last_stream)?;

            let body_len = payload_len + pad_len;
            self.frame_buf.resize(body_len, 0);
            if body_len > 0 {
                self.read_exact_buffered_into_frame(body_len).await?;
            }

            if flags == FLAG_NOISE {
                continue;
            }
            return Ok(Frame { stream_id, flags, payload: &self.frame_buf[..payload_len] });
        }
    }

    async fn consume_http_response(&mut self) -> Result<(), Error> {
        loop {
            if let Some(pos) = find_header_end(&self.rx_pending) {
                self.rx_pending.advance(pos);
                return Ok(());
            }
            if self.rx_pending.len() >= MAX_HTTP_HEADER_LEN {
                return Err(Error::InvalidFrame("http response header too large"));
            }
            let prev = self.rx_pending.len();
            self.rx_pending.resize(prev + 256, 0);
            let n = self.io.read(&mut self.rx_pending[prev..]).await?;
            self.rx_pending.truncate(prev + n);
            if n == 0 {
                return Err(Error::Io(std::io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }

    async fn read_exact_buffered(&mut self, dst: &mut [u8]) -> Result<(), Error> {
        let from_buf = dst.len().min(self.rx_pending.len());
        if from_buf > 0 {
            dst[..from_buf].copy_from_slice(&self.rx_pending[..from_buf]);
            self.rx_pending.advance(from_buf);
        }
        if from_buf < dst.len() {
            self.io.read_exact(&mut dst[from_buf..]).await?;
        }
        Ok(())
    }

    async fn read_exact_buffered_into_frame(&mut self, total: usize) -> Result<(), Error> {
        let from_buf = total.min(self.rx_pending.len());
        if from_buf > 0 {
            self.frame_buf[..from_buf].copy_from_slice(&self.rx_pending[..from_buf]);
            self.rx_pending.advance(from_buf);
        }
        if from_buf < total {
            self.io.read_exact(&mut self.frame_buf[from_buf..total]).await?;
        }
        Ok(())
    }

    pub fn into_inner(self) -> S {
        self.io
    }

    /// 拆分为独立的读写半部，供全双工转发使用。
    pub fn into_split(self) -> (NyxReader<ReadHalf<S>>, NyxWriter<WriteHalf<S>>) {
        let (r, w) = tokio::io::split(self.io);
        let reader = NyxReader {
            io: r,
            rx_mask: self.masks.rx,
            rx_last_stream: self.rx_last_stream,
            awaiting_http_resp: self.awaiting_http_resp,
            rx_pending: self.rx_pending,
            frame_buf: self.frame_buf,
        };
        let writer = NyxWriter {
            io: w,
            tx_mask: self.masks.tx,
            padding: self.padding,
            tx_last_stream: self.tx_last_stream,
            tx_frames: self.tx_frames,
            tx_payload_bytes: self.tx_payload_bytes,
            write_buf: self.write_buf,
        };
        (reader, writer)
    }
}

pub struct NyxReader<R> {
    io: R,
    rx_mask: blake3::OutputReader,
    rx_last_stream: Option<u32>,
    awaiting_http_resp: bool,
    rx_pending: BytesMut,
    frame_buf: BytesMut,
}

impl<R: AsyncRead + Unpin> NyxReader<R> {
    pub async fn recv(&mut self) -> Result<Frame<'_>, Error> {
        if self.awaiting_http_resp {
            loop {
                if let Some(pos) = find_header_end(&self.rx_pending) {
                    self.rx_pending.advance(pos);
                    break;
                }
                if self.rx_pending.len() >= MAX_HTTP_HEADER_LEN {
                    return Err(Error::InvalidFrame("http response header too large"));
                }
                let prev = self.rx_pending.len();
                self.rx_pending.resize(prev + 256, 0);
                let n = self.io.read(&mut self.rx_pending[prev..]).await?;
                self.rx_pending.truncate(prev + n);
                if n == 0 {
                    return Err(Error::Io(std::io::ErrorKind::UnexpectedEof.into()));
                }
            }
            self.awaiting_http_resp = false;
        }

        loop {
            let mut b0_buf = [0u8; 1];
            self.read_exact_buffered(&mut b0_buf).await?;
            let mut m0 = [0u8; 1];
            self.rx_mask.fill(&mut m0);
            let b0 = b0_buf[0] ^ m0[0];

            let rem = remaining_header_len(b0);
            let mut rest = [0u8; MAX_HEADER_LEN - 1];
            if rem > 0 {
                self.read_exact_buffered(&mut rest[..rem]).await?;
                let mut m_rest = [0u8; MAX_HEADER_LEN - 1];
                self.rx_mask.fill(&mut m_rest[..rem]);
                for (b, m) in rest[..rem].iter_mut().zip(&m_rest[..rem]) {
                    *b ^= *m;
                }
            }

            let (flags, pad_len, payload_len, stream_id) = decode_micro_header(b0, &rest[..rem], &mut self.rx_last_stream)?;
            let body_len = payload_len + pad_len;
            self.frame_buf.resize(body_len, 0);
            if body_len > 0 {
                self.read_exact_buffered_into_frame(body_len).await?;
            }
            if flags == FLAG_NOISE {
                continue;
            }
            return Ok(Frame { stream_id, flags, payload: &self.frame_buf[..payload_len] });
        }
    }

    async fn read_exact_buffered(&mut self, dst: &mut [u8]) -> Result<(), Error> {
        let from_buf = dst.len().min(self.rx_pending.len());
        if from_buf > 0 {
            dst[..from_buf].copy_from_slice(&self.rx_pending[..from_buf]);
            self.rx_pending.advance(from_buf);
        }
        if from_buf < dst.len() {
            self.io.read_exact(&mut dst[from_buf..]).await?;
        }
        Ok(())
    }

    async fn read_exact_buffered_into_frame(&mut self, total: usize) -> Result<(), Error> {
        let from_buf = total.min(self.rx_pending.len());
        if from_buf > 0 {
            self.frame_buf[..from_buf].copy_from_slice(&self.rx_pending[..from_buf]);
            self.rx_pending.advance(from_buf);
        }
        if from_buf < total {
            self.io.read_exact(&mut self.frame_buf[from_buf..total]).await?;
        }
        Ok(())
    }
}

pub struct NyxWriter<W> {
    io: W,
    tx_mask: blake3::OutputReader,
    padding: PaddingPolicy,
    tx_last_stream: Option<u32>,
    tx_frames: u32,
    tx_payload_bytes: u64,
    write_buf: BytesMut,
}

impl<W: AsyncWrite + Unpin> NyxWriter<W> {
    pub async fn send_data(&mut self, stream_id: u32, data: &[u8]) -> Result<(), Error> {
        if data.is_empty() {
            return self.send_raw(stream_id, FLAG_DATA, &[]).await;
        }
        for chunk in data.chunks(MAX_PAYLOAD_LEN) {
            self.send_raw(stream_id, FLAG_DATA, chunk).await?;
        }
        Ok(())
    }

    pub async fn send_fin(&mut self, stream_id: u32) -> Result<(), Error> {
        self.send_raw(stream_id, FLAG_FIN, &[]).await
    }

    pub async fn flush(&mut self) -> Result<(), Error> {
        self.io.flush().await?;
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<(), Error> {
        self.io.shutdown().await?;
        Ok(())
    }

    async fn send_raw(&mut self, stream_id: u32, flags: u8, payload: &[u8]) -> Result<(), Error> {
        // 上一次写到一半被取消的话，先把那一帧补完：掩码已经往前走了，不能丢
        self.io.write_all_buf(&mut self.write_buf).await?;
        let pad_len = self.padding.pad_len(self.tx_frames, self.tx_payload_bytes);
        self.tx_frames = self.tx_frames.saturating_add(1);
        self.tx_payload_bytes = self.tx_payload_bytes.saturating_add(payload.len() as u64);

        encode_micro_frame(&mut self.tx_mask, &mut self.tx_last_stream, stream_id, flags, payload, pad_len, &mut self.write_buf)?;
        self.io.write_all_buf(&mut self.write_buf).await?;
        Ok(())
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn zero_rtt_and_all_micro_header_modes_round_trip() {
        let psk = b"nyx-tls-native-psk";
        let exporter = [0x42u8; 32];
        let replay = ReplayCache::new(1);
        let cfg = HandshakeConfig::default();
        let (c_io, s_io) = tokio::io::duplex(256 * 1024);

        let mut client = NyxSession::connect(c_io, psk, &exporter, &cfg, PaddingPolicy::None).await.unwrap();
        // 触发 Mode 11 (8B, 新流9), Mode 00 (1B, <64B), Mode 01 (2B, <16KB), Mode 10 (4B, 32KB), 再切换流10
        let small = vec![0x11u8; 24];
        let medium = vec![0x22u8; 1200];
        let large = vec![0x33u8; 32 * 1024];
        client.send_data(9, &small).await.unwrap();
        client.send_data(9, &small).await.unwrap();
        client.send_data(9, &medium).await.unwrap();
        client.send_data(9, &large).await.unwrap();
        client.send_data(10, b"switch").await.unwrap();
        client.send_fin(10).await.unwrap();
        client.flush().await.unwrap();

        let mut server = NyxSession::accept(s_io, psk, &exporter, cfg.header_name, &replay, PaddingPolicy::None).await.unwrap();

        assert_eq!(server.recv().await.unwrap().payload, small.as_slice());
        assert_eq!(server.recv().await.unwrap().payload, small.as_slice());
        assert_eq!(server.recv().await.unwrap().payload, medium.as_slice());
        assert_eq!(server.recv().await.unwrap().payload, large.as_slice());
        let sw = server.recv().await.unwrap();
        assert_eq!((sw.stream_id, sw.payload), (10, b"switch".as_slice()));
        let fin = server.recv().await.unwrap();
        assert_eq!((fin.stream_id, fin.flags), (10, FLAG_FIN));
    }

    #[tokio::test]
    async fn tls_exporter_mismatch_triggers_fallback() {
        let psk = b"nyx-tls-native-psk";
        let client_exporter = [0x11u8; 32];
        let mitm_exporter = [0x99u8; 32];
        let replay = ReplayCache::new(1);
        let cfg = HandshakeConfig::default();
        let (c_io, s_io) = tokio::io::duplex(8192);

        let _client = NyxSession::connect(c_io, psk, &client_exporter, &cfg, PaddingPolicy::default()).await.unwrap();
        let res = NyxSession::accept(s_io, psk, &mitm_exporter, cfg.header_name, &replay, PaddingPolicy::default()).await;
        assert!(matches!(res, Err(Error::Fallback(_))));
    }

    #[tokio::test]
    async fn normal_browser_or_prober_triggers_fallback_with_raw_bytes() {
        let psk = b"nyx-tls-native-psk";
        let exporter = [0x42u8; 32];
        let replay = ReplayCache::new(1);
        let (mut c_io, s_io) = tokio::io::duplex(8192);

        let probe_req = b"GET /index.html HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n";
        c_io.write_all(probe_req).await.unwrap();
        c_io.flush().await.unwrap();

        let Err(Error::Fallback(raw)) = NyxSession::accept(s_io, psk, &exporter, "X-Request-Id", &replay, PaddingPolicy::default()).await else {
            panic!("expected fallback error");
        };
        assert_eq!(raw, probe_req);
    }

    #[tokio::test]
    async fn replay_handshake_triggers_fallback() {
        let psk = b"nyx-tls-native-psk";
        let exporter = [0x42u8; 32];
        let replay = ReplayCache::new(1);
        let cfg = HandshakeConfig::default();

        let mut raw_hello = BytesMut::new();
        build_http_handshake(psk, &exporter, &cfg, current_epoch(), &mut raw_hello);

        let (mut c1, s1) = tokio::io::duplex(8192);
        c1.write_all(&raw_hello).await.unwrap();
        assert!(NyxSession::accept(s1, psk, &exporter, cfg.header_name, &replay, PaddingPolicy::None).await.is_ok());

        let (mut c2, s2) = tokio::io::duplex(8192);
        c2.write_all(&raw_hello).await.unwrap();
        let res = NyxSession::accept(s2, psk, &exporter, cfg.header_name, &replay, PaddingPolicy::None).await;
        assert!(matches!(res, Err(Error::Fallback(_))));
    }

    #[tokio::test]
    async fn noise_frames_are_skipped_transparently() {
        let psk = b"noise-psk";
        let exporter = [0x77u8; 32];
        let replay = ReplayCache::new(1);
        let cfg = HandshakeConfig::default();
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);

        let (mut client, mut server) = tokio::try_join!(
            NyxSession::connect(c_io, psk, &exporter, &cfg, PaddingPolicy::None),
            NyxSession::accept(s_io, psk, &exporter, cfg.header_name, &replay, PaddingPolicy::None),
        )
        .unwrap();

        client.send_noise(120).await.unwrap();
        client.send_data(1, b"ok").await.unwrap();
        client.flush().await.unwrap();

        let f = server.recv().await.unwrap();
        assert_eq!(f.stream_id, 1);
        assert_eq!(f.payload, b"ok");
    }

    #[tokio::test]
    async fn a_cancelled_write_is_finished_by_the_next() {
        let (psk, exporter, cfg) = (b"psk", [1u8; 32], HandshakeConfig::default());
        let (c_io, s_io) = tokio::io::duplex(1024);
        let replay = ReplayCache::new(1);
        let (c, s) = tokio::join!(
            NyxSession::connect(c_io, psk, &exporter, &cfg, PaddingPolicy::None),
            NyxSession::accept(s_io, psk, &exporter, cfg.header_name, &replay, PaddingPolicy::None),
        );
        let (_r, mut w) = s.unwrap().into_split();
        let (mut r, _w) = c.unwrap().into_split();
        let big = vec![7u8; 9000];
        assert!(tokio::time::timeout(std::time::Duration::from_millis(50), w.send_data(1, &big)).await.is_err());
        let t = tokio::spawn(async move {
            w.send_data(2, b"next").await.unwrap();
            w.flush().await.unwrap();
        });
        let f = r.recv().await.unwrap();
        assert_eq!((f.stream_id, f.payload), (1, &big[..]));
        let f = r.recv().await.unwrap();
        assert_eq!((f.stream_id, f.payload), (2, &b"next"[..]));
        t.await.unwrap();
    }
}
