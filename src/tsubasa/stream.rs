//! 基于 Tsubasa 抗丢包数据报隧道的多路复用可靠流层（服务端与客户端共用）。
//!
//! 每条流拥有独立的 `stream_id` 与按序 `seq`，支持累计 ACK 与超时重传，
//! 避免在 Tsubasa 之上再跑 `TCP-over-TUN` 造成的全局队头阻塞。

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::addr::{self, Target};
use crate::tsubasa::session::{TsubasaClient, TsubasaServerStream};

const KIND_OPEN: u8 = 0x01;
const KIND_DATA: u8 = 0x02;
const KIND_ACK: u8 = 0x03;
const KIND_FIN: u8 = 0x04;
const KIND_RST: u8 = 0x05;

const MAX_CHUNK: usize = 1100;
const RETRANSMIT_MS: u64 = 180;

#[derive(Clone, Debug)]
struct MuxFrame {
    kind: u8,
    stream_id: u32,
    seq: u32,
    payload: Bytes,
}

impl MuxFrame {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.payload.len());
        out.push(self.kind);
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 9 {
            return None;
        }
        let kind = raw[0];
        let stream_id = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]);
        let seq = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]);
        Some(Self { kind, stream_id, seq, payload: Bytes::copy_from_slice(&raw[9..]) })
    }
}

struct SentChunk {
    frame: Vec<u8>,
    sent_at: Instant,
}

struct StreamState {
    next_tx_seq: u32,
    unacked: BTreeMap<u32, SentChunk>,
    next_rx_seq: u32,
    rx_ooo: BTreeMap<u32, Bytes>,
    rx_tx: Option<mpsc::UnboundedSender<Bytes>>,
    rx_fin_seq: Option<u32>,
    rx_closed: bool,
    tx_closed: bool,
}

impl StreamState {
    fn new(start_rx_seq: u32, rx_tx: mpsc::UnboundedSender<Bytes>) -> Self {
        Self {
            next_tx_seq: 1,
            unacked: BTreeMap::new(),
            next_rx_seq: start_rx_seq,
            rx_ooo: BTreeMap::new(),
            rx_tx: Some(rx_tx),
            rx_fin_seq: None,
            rx_closed: false,
            tx_closed: false,
        }
    }

    fn push_in_order(&mut self, seq: u32, data: Bytes) {
        if seq < self.next_rx_seq || self.rx_closed {
            return;
        }
        if seq == self.next_rx_seq {
            if let Some(ref tx) = self.rx_tx {
                let _ = tx.send(data);
            }
            self.next_rx_seq += 1;
            while let Some(next_data) = self.rx_ooo.remove(&self.next_rx_seq) {
                if let Some(ref tx) = self.rx_tx {
                    let _ = tx.send(next_data);
                }
                self.next_rx_seq += 1;
            }
            if let Some(fin_seq) = self.rx_fin_seq
                && self.next_rx_seq >= fin_seq
            {
                self.rx_closed = true;
                self.rx_tx = None;
            }
        } else {
            self.rx_ooo.entry(seq).or_insert(data);
        }
    }

    fn mark_fin(&mut self, fin_seq: u32) {
        self.rx_fin_seq = Some(fin_seq);
        if self.next_rx_seq >= fin_seq {
            self.rx_closed = true;
            self.rx_tx = None;
        }
    }
}

struct MuxGuard(Vec<tokio::task::JoinHandle<()>>);

impl Drop for MuxGuard {
    fn drop(&mut self) {
        for t in &self.0 {
            t.abort();
        }
    }
}

#[derive(Clone)]
pub struct TsubasaMux {
    streams: Arc<Mutex<HashMap<u32, StreamState>>>,
    tx_out: mpsc::Sender<Vec<u8>>,
    next_stream_id: Arc<AtomicU32>,
    _guard: Option<Arc<MuxGuard>>,
}

impl TsubasaMux {
    /// 基于已建连的 [`TsubasaClient`] 创建客户端多路复用器。
    pub fn from_client(client: Arc<TsubasaClient>) -> Self {
        let (tx_out, mut rx_out) = mpsc::channel::<Vec<u8>>(512);
        let streams: Arc<Mutex<HashMap<u32, StreamState>>> = Arc::new(Mutex::new(HashMap::new()));

        let tx_client = client.clone();
        let t1 = tokio::spawn(async move {
            while let Some(pkt) = rx_out.recv().await {
                if tx_client.send(&pkt).await.is_err() {
                    break;
                }
            }
        });

        let rx_streams = streams.clone();
        let rx_tx = tx_out.clone();
        let t2 = tokio::spawn(async move {
            while let Ok(pkt) = client.recv().await {
                if let Some(frame) = MuxFrame::decode(&pkt) {
                    handle_incoming(&rx_streams, &rx_tx, frame, None);
                }
            }
            close_all_streams(&rx_streams);
        });

        let t3 = spawn_retransmit_task(streams.clone(), tx_out.clone());
        Self { streams, tx_out, next_stream_id: Arc::new(AtomicU32::new(1)), _guard: Some(Arc::new(MuxGuard(vec![t1, t2, t3]))) }
    }

    /// 基于服务端接入的 [`TsubasaServerStream`] 创建服务端多路复用器，返回 `(mux, accepted_streams_rx)`。
    pub fn from_server(server: TsubasaServerStream) -> (Self, mpsc::Receiver<(Target, TsubasaStream)>) {
        let server = Arc::new(server);
        let (tx_out, mut rx_out) = mpsc::channel::<Vec<u8>>(512);
        let (accept_tx, accept_rx) = mpsc::channel::<(Target, TsubasaStream)>(64);
        let streams: Arc<Mutex<HashMap<u32, StreamState>>> = Arc::new(Mutex::new(HashMap::new()));

        let tx_srv = server.clone();
        let t1 = tokio::spawn(async move {
            while let Some(pkt) = rx_out.recv().await {
                if tx_srv.send(&pkt).await.is_err() {
                    break;
                }
            }
        });

        let rx_streams = streams.clone();
        let rx_tx = tx_out.clone();
        let next_stream_id = Arc::new(AtomicU32::new(2));
        let mux_for_accept = Self { streams: streams.clone(), tx_out: tx_out.clone(), next_stream_id: next_stream_id.clone(), _guard: None };
        let t2 = tokio::spawn(async move {
            while let Some(pkt) = server.recv().await {
                if let Some(frame) = MuxFrame::decode(&pkt) {
                    handle_incoming(&rx_streams, &rx_tx, frame, Some((&accept_tx, &mux_for_accept)));
                }
            }
            close_all_streams(&rx_streams);
        });

        let t3 = spawn_retransmit_task(streams.clone(), tx_out.clone());
        let mux_handle = Self { streams, tx_out, next_stream_id, _guard: Some(Arc::new(MuxGuard(vec![t1, t2, t3]))) };
        (mux_handle, accept_rx)
    }

    /// 客户端打开一条新流并发送目标地址。
    pub async fn open_stream(&self, target: &Target) -> io::Result<TsubasaStream> {
        let stream_id = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let mut addr_buf = BytesMut::with_capacity(64);
        addr::write(&mut addr_buf, target, addr::SOCKS);

        let open_frame = MuxFrame { kind: KIND_OPEN, stream_id, seq: 0, payload: addr_buf.freeze() };
        let encoded = open_frame.encode();

        let (rx_tx, rx_ch) = mpsc::unbounded_channel();
        {
            let mut guard = self.streams.lock().unwrap();
            let mut st = StreamState::new(1, rx_tx);
            st.unacked.insert(0, SentChunk { frame: encoded.clone(), sent_at: Instant::now() });
            guard.insert(stream_id, st);
        }

        self.tx_out.send(encoded).await.map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok(TsubasaStream::new(stream_id, self.streams.clone(), self.tx_out.clone(), rx_ch))
    }
}

fn spawn_retransmit_task(streams: Arc<Mutex<HashMap<u32, StreamState>>>, tx_out: mpsc::Sender<Vec<u8>>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(60));
        loop {
            tick.tick().await;
            if tx_out.is_closed() {
                break;
            }
            let now = Instant::now();
            let mut to_resend = Vec::new();
            {
                let mut guard = streams.lock().unwrap();
                for st in guard.values_mut() {
                    for chunk in st.unacked.values_mut() {
                        if now.duration_since(chunk.sent_at) >= Duration::from_millis(RETRANSMIT_MS) {
                            chunk.sent_at = now;
                            to_resend.push(chunk.frame.clone());
                        }
                    }
                }
            }
            for pkt in to_resend {
                if tx_out.try_send(pkt).is_err() {
                    break;
                }
            }
        }
    })
}

fn handle_incoming(
    streams: &Arc<Mutex<HashMap<u32, StreamState>>>,
    tx_out: &mpsc::Sender<Vec<u8>>,
    frame: MuxFrame,
    accept: Option<(&mpsc::Sender<(Target, TsubasaStream)>, &TsubasaMux)>,
) {
    match frame.kind {
        KIND_OPEN => {
            if let Some((accept_tx, mux)) = accept {
                let mut cur = &frame.payload[..];
                if let Ok(target) = parse_socks_target(&mut cur) {
                    let rx_ch_opt = {
                        let mut guard = streams.lock().unwrap();
                        if let std::collections::hash_map::Entry::Vacant(e) = guard.entry(frame.stream_id) {
                            let (rx_tx, rx_ch) = mpsc::unbounded_channel();
                            e.insert(StreamState::new(1, rx_tx));
                            Some(rx_ch)
                        } else {
                            None
                        }
                    };
                    let ack = MuxFrame { kind: KIND_ACK, stream_id: frame.stream_id, seq: 1, payload: Bytes::new() }.encode();
                    let _ = tx_out.try_send(ack);
                    if let Some(rx_ch) = rx_ch_opt {
                        let s = TsubasaStream::new(frame.stream_id, streams.clone(), tx_out.clone(), rx_ch);
                        let _ = accept_tx.try_send((target, s));
                        let _ = mux;
                    }
                }
            }
        }
        KIND_DATA => {
            let ack_seq = {
                let mut guard = streams.lock().unwrap();
                let Some(st) = guard.get_mut(&frame.stream_id) else { return };
                st.push_in_order(frame.seq, frame.payload);
                st.next_rx_seq
            };
            let ack = MuxFrame { kind: KIND_ACK, stream_id: frame.stream_id, seq: ack_seq, payload: Bytes::new() }.encode();
            let _ = tx_out.try_send(ack);
        }
        KIND_ACK => {
            let mut guard = streams.lock().unwrap();
            if let Some(st) = guard.get_mut(&frame.stream_id) {
                st.unacked.retain(|&seq, _| seq >= frame.seq);
            }
        }
        KIND_FIN => {
            let ack_seq = {
                let mut guard = streams.lock().unwrap();
                let Some(st) = guard.get_mut(&frame.stream_id) else { return };
                st.mark_fin(frame.seq);
                st.next_rx_seq
            };
            let ack = MuxFrame { kind: KIND_ACK, stream_id: frame.stream_id, seq: ack_seq, payload: Bytes::new() }.encode();
            let _ = tx_out.try_send(ack);
        }
        KIND_RST => {
            let mut guard = streams.lock().unwrap();
            if let Some(st) = guard.get_mut(&frame.stream_id) {
                st.rx_closed = true;
                st.tx_closed = true;
                st.rx_tx = None;
            }
        }
        _ => {}
    }
}

fn close_all_streams(streams: &Arc<Mutex<HashMap<u32, StreamState>>>) {
    let mut guard = streams.lock().unwrap();
    for st in guard.values_mut() {
        st.rx_closed = true;
        st.tx_closed = true;
        st.rx_tx = None;
    }
}

fn parse_socks_target(buf: &mut &[u8]) -> io::Result<Target> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    if buf.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty target"));
    }
    let kind = buf[0];
    *buf = &buf[1..];
    let host = match kind {
        0x01 => {
            if buf.len() < 4 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short v4"));
            }
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            *buf = &buf[4..];
            crate::addr::Host::Ip(IpAddr::V4(ip))
        }
        0x04 => {
            if buf.len() < 16 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short v6"));
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[..16]);
            *buf = &buf[16..];
            crate::addr::Host::Ip(IpAddr::V6(Ipv6Addr::from(b)))
        }
        0x03 => {
            if buf.is_empty() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short domain len"));
            }
            let len = buf[0] as usize;
            *buf = &buf[1..];
            if buf.len() < len {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short domain"));
            }
            let dom = std::str::from_utf8(&buf[..len]).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "utf8"))?;
            *buf = &buf[len..];
            if buf.len() < 2 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short port"));
            }
            let port = u16::from_be_bytes([buf[0], buf[1]]);
            *buf = &buf[2..];
            return Target::domain(dom, port);
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "unknown atyp")),
    };
    if buf.len() < 2 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short port"));
    }
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    *buf = &buf[2..];
    Ok(Target { host, port })
}

pub struct TsubasaStream {
    stream_id: u32,
    streams: Arc<Mutex<HashMap<u32, StreamState>>>,
    tx_out: mpsc::Sender<Vec<u8>>,
    rx_ch: mpsc::UnboundedReceiver<Bytes>,
    rx_current: Bytes,
}

impl TsubasaStream {
    fn new(
        stream_id: u32,
        streams: Arc<Mutex<HashMap<u32, StreamState>>>,
        tx_out: mpsc::Sender<Vec<u8>>,
        rx_ch: mpsc::UnboundedReceiver<Bytes>,
    ) -> Self {
        Self { stream_id, streams, tx_out, rx_ch, rx_current: Bytes::new() }
    }
}

impl Drop for TsubasaStream {
    fn drop(&mut self) {
        let fin_frame = {
            let mut guard = self.streams.lock().unwrap();
            if let Some(st) = guard.get_mut(&self.stream_id)
                && !st.tx_closed
            {
                st.tx_closed = true;
                let seq = st.next_tx_seq;
                Some(MuxFrame { kind: KIND_FIN, stream_id: self.stream_id, seq, payload: Bytes::new() }.encode())
            } else {
                None
            }
        };
        if let Some(pkt) = fin_frame {
            let _ = self.tx_out.try_send(pkt);
        }
    }
}

impl AsyncRead for TsubasaStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.rx_current.is_empty() {
            match ready!(self.rx_ch.poll_recv(cx)) {
                Some(b) => self.rx_current = b,
                None => return Poll::Ready(Ok(())),
            }
        }
        let n = self.rx_current.len().min(buf.remaining());
        buf.put_slice(&self.rx_current[..n]);
        self.rx_current = self.rx_current.slice(n..);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TsubasaStream {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_CHUNK);
        let encoded = {
            let mut guard = self.streams.lock().unwrap();
            let Some(st) = guard.get_mut(&self.stream_id) else {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
            };
            if st.tx_closed {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
            }
            let seq = st.next_tx_seq;
            st.next_tx_seq += 1;
            let frame = MuxFrame { kind: KIND_DATA, stream_id: self.stream_id, seq, payload: Bytes::copy_from_slice(&buf[..n]) }.encode();
            st.unacked.insert(seq, SentChunk { frame: frame.clone(), sent_at: Instant::now() });
            frame
        };

        match self.tx_out.try_send(encoded) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let encoded = {
            let mut guard = self.streams.lock().unwrap();
            let Some(st) = guard.get_mut(&self.stream_id) else {
                return Poll::Ready(Ok(()));
            };
            if st.tx_closed {
                return Poll::Ready(Ok(()));
            }
            st.tx_closed = true;
            let seq = st.next_tx_seq;
            let frame = MuxFrame { kind: KIND_FIN, stream_id: self.stream_id, seq, payload: Bytes::new() }.encode();
            st.unacked.insert(seq, SentChunk { frame: frame.clone(), sent_at: Instant::now() });
            frame
        };
        let _ = self.tx_out.try_send(encoded);
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::tsubasa::session::{TsubasaConfig, TsubasaServer};

    #[tokio::test]
    async fn tsubasa_mux_tcp_round_trip() {
        let mut cfg = TsubasaConfig::from_password("mux-secret");
        cfg.pq = false;
        cfg.calibrate = false;
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let server = TsubasaServer::bind(vec![addr], cfg.clone()).await.unwrap();

        let srv_task = tokio::spawn(async move {
            let sess = server.accept().await.unwrap();
            let (_mux, mut rx) = TsubasaMux::from_server(sess);
            while let Some((target, mut stream)) = rx.recv().await {
                assert_eq!(target.to_string(), "example.com:443");
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        stream.write_all(&buf[..n]).await.unwrap();
                    }
                });
            }
        });

        let client = Arc::new(TsubasaClient::connect(addr, cfg).await.unwrap());
        let mux = TsubasaMux::from_client(client);
        let target = Target::domain("example.com", 443).unwrap();

        let mut s1 = mux.open_stream(&target).await.unwrap();
        let mut s2 = mux.open_stream(&target).await.unwrap();

        s1.write_all(b"hello stream 1").await.unwrap();
        s2.write_all(b"hello stream 2").await.unwrap();

        let mut b1 = [0u8; 14];
        let mut b2 = [0u8; 14];
        s1.read_exact(&mut b1).await.unwrap();
        s2.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b1, b"hello stream 1");
        assert_eq!(&b2, b"hello stream 2");

        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        srv_task.abort();
    }
}
