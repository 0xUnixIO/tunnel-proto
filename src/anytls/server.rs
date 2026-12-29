//! AnyTLS 服务端会话：一条 TLS 连接上承载多个流。
//!
//! 协议没有单流流量控制，所以慢流只能靠服务端自己兜底：
//! - 只有一个活跃流时，缓冲满了就停止读连接，让 TCP 去压对端。这时新流也打不开，
//!   所以它若长时间一点都不消化，就重置它；慢但还在走的不受影响；
//! - 有多个活跃流时，给卡住的流更大的缓冲和一段宽限期，仍不消化就只重置它，
//!   不让它堵住同一连接上的其他流。

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::*};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, Notify, mpsc};
use tokio::time::{Instant, sleep_until, timeout};

use super::{AUTH_LEN, Cmd, FrameWriter, HEADER, MAX_PAYLOAD, Settings, padding::Scheme, put_header};
use crate::addr::invalid;

/// 拆开连接开头的认证头：密码哈希，和随后要用 [`skip_padding`] 跳过的填充长度。
///
/// 认出用户（按哈希查表）以及认不出时怎么回应，由调用方决定。
pub fn parse_auth(head: &[u8; AUTH_LEN]) -> ([u8; 32], u16) {
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&head[..32]);
    (hash, u16::from_be_bytes([head[32], head[33]]))
}

/// 跳过认证头后面的填充。填充没读完连接就断了，返回错误。
pub async fn skip_padding<R: AsyncRead + Unpin>(r: &mut R, len: u16) -> io::Result<()> {
    let want = u64::from(len);
    let got = tokio::io::copy(&mut (&mut *r).take(want), &mut tokio::io::sink()).await?;
    if got == want { Ok(()) } else { Err(io::ErrorKind::UnexpectedEof.into()) }
}

#[derive(Clone, Debug)]
pub struct Options {
    pub padding: Scheme,
    /// 单个流独占连接时的上行缓冲上限。
    pub queue_exclusive: usize,
    /// 多个流共用连接时，每个流的上行缓冲上限。
    pub queue_shared: usize,
    /// 共用连接时，缓冲满了之后的宽限期。
    pub stall_grace: Duration,
    /// 独占连接时，缓冲满了之后最多容忍多久一点都不消化。
    pub stall_exclusive: Duration,
    /// 没有任何活跃流时，连接最多保留多久。
    pub idle_timeout: Duration,
    /// 单次写连接的时限，防止对端不收数据时一直占着内存。
    pub write_timeout: Duration,
    pub max_streams: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            padding: Scheme::default(),
            queue_exclusive: 128 * 1024,
            queue_shared: 512 * 1024,
            stall_grace: Duration::from_secs(5),
            stall_exclusive: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(300),
            write_timeout: Duration::from_secs(60),
            max_streams: 1024,
        }
    }
}

struct Shared<W> {
    writer: Mutex<FrameWriter<W>>,
    /// 写超时、出错或会话已收尾，之后不再写。
    torn: AtomicBool,
    v2: AtomicBool,
    write_timeout: Duration,
}

impl<W: AsyncWrite + Unpin> Shared<W> {
    async fn write(&self, frame: &[u8]) -> io::Result<()> {
        let mut w = self.writer.lock().await;
        if self.torn.load(Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let done = timeout(self.write_timeout, w.write_frame(frame)).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        if done.is_err() {
            self.torn.store(true, Release);
        }
        done
    }

    async fn control(&self, cmd: Cmd, stream: u32, data: &[u8]) -> io::Result<()> {
        let data = &data[..data.len().min(MAX_PAYLOAD)];
        let mut f = vec![0u8; HEADER + data.len()];
        put_header(&mut f, cmd, stream, data.len());
        f[HEADER..].copy_from_slice(data);
        self.write(&f).await
    }
}

#[derive(Default)]
struct Queue {
    bytes: AtomicUsize,
    drained: Notify,
}

struct Entry {
    tx: mpsc::UnboundedSender<Bytes>,
    queue: Arc<Queue>,
}

/// 客户端打开的一个流。丢弃它等于不再接收上行，下行需要显式 [`Stream::finish`]。
pub struct Stream<W> {
    id: u32,
    rx: mpsc::UnboundedReceiver<Bytes>,
    queue: Arc<Queue>,
    current: Bytes,
    tx: StreamWriter<W>,
}

/// 流的下行方向，可以克隆给另一个任务。
pub struct StreamWriter<W> {
    id: u32,
    shared: Arc<Shared<W>>,
    acked: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
}

impl<W> Clone for StreamWriter<W> {
    fn clone(&self) -> Self {
        Self { id: self.id, shared: self.shared.clone(), acked: self.acked.clone(), finished: self.finished.clone() }
    }
}

impl<W> StreamWriter<W> {
    pub fn id(&self) -> u32 {
        self.id
    }
}

impl<W: AsyncWrite + Unpin> StreamWriter<W> {
    /// 发送一块下行数据。`buf` 的前 [`HEADER`] 字节留给帧头，省掉一次拷贝。
    ///
    /// 数据超过一帧的上限（[`MAX_PAYLOAD`]）时拆成多帧发出，只有第一帧免拷贝。
    pub async fn send_prefixed(&self, buf: &mut [u8]) -> io::Result<()> {
        if self.finished.load(Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let len = buf.len() - HEADER;
        if len <= MAX_PAYLOAD {
            put_header(buf, Cmd::Push, self.id, len);
            return self.shared.write(buf).await;
        }
        let (first, rest) = buf.split_at_mut(HEADER + MAX_PAYLOAD);
        put_header(first, Cmd::Push, self.id, MAX_PAYLOAD);
        self.shared.write(first).await?;
        for part in rest.chunks(MAX_PAYLOAD) {
            let mut f = vec![0u8; HEADER + part.len()];
            put_header(&mut f, Cmd::Push, self.id, part.len());
            f[HEADER..].copy_from_slice(part);
            self.shared.write(&f).await?;
        }
        Ok(())
    }

    /// 告诉客户端目标已连上。客户端 3 秒等不到就会断开整条连接。
    pub async fn accept(&self) -> io::Result<()> {
        self.ack(b"").await
    }

    pub async fn reject(&self, reason: &str) -> io::Result<()> {
        self.ack(reason.as_bytes()).await
    }

    async fn ack(&self, data: &[u8]) -> io::Result<()> {
        if self.acked.swap(true, AcqRel) || !self.shared.v2.load(Acquire) {
            return Ok(());
        }
        self.shared.control(Cmd::SynAck, self.id, data).await
    }

    /// 关闭这个流，连接留给客户端复用。重复调用无副作用。
    pub async fn finish(&self) -> io::Result<()> {
        if self.finished.swap(true, AcqRel) {
            return Ok(());
        }
        self.shared.control(Cmd::Fin, self.id, b"").await
    }
}

impl<W> Stream<W> {
    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn writer(&self) -> StreamWriter<W> {
        self.tx.clone()
    }

    /// 取下一块上行数据。`None` 表示客户端关闭了流或连接已断。
    pub async fn chunk(&mut self) -> Option<Bytes> {
        if !self.current.is_empty() {
            return Some(std::mem::take(&mut self.current));
        }
        let b = self.rx.recv().await?;
        self.release(b.len());
        Some(b)
    }

    /// 不等待地取下一块已经到了的上行数据；没有就返回 `None`（不代表流已结束）。
    pub fn try_chunk(&mut self) -> Option<Bytes> {
        if !self.current.is_empty() {
            return Some(std::mem::take(&mut self.current));
        }
        let b = self.rx.try_recv().ok()?;
        self.release(b.len());
        Some(b)
    }

    fn release(&self, n: usize) {
        self.queue.bytes.fetch_sub(n, AcqRel);
        self.queue.drained.notify_one();
    }
}

impl<W> AsyncRead for Stream<W> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.current.is_empty() {
            match ready!(self.rx.poll_recv(cx)) {
                Some(b) => {
                    self.release(b.len());
                    self.current = b;
                }
                None => return Poll::Ready(Ok(())),
            }
        }
        let n = self.current.len().min(out.remaining());
        out.put_slice(&self.current[..n]);
        self.current.advance(n);
        Poll::Ready(Ok(()))
    }
}

/// 运行会话，直到连接关闭。`on_open` 不能阻塞，通常是起一个任务去处理新流。
pub async fn serve<R, W>(mut reader: R, writer: W, opts: &Options, mut on_settings: impl FnMut(&Settings), mut on_open: impl FnMut(Stream<W>)) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let shared = Arc::new(Shared {
        writer: Mutex::new(FrameWriter::new(writer)),
        torn: AtomicBool::new(false),
        v2: AtomicBool::new(false),
        write_timeout: opts.write_timeout,
    });
    let mut session = Session { opts, shared: shared.clone(), streams: HashMap::new(), sweep_at: 8, ready: false };
    let result = session.run(&mut reader, &mut on_settings, &mut on_open).await;
    drop(session);
    // 残留的写任务此后一律失败，不会写进一条已经收尾的连接。
    if let Ok(mut w) = timeout(Duration::from_secs(1), shared.writer.lock()).await {
        shared.torn.store(true, Release);
        let _ = timeout(Duration::from_secs(1), w.shutdown()).await;
    }
    shared.torn.store(true, Release);
    result
}

struct Session<'a, W> {
    opts: &'a Options,
    shared: Arc<Shared<W>>,
    /// 只有读循环访问，所以不需要锁。
    streams: HashMap<u32, Entry>,
    sweep_at: usize,
    ready: bool,
}

impl<W: AsyncWrite + Unpin> Session<'_, W> {
    async fn run<R: AsyncRead + Unpin>(&mut self, r: &mut R, on_settings: &mut impl FnMut(&Settings), on_open: &mut impl FnMut(Stream<W>)) -> io::Result<()> {
        loop {
            let Some(h) = self.header(r).await? else { return Ok(()) };
            let id = u32::from_be_bytes([h[1], h[2], h[3], h[4]]);
            let len = u16::from_be_bytes([h[5], h[6]]) as usize;
            let mut data = BytesMut::new();
            if len > 0 {
                data.resize(len, 0);
                r.read_exact(&mut data).await?;
            }
            match Cmd::from_u8(h[0]) {
                Some(Cmd::Push) if len > 0 => self.push(id, data.freeze()).await,
                Some(Cmd::Syn) => {
                    if !self.ready {
                        let _ = self.shared.control(Cmd::Alert, 0, b"client did not send its settings").await;
                        return Err(invalid("stream opened before settings"));
                    }
                    self.open(id, on_open).await?;
                }
                Some(Cmd::Fin) => {
                    self.streams.remove(&id);
                }
                Some(Cmd::Settings) => self.settings(&data, on_settings).await?,
                Some(Cmd::HeartRequest) => self.shared.control(Cmd::HeartResponse, id, b"").await?,
                Some(Cmd::Alert) => return Ok(()),
                // 填充、心跳回应、只该由服务端发的命令，以及将来新增的命令。
                _ => {}
            }
        }
    }

    /// 读帧头。没有活跃流且空闲超时，或对端在帧边界正常关闭时返回 `None`。
    async fn header<R: AsyncRead + Unpin>(&mut self, r: &mut R) -> io::Result<Option<[u8; HEADER]>> {
        let mut h = [0u8; HEADER];
        let mut got = 0;
        let mut deadline = Instant::now() + self.opts.idle_timeout;
        while got < HEADER {
            // read 可以安全取消，read_exact 不行。
            tokio::select! {
                n = r.read(&mut h[got..]) => match n? {
                    0 if got == 0 => return Ok(None),
                    0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                    n => got += n,
                },
                _ = sleep_until(deadline) => {
                    self.sweep();
                    if self.streams.is_empty() {
                        return Ok(None);
                    }
                    deadline = Instant::now() + self.opts.idle_timeout;
                }
            }
        }
        Ok(Some(h))
    }

    async fn settings(&mut self, raw: &[u8], on_settings: &mut impl FnMut(&Settings)) -> io::Result<()> {
        let s = Settings::parse(raw);
        self.ready = true;
        if s.get("padding-md5") != Some(self.opts.padding.md5()) {
            self.shared.control(Cmd::UpdatePadding, 0, self.opts.padding.raw().as_bytes()).await?;
        }
        if s.version() >= 2 {
            self.shared.v2.store(true, Release);
            self.shared.control(Cmd::ServerSettings, 0, b"v=2").await?;
        }
        on_settings(&s);
        Ok(())
    }

    async fn open(&mut self, id: u32, on_open: &mut impl FnMut(Stream<W>)) -> io::Result<()> {
        // 服务端先关的流，客户端不会再回 FIN，需要在这里清掉。
        if self.streams.len() >= self.sweep_at {
            self.sweep();
            self.sweep_at = (self.streams.len() * 2).max(8);
        }
        if self.streams.get(&id).is_some_and(|e| !e.tx.is_closed()) {
            return Ok(());
        }
        if self.streams.len() >= self.opts.max_streams {
            if self.shared.v2.load(Acquire) {
                self.shared.control(Cmd::SynAck, id, b"too many streams").await?;
            }
            return self.shared.control(Cmd::Fin, id, b"").await;
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let queue = Arc::new(Queue::default());
        self.streams.insert(id, Entry { tx, queue: queue.clone() });
        on_open(Stream {
            id,
            rx,
            queue,
            current: Bytes::new(),
            tx: StreamWriter { id, shared: self.shared.clone(), acked: Arc::default(), finished: Arc::default() },
        });
        Ok(())
    }

    async fn push(&mut self, id: u32, data: Bytes) {
        let Some(e) = self.streams.get(&id) else { return };
        if e.queue.bytes.load(Acquire) >= self.opts.queue_exclusive {
            self.sweep();
            let alone = self.streams.len() <= 1;
            let Some(e) = self.streams.get(&id) else { return };
            let limit = if alone { self.opts.queue_exclusive } else { self.opts.queue_shared };
            // 独占时只看有没有进展，慢流不会被重置；共用时必须在宽限期内降到上限以下。
            let patience = if alone { self.opts.stall_exclusive } else { self.opts.stall_grace };
            let mut deadline = Instant::now() + patience;
            let mut stalled = false;
            while !stalled && e.queue.bytes.load(Acquire) >= limit {
                tokio::select! {
                    _ = e.queue.drained.notified() => {
                        if alone {
                            deadline = Instant::now() + patience;
                        }
                    }
                    _ = e.tx.closed() => break,
                    _ = sleep_until(deadline) => stalled = true,
                }
            }
            if stalled {
                self.streams.remove(&id);
                let _ = self.shared.control(Cmd::Fin, id, b"").await;
                return;
            }
        }
        if let Some(e) = self.streams.get(&id) {
            e.queue.bytes.fetch_add(data.len(), AcqRel);
            if e.tx.send(data).is_err() {
                self.streams.remove(&id);
            }
        }
    }

    fn sweep(&mut self) {
        self.streams.retain(|_, e| !e.tx.is_closed());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::io::{DuplexStream, WriteHalf, duplex, split};

    type S = Stream<WriteHalf<DuplexStream>>;

    fn frame(cmd: Cmd, id: u32, data: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; HEADER];
        put_header(&mut f, cmd, id, data.len());
        f.extend(data);
        f
    }

    async fn read_frame(c: &mut DuplexStream) -> (u8, u32, Vec<u8>) {
        let mut h = [0u8; HEADER];
        c.read_exact(&mut h).await.unwrap();
        let mut d = vec![0u8; u16::from_be_bytes([h[5], h[6]]) as usize];
        c.read_exact(&mut d).await.unwrap();
        (h[0], u32::from_be_bytes([h[1], h[2], h[3], h[4]]), d)
    }

    fn start(opts: Options) -> (DuplexStream, mpsc::UnboundedReceiver<S>, tokio::task::JoinHandle<io::Result<()>>) {
        let (client, server) = duplex(1 << 20);
        let (tx, rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let (r, w) = split(server);
            serve(r, w, &opts, |_| {}, |s| drop(tx.send(s))).await
        });
        (client, rx, task)
    }

    fn hello(opts: &Options) -> Vec<u8> {
        frame(Cmd::Settings, 0, format!("v=2\nclient=test\npadding-md5={}", opts.padding.md5()).as_bytes())
    }

    #[tokio::test]
    async fn echo_then_reuse_connection() {
        let opts = Options::default();
        let (mut c, mut streams, _t) = start(opts.clone());
        c.write_all(&hello(&opts)).await.unwrap();
        assert_eq!(read_frame(&mut c).await, (10, 0, b"v=2".to_vec()));
        for id in 1..=50u32 {
            c.write_all(&frame(Cmd::Syn, id, b"")).await.unwrap();
            c.write_all(&frame(Cmd::Push, id, b"ping")).await.unwrap();
            let mut s = streams.recv().await.unwrap();
            assert_eq!(s.chunk().await.unwrap(), &b"ping"[..]);
            let w = s.writer();
            w.accept().await.unwrap();
            let mut b = vec![0u8; HEADER];
            b.extend(b"pong");
            w.send_prefixed(&mut b).await.unwrap();
            w.finish().await.unwrap();
            w.finish().await.unwrap();
            assert_eq!(read_frame(&mut c).await, (7, id, vec![]));
            assert_eq!(read_frame(&mut c).await, (2, id, b"pong".to_vec()));
            assert_eq!(read_frame(&mut c).await, (3, id, vec![]));
        }
    }

    #[tokio::test]
    async fn auth_head_and_padding() {
        let hash = crate::anytls::password_hash("secret");
        let mut wire = hash.to_vec();
        wire.extend(5u16.to_be_bytes());
        wire.extend([0u8; 5]);
        wire.extend(b"next");
        let mut r = &wire[..];
        let mut head = [0u8; AUTH_LEN];
        r.read_exact(&mut head).await.unwrap();
        assert_eq!(parse_auth(&head), (hash, 5));
        skip_padding(&mut r, 5).await.unwrap();
        assert_eq!(r, b"next", "只跳过填充，不多读");
        assert!(skip_padding(&mut &[0u8; 3][..], 5).await.is_err(), "填充不够");
    }

    #[tokio::test]
    async fn oversized_send_is_split_into_frames() {
        let opts = Options::default();
        let (mut c, mut streams, _t) = start(opts.clone());
        c.write_all(&hello(&opts)).await.unwrap();
        assert_eq!(read_frame(&mut c).await.0, 10);
        c.write_all(&frame(Cmd::Syn, 1, b"")).await.unwrap();
        let w = streams.recv().await.unwrap().writer();
        let data: Vec<u8> = (0..MAX_PAYLOAD + 100).map(|i| i as u8).collect();
        let mut buf = vec![0u8; HEADER];
        buf.extend(&data);
        w.send_prefixed(&mut buf).await.unwrap();
        let (c1, id1, d1) = read_frame(&mut c).await;
        let (c2, id2, d2) = read_frame(&mut c).await;
        assert_eq!((c1, id1, d1.len(), c2, id2, d2.len()), (2, 1, MAX_PAYLOAD, 2, 1, 100));
        assert_eq!([d1, d2].concat(), data);
    }

    #[tokio::test]
    async fn try_chunk_takes_what_has_arrived_without_waiting() {
        let opts = Options::default();
        let (mut c, mut streams, _t) = start(opts.clone());
        c.write_all(&hello(&opts)).await.unwrap();
        c.write_all(&frame(Cmd::Syn, 1, b"")).await.unwrap();
        for part in [&b"a"[..], b"bc", b"def"] {
            c.write_all(&frame(Cmd::Push, 1, part)).await.unwrap();
        }
        let mut s = streams.recv().await.unwrap();
        assert_eq!(s.chunk().await.unwrap(), &b"a"[..]);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(s.try_chunk().unwrap(), &b"bc"[..]);
        assert_eq!(s.try_chunk().unwrap(), &b"def"[..]);
        assert!(s.try_chunk().is_none(), "没有数据时立刻返回");
        c.write_all(&frame(Cmd::Push, 1, b"g")).await.unwrap();
        assert_eq!(s.chunk().await.unwrap(), &b"g"[..], "流还活着");
    }

    #[tokio::test]
    async fn mismatched_padding_is_updated() {
        let (mut c, _s, _t) = start(Options::default());
        c.write_all(&frame(Cmd::Settings, 0, b"v=2\npadding-md5=old")).await.unwrap();
        let (cmd, _, data) = read_frame(&mut c).await;
        assert_eq!((cmd, &data[..]), (6, Scheme::default().raw().as_bytes()));
    }

    #[tokio::test]
    async fn stream_before_settings_is_rejected() {
        let (mut c, _s, t) = start(Options::default());
        c.write_all(&frame(Cmd::Syn, 1, b"")).await.unwrap();
        assert_eq!(read_frame(&mut c).await.0, 5);
        assert!(t.await.unwrap().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_stream_does_not_block_others() {
        let opts = Options { queue_exclusive: 1000, queue_shared: 2000, ..Options::default() };
        let (mut c, mut streams, _t) = start(opts.clone());
        c.write_all(&hello(&opts)).await.unwrap();
        c.write_all(&[frame(Cmd::Syn, 1, b""), frame(Cmd::Syn, 2, b"")].concat()).await.unwrap();
        let _stuck = streams.recv().await.unwrap();
        let mut live = streams.recv().await.unwrap();
        for _ in 0..10 {
            c.write_all(&frame(Cmd::Push, 1, &[0; 500])).await.unwrap();
        }
        c.write_all(&frame(Cmd::Push, 2, b"hi")).await.unwrap();
        assert_eq!(live.chunk().await.unwrap(), &b"hi"[..]);
        assert_eq!(read_frame(&mut c).await.0, 10);
        assert_eq!(read_frame(&mut c).await, (3, 1, vec![]));
    }

    #[tokio::test(start_paused = true)]
    async fn lone_slow_stream_gets_backpressure_not_reset() {
        let opts = Options { queue_exclusive: 1000, ..Options::default() };
        let (mut c, mut streams, _t) = start(opts.clone());
        c.write_all(&hello(&opts)).await.unwrap();
        c.write_all(&frame(Cmd::Syn, 1, b"")).await.unwrap();
        let mut s = streams.recv().await.unwrap();
        for _ in 0..20 {
            c.write_all(&frame(Cmd::Push, 1, &[1; 500])).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert!(s.queue.bytes.load(Acquire) <= 1500);
        // 总时长远超期限，但每次都有进展
        let mut total = 0;
        while total < 10_000 {
            total += s.chunk().await.unwrap().len();
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn lone_stuck_stream_is_reset_so_new_ones_can_open() {
        let opts = Options { queue_exclusive: 1000, ..Options::default() };
        let (mut c, mut streams, _t) = start(opts.clone());
        c.write_all(&hello(&opts)).await.unwrap();
        assert_eq!(read_frame(&mut c).await.0, 10);
        c.write_all(&frame(Cmd::Syn, 1, b"")).await.unwrap();
        let _stuck = streams.recv().await.unwrap();
        for _ in 0..20 {
            c.write_all(&frame(Cmd::Push, 1, &[1; 500])).await.unwrap();
        }
        c.write_all(&[frame(Cmd::Syn, 2, b""), frame(Cmd::Push, 2, b"hi")].concat()).await.unwrap();
        let begin = Instant::now();
        let mut s = streams.recv().await.unwrap();
        assert_eq!((s.id(), &s.chunk().await.unwrap()[..]), (2, &b"hi"[..]));
        assert!(begin.elapsed() >= Duration::from_secs(29), "{:?}", begin.elapsed());
        assert_eq!(read_frame(&mut c).await, (3, 1, vec![]));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_connection_is_closed_but_live_stream_keeps_it() {
        let opts = Options::default();
        let (mut c, mut streams, t) = start(opts.clone());
        c.write_all(&hello(&opts)).await.unwrap();
        c.write_all(&frame(Cmd::Syn, 1, b"")).await.unwrap();
        let s = streams.recv().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1000)).await;
        assert!(!t.is_finished());
        drop(s);
        tokio::time::sleep(Duration::from_secs(301)).await;
        assert!(t.is_finished());
    }

    #[tokio::test]
    async fn a_cancelled_write_is_finished_by_the_next() {
        let opts = Options::default();
        let (client, server) = duplex(64);
        let (tx, mut streams) = mpsc::unbounded_channel::<S>();
        let o = opts.clone();
        tokio::spawn(async move {
            let (r, w) = split(server);
            serve(r, w, &o, |_| {}, |s| drop(tx.send(s))).await
        });
        let (mut cr, mut cw) = split(client);
        cw.write_all(&hello(&opts)).await.unwrap();
        cw.write_all(&frame(Cmd::Syn, 1, b"")).await.unwrap();
        let mut b = [0u8; HEADER + 3];
        cr.read_exact(&mut b).await.unwrap();
        let w = streams.recv().await.unwrap().writer();
        let mut big = vec![0u8; HEADER + 5000];
        assert!(timeout(Duration::from_millis(50), w.send_prefixed(&mut big)).await.is_err());
        // 客户端重新开始收：被取消的那一帧仍然完整，后面的帧不错位
        let t = tokio::spawn(async move { w.finish().await });
        let mut got = vec![0u8; HEADER + 5000 + HEADER];
        timeout(Duration::from_secs(5), cr.read_exact(&mut got)).await.unwrap().unwrap();
        assert_eq!(got[..HEADER + 5000], frame(Cmd::Push, 1, &[0; 5000]));
        assert_eq!(got[HEADER + 5000..], frame(Cmd::Fin, 1, b""));
        t.await.unwrap().unwrap();
    }
}
