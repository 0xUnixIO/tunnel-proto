//! 基于 Tsubasa 抗丢包数据报隧道的多路复用可靠流层（服务端与客户端共用）。
//!
//! 每条流拥有独立的 `stream_id` 与按序 `seq`，避免在 Tsubasa 之上再跑 `TCP-over-TUN` 造成的全局队头阻塞。
//! 一个会话的所有流共用一个发送任务和一份速率控制（[`super::rate`]）：确认、重传、新数据按这个顺序出队，
//! 在途量不超过发送窗口。对端读得慢时按它通告的接收窗口停下，写入方随之等待。
//!
//! UDP 也走流：目标主机名写成 `udp:<主机>` 的流是一条 UDP 流，开和关与普通流一样，数据报则像 QUIC 的
//! DATAGRAM（RFC 9221）那样随流发送：要确认、受同一份速率控制，但丢了不重传、不排序，所以不会让后面的包等它。
//! 不认识 `udp:` 的老服务端会解析失败、关掉流，客户端随即知道对方不支持。
//!
//! 帧：`kind u8 | stream_id u32 | seq u32 | payload`。确认帧的 `seq` 是累计确认（下一个期望的序号），
//! `payload` 是选择确认和接收窗口（见 [`AckInfo`]）；老版本发来的确认没有 `payload`，收到时也会忽略它，两边可以混用。

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::time::Instant;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

use super::rate::Path;
use super::stripe::{self, StripeRx, StripeTx};
use crate::addr::{self, Host, Target};
use crate::tsubasa::session::{TsubasaClient, TsubasaServerStream};

const KIND_OPEN: u8 = 0x01;
const KIND_DATA: u8 = 0x02;
const KIND_ACK: u8 = 0x03;
const KIND_FIN: u8 = 0x04;
const KIND_RST: u8 = 0x05;
/// 一个数据报。`seq` 是整个会话统一的数据报编号；确认用 `stream_id` 为 [`DATAGRAMS`] 的确认帧，只看其中的各段。
const KIND_DATAGRAM: u8 = 0x06;
/// 流的编号从 1 开始，0 用来指代所有数据报。
const DATAGRAMS: u32 = 0;
const UDP_PREFIX: &str = "udp:";

pub(super) const HEADER: usize = 9;
const MAX_CHUNK: usize = 1100;
/// iOS 的网络扩展只有 50 MB 内存，缓冲要收小。
const SMALL: bool = cfg!(target_os = "ios");
/// 每条流已写入、还没被对端确认的数据上限；到了就让写入方等。
const STREAM_SEND_BUF: usize = if SMALL { 1 << 20 } else { 4 << 20 };
/// 整个会话的发送缓冲上限；到了以后每条流只保留 [`STREAM_SEND_MIN`]。
const SESSION_SEND_BUF: usize = if SMALL { 4 << 20 } else { 16 << 20 };
const STREAM_SEND_MIN: usize = 64 << 10;
/// 每条流、每个会话替应用存着的接收数据上限，单位是块。
const STREAM_RECV_CHUNKS: usize = if SMALL { 2048 } else { 4096 };
const SESSION_RECV_CHUNKS: usize = if SMALL { 4096 } else { 16384 };
/// 攒够这么多块，或等了这么久，就发一次确认。
const ACK_EVERY: u32 = 8;
const ACK_DELAY: Duration = Duration::from_millis(5);
/// 一个确认最多带这么多段选择确认，正好装进一个包。缺口更多时轮流报，最前面的 [`HEAD_SACKS`] 段每次都带；
/// 0.3 及以前的版本只看前 32 段。
const MAX_SACKS: usize = 96;
const HEAD_SACKS: usize = 24;
const ACK_VERSION: u8 = 1;
/// 有数据在途却这么久什么也没收到，认定会话已断。
const DEAD_AFTER: Duration = Duration::from_secs(30);
/// 应用放掉流之后，最多再留这么久把剩下的数据送完。
const LINGER: Duration = Duration::from_secs(60);
const PERSIST: Duration = Duration::from_millis(500);
/// 记住最近关掉的流，迟到的重传据此应答，不会被当成新流。
const CLOSED_KEPT: usize = 8192;
const MAX_STREAMS: usize = 4096;
/// 数据报的上限。UDP 本身最多 65507 字节，再除去隧道自己的头。
const MAX_DATAGRAM: usize = 65000;
/// 数据报等着发超过这么久就丢：迟到的语音、游戏包已经没用，留着只会拖慢后面的。
const DATAGRAM_MAX_AGE: Duration = Duration::from_millis(100);
/// 整个会话等着发的、每条流等应用收的数据报各最多这么多个，超出丢最早的。
const DATAGRAM_QUEUE: usize = 1024;

pub(super) fn encode(kind: u8, stream_id: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + payload.len());
    out.push(kind);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

struct MuxFrame {
    kind: u8,
    stream_id: u32,
    seq: u32,
    payload: Bytes,
}

impl MuxFrame {
    fn decode(raw: Bytes) -> Option<Self> {
        if raw.len() < HEADER {
            return None;
        }
        let kind = raw[0];
        let stream_id = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]);
        let seq = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]);
        Some(Self { kind, stream_id, seq, payload: raw.slice(HEADER..) })
    }
}

/// 确认帧附带的信息：`version u8 | window u32 | n u8 | n × (start u32, end u32)`。
/// `window` 是从累计确认起还能收多少块；各段 `[start, end)` 是已收到、但前面有缺口的块。
struct AckInfo {
    window: u32,
    ranges: Vec<(u32, u32)>,
}

impl AckInfo {
    fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(6 + self.ranges.len() * 8);
        b.push(ACK_VERSION);
        b.extend_from_slice(&self.window.to_be_bytes());
        b.push(self.ranges.len() as u8);
        for (s, e) in &self.ranges {
            b.extend_from_slice(&s.to_be_bytes());
            b.extend_from_slice(&e.to_be_bytes());
        }
        b
    }

    fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 6 || b[0] != ACK_VERSION {
            return None;
        }
        let window = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
        let ranges = b[6..]
            .as_chunks::<8>()
            .0
            .iter()
            .take((b[5] as usize).min(MAX_SACKS))
            .map(|c| (u32::from_be_bytes([c[0], c[1], c[2], c[3]]), u32::from_be_bytes([c[4], c[5], c[6], c[7]])))
            .collect();
        Some(Self { window, ranges })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    /// 等着发（首次或重传）。
    Waiting,
    /// 在途，值是最近一次发送的编号。
    Flight(u64),
    Acked,
}

struct Chunk {
    kind: u8,
    /// 按条带发时，发出后就交给条带保管，这里是空的。
    data: BytesMut,
    len: usize,
    state: ChunkState,
    tries: u32,
}

/// 在途的一次发送。
struct Sent {
    stream: u32,
    seq: u32,
    at: Instant,
}

/// 把 `seq` 并进连续的各段 start -> end。
fn add_range(ranges: &mut BTreeMap<u32, u32>, seq: u32) {
    let mut start = seq;
    let mut end = seq + 1;
    if let Some((&s, &e)) = ranges.range(..=seq).next_back()
        && e >= seq
    {
        if e > seq {
            return;
        }
        start = s;
    }
    if let Some(e) = ranges.remove(&end) {
        end = e;
    }
    ranges.insert(start, end);
}

/// 一次确认里新送达的包中最晚发出的那个。
#[derive(Default)]
struct Acked(Option<u64>);

impl Acked {
    fn take(&mut self, pn: u64, outstanding: &mut BTreeMap<u64, Sent>) {
        if outstanding.remove(&pn).is_some() {
            self.0 = self.0.max(Some(pn));
        }
    }

    fn chunk(&mut self, c: &mut Chunk, outstanding: &mut BTreeMap<u64, Sent>) {
        if let ChunkState::Flight(pn) = c.state {
            self.take(pn, outstanding);
        }
        c.state = ChunkState::Acked;
    }
}

struct StreamState {
    // 发送：chunks[0] 的序号是 base；前 sent 块至少发过一次
    base: u32,
    chunks: VecDeque<Chunk>,
    sent: usize,
    buffered: usize,
    /// 对端允许发到的序号（不含）。
    limit: u32,
    /// 连续收到的、没有推进的老式确认。
    dup_acks: u32,
    queued: bool,
    fin_queued: bool,
    write_waker: Option<Waker>,
    // 接收
    next_rx: u32,
    ahead: BTreeMap<u32, Bytes>,
    /// `ahead` 里连续的各段 start -> end。
    ranges: BTreeMap<u32, u32>,
    /// 缺口太多、一次报不完时，下次从哪一段接着报。
    sack_from: u32,
    ready: VecDeque<Bytes>,
    fin_seq: Option<u32>,
    /// UDP 流收到、等应用取走的数据报。
    datagrams: VecDeque<Bytes>,
    read_waker: Option<Waker>,
    ack_count: u32,
    /// 上次通告的接收上限（不含）。
    told: u32,
    /// 被对端重置或会话已断。
    failed: Option<io::ErrorKind>,
    /// 应用已放掉这条流的时刻。
    dropped: Option<Instant>,
}

impl StreamState {
    fn new() -> Self {
        Self {
            base: 1,
            chunks: VecDeque::new(),
            sent: 0,
            buffered: 0,
            limit: 1 + STREAM_RECV_CHUNKS as u32,
            dup_acks: 0,
            queued: false,
            fin_queued: false,
            write_waker: None,
            next_rx: 1,
            ahead: BTreeMap::new(),
            ranges: BTreeMap::new(),
            sack_from: 0,
            ready: VecDeque::new(),
            fin_seq: None,
            datagrams: VecDeque::new(),
            read_waker: None,
            ack_count: 0,
            told: 1 + STREAM_RECV_CHUNKS as u32,
            failed: None,
            dropped: None,
        }
    }

    fn rx_done(&self) -> bool {
        self.fin_seq.is_some_and(|f| self.next_rx >= f)
    }

    /// 累计确认的序号。FIN 到齐后多算一个，对端才知道 FIN 也到了。
    fn cum_ack(&self) -> u32 {
        if self.rx_done() { self.next_rx + 1 } else { self.next_rx }
    }

    /// 选择确认带哪些段：最前面的总是带上，其余的轮流来，好让对端终究知道每一段。
    fn sacks(&mut self) -> Vec<(u32, u32)> {
        let mut out: Vec<(u32, u32)> = self.ranges.iter().take(HEAD_SACKS).map(|(&a, &b)| (a, b)).collect();
        if self.ranges.len() <= MAX_SACKS {
            out.extend(self.ranges.iter().skip(HEAD_SACKS).map(|(&a, &b)| (a, b)));
            return out;
        }
        let head = out.last().map_or(0, |r| r.1);
        let room = MAX_SACKS - out.len();
        let mut rest: Vec<(u32, u32)> = self.ranges.range(self.sack_from.max(head)..).take(room).map(|(&a, &b)| (a, b)).collect();
        if rest.len() < room {
            let more = room - rest.len();
            let until = rest.first().map_or(u32::MAX, |r| r.0);
            rest.extend(self.ranges.range(head..until).take(more).map(|(&a, &b)| (a, b)));
        }
        self.sack_from = rest.last().map_or(0, |r| r.1);
        out.extend(rest);
        out
    }

    fn held(&self) -> usize {
        self.ready.len() + self.ahead.len()
    }

    /// 还有没发过的块，且对端的窗口允许。
    fn sendable(&self) -> bool {
        self.sent < self.chunks.len() && self.base + (self.sent as u32) < self.limit
    }

    fn blocked(&self) -> bool {
        self.sent < self.chunks.len() && !self.sendable()
    }

    fn push_chunk(&mut self, kind: u8, data: BytesMut) {
        self.buffered += data.len();
        self.chunks.push_back(Chunk { kind, len: data.len(), data, state: ChunkState::Waiting, tries: 0 });
    }

    fn wake_all(&mut self) {
        for w in [self.read_waker.take(), self.write_waker.take()].into_iter().flatten() {
            w.wake();
        }
    }
}

/// 会话的运行状况，供日志和诊断用。
#[derive(Clone, Copy, Debug, Default)]
pub struct MuxStats {
    pub streams: usize,
    pub srtt: Duration,
    /// 估计的交付速率，字节每秒。
    pub bandwidth: f64,
    pub window: usize,
    pub inflight: usize,
    /// 发出的数据块（含重传），和重传或冗余的包数。
    pub sent: u64,
    pub retransmitted: u64,
}

/// 数据报的收发状态，整个会话一份。
#[derive(Default)]
struct Datagrams {
    /// 等着发：入队时刻、流、内容。
    queue: VecDeque<(Instant, u32, Bytes)>,
    next_seq: u32,
    /// 在途的数据报：编号 -> 发送编号。
    flight: BTreeMap<u32, u64>,
    /// 最近收到的各段编号，还没确认的个数。
    seen: BTreeMap<u32, u32>,
    ack_count: u32,
    /// 上一个发的是数据报；流也有数据时轮流发。
    last: bool,
}

struct State {
    datagrams: Datagrams,
    streams: HashMap<u32, StreamState>,
    /// 比 OPEN 先到的帧。条带里的东西只来一次，要留着。
    early: HashMap<u32, Vec<MuxFrame>>,
    early_count: usize,
    closed: HashMap<u32, (u32, bool)>,
    closed_order: VecDeque<u32>,
    /// 有新数据可发的流，轮流发。
    active: VecDeque<u32>,
    /// 等着重传的块 `(流, 序号)`。同一条流里先补最前面的：对端等的就是它。
    lost: BTreeSet<(u32, u32)>,
    /// 上次重传的是哪条流，各流轮着来。
    lost_from: u32,
    ctrl: VecDeque<Vec<u8>>,
    acks: VecDeque<u32>,
    ack_due: Option<Instant>,
    /// 在途的各次发送，按发送编号。
    outstanding: BTreeMap<u64, Sent>,
    next_pn: u64,
    largest_acked: Option<u64>,
    /// 两端都支持时，流的数据和数据报按条带发，丢了由它补。
    stripes: Option<(StripeTx, StripeRx)>,
    path: Arc<Path>,
    /// 见 [`super::rate::Account::moves`]。
    moves: u32,
    loss_due: Option<Instant>,
    last_send: Instant,
    heard: Instant,
    /// 上次收到对端的包之后，第一次发数据的时刻。换线路、重传都不影响它。
    asked: Option<Instant>,
    pto_count: u32,
    probes: u32,
    persist_due: Option<Instant>,
    sweep_due: Option<Instant>,
    buffered: usize,
    held: usize,
    dead: bool,
    sent: u64,
    retransmitted: u64,
}

enum Next {
    /// 内容，以及它是不是数据（否则是确认之类）。
    Send(Vec<u8>, bool),
    Wait(Option<Instant>),
    Closed,
}

struct Shared {
    st: Mutex<State>,
    /// 有东西要发，或定时器要重算。
    wake: Notify,
    closed: Notify,
}

impl Shared {
    fn new(path: Arc<Path>, stripes: bool) -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            st: Mutex::new(State {
                datagrams: Datagrams::default(),
                streams: HashMap::new(),
                early: HashMap::new(),
                early_count: 0,
                closed: HashMap::new(),
                closed_order: VecDeque::new(),
                active: VecDeque::new(),
                lost: BTreeSet::new(),
                lost_from: 0,
                ctrl: VecDeque::new(),
                acks: VecDeque::new(),
                ack_due: None,
                outstanding: BTreeMap::new(),
                next_pn: 0,
                largest_acked: None,
                stripes: stripes.then(Default::default),
                path,
                moves: 0,
                loss_due: None,
                last_send: now,
                heard: now,
                asked: None,
                pto_count: 0,
                probes: 0,
                persist_due: None,
                sweep_due: None,
                buffered: 0,
                held: 0,
                dead: false,
                sent: 0,
                retransmitted: 0,
            }),
            wake: Notify::new(),
            closed: Notify::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn close(&self) {
        let mut st = self.lock();
        st.dead = true;
        for s in st.streams.values_mut() {
            s.failed.get_or_insert(io::ErrorKind::ConnectionReset);
            s.wake_all();
        }
        drop(st);
        self.wake.notify_one();
        self.closed.notify_one();
    }
}

impl State {
    fn activate(&mut self, id: u32) {
        if let Some(s) = self.streams.get_mut(&id)
            && !s.queued
            && s.sendable()
        {
            s.queued = true;
            self.active.push_back(id);
        }
    }

    fn ack_now(&mut self, id: u32) {
        if let Some(s) = self.streams.get_mut(&id) {
            if s.ack_count < ACK_EVERY {
                if s.ack_count == 0 {
                    self.acks.push_back(id);
                }
                s.ack_count = ACK_EVERY;
            }
            self.ack_due = Some(Instant::now());
        }
    }

    fn ack_later(&mut self, id: u32) {
        if let Some(s) = self.streams.get_mut(&id) {
            if s.ack_count == 0 {
                self.acks.push_back(id);
            }
            s.ack_count += 1;
            let now = Instant::now();
            // 缺口多时确认很长，只按时间发：每收几个包就发一个，丢得越多确认越多，会把回程塞满
            let due = if s.ack_count >= ACK_EVERY && s.ranges.len() <= 16 { now } else { now + ACK_DELAY };
            self.ack_due = Some(self.ack_due.map_or(due, |d| d.min(due)));
        }
    }

    fn on_datagram(&mut self, id: u32, seq: u32, payload: Bytes) {
        if self.stripes.is_none() {
            self.note_datagram(seq);
        }
        // 流还没开（OPEN 丢了）或已经关了，丢掉
        let Some(s) = self.streams.get_mut(&id) else { return };
        if s.dropped.is_some() || s.failed.is_some() {
            return;
        }
        if s.datagrams.len() >= DATAGRAM_QUEUE {
            s.datagrams.pop_front();
        }
        s.datagrams.push_back(payload);
        if let Some(w) = s.read_waker.take() {
            w.wake();
        }
    }

    /// 记下收到的数据报，好确认它。
    fn note_datagram(&mut self, seq: u32) {
        let d = &mut self.datagrams;
        add_range(&mut d.seen, seq);
        // 丢掉的编号永远补不上，只留最近的各段
        while d.seen.len() > MAX_SACKS {
            d.seen.pop_first();
        }
        d.ack_count += 1;
        let now = Instant::now();
        let due = if d.ack_count >= ACK_EVERY { now } else { now + ACK_DELAY };
        self.ack_due = Some(self.ack_due.map_or(due, |x| x.min(due)));
    }

    fn on_datagram_ack(&mut self, info: Option<AckInfo>, now: Instant) {
        let Some(info) = info else { return };
        let mut acked = Acked::default();
        for (a, b) in info.ranges.into_iter().filter(|(a, b)| a < b) {
            let hit: Vec<(u32, u64)> = self.datagrams.flight.range(a..b).map(|(&seq, &pn)| (seq, pn)).collect();
            for (seq, pn) in hit {
                self.datagrams.flight.remove(&seq);
                acked.take(pn, &mut self.outstanding);
            }
        }
        self.on_acked(acked, now);
    }

    /// 这次确认里送达的各包，看有没有因此判定为丢失的。
    fn on_acked(&mut self, acked: Acked, now: Instant) {
        if acked.0.is_some() {
            self.largest_acked = self.largest_acked.max(acked.0);
            self.pto_count = 0;
        }
        self.detect_losses(now);
    }

    fn control(&mut self, pkt: Vec<u8>) {
        // 都是应答，丢了对端会再问；对端猛发时不无限堆积
        if self.ctrl.len() < 1024 {
            self.ctrl.push_back(pkt);
        }
    }

    fn remember_closed(&mut self, id: u32, cum: u32, reset: bool) {
        if self.closed.insert(id, (cum, reset)).is_none() {
            self.closed_order.push_back(id);
            if self.closed_order.len() > CLOSED_KEPT
                && let Some(old) = self.closed_order.pop_front()
            {
                self.closed.remove(&old);
            }
        }
    }

    /// 清掉一条流的发送缓冲，在途的也不再等确认。
    fn discard_tx(&mut self, id: u32) {
        let Some(s) = self.streams.get_mut(&id) else { return };
        for c in s.chunks.drain(..) {
            if let ChunkState::Flight(pn) = c.state {
                self.outstanding.remove(&pn);
            }
        }
        self.buffered -= s.buffered;
        s.buffered = 0;
        s.sent = 0;
    }

    fn remove(&mut self, id: u32, reset: bool) {
        self.discard_tx(id);
        if let Some(mut s) = self.streams.remove(&id) {
            self.held -= s.held();
            s.wake_all();
            self.remember_closed(id, s.cum_ack(), reset);
        }
    }

    /// 应用已放掉、两个方向都走完了的流可以忘掉。
    fn reap(&mut self, id: u32) {
        if let Some(s) = self.streams.get(&id)
            && s.dropped.is_some()
            && (s.failed.is_some() || (s.chunks.is_empty() && s.rx_done()))
        {
            let reset = s.failed.is_some();
            self.remove(id, reset);
        }
    }

    fn recv_window(&self, s: &StreamState) -> u32 {
        let session = SESSION_RECV_CHUNKS.saturating_sub(self.held) + 64;
        STREAM_RECV_CHUNKS.min(session).saturating_sub(s.ready.len()) as u32
    }

    // ---- 接收 ----

    fn on_data(&mut self, id: u32, seq: u32, payload: Bytes, fin: bool) {
        let Some(s) = self.streams.get_mut(&id) else {
            if let Some(&(cum, reset)) = self.closed.get(&id) {
                let pkt = if reset { encode(KIND_RST, id, 0, &[]) } else { encode(KIND_ACK, id, cum.max(seq.saturating_add(1)), &[]) };
                self.control(pkt);
            }
            // 没见过的流：OPEN 丢了或还在路上，对端会重传
            return;
        };
        if s.failed.is_some() {
            self.control(encode(KIND_RST, id, 0, &[]));
            return;
        }
        if s.dropped.is_some() && !fin && s.chunks.is_empty() && seq >= s.next_rx {
            // 应用不要了，自己的数据也送完了：让对端停下
            self.control(encode(KIND_RST, id, 0, &[]));
            self.remove(id, true);
            return;
        }
        if fin {
            s.fin_seq = Some(seq);
        } else if seq < s.next_rx || s.ahead.contains_key(&seq) {
            // 重复：多半是确认丢了，再确认一次
        } else if (seq - s.next_rx) as usize + s.ready.len() > STREAM_RECV_CHUNKS + 64 || (seq > s.next_rx && self.held > 2 * SESSION_RECV_CHUNKS) {
            // 超出窗口，不收，把窗口再告诉对端一次
            if self.stripes.is_some() {
                // 条带里的东西只来一次，丢了就补不回来，只能断开这条流
                s.failed = Some(io::ErrorKind::ConnectionReset);
                s.wake_all();
                self.control(encode(KIND_RST, id, 0, &[]));
                self.discard_tx(id);
                return;
            }
        } else if seq == s.next_rx {
            let keep = s.dropped.is_none();
            let mut next = Some(payload);
            let had_gap = !s.ahead.is_empty();
            while let Some(b) = next {
                if keep && !b.is_empty() {
                    s.ready.push_back(b);
                    self.held += 1;
                }
                s.next_rx += 1;
                next = s.ahead.remove(&s.next_rx);
                self.held -= next.is_some() as usize;
            }
            if had_gap
                && let Some((&start, &end)) = s.ranges.first_key_value()
                && start < s.next_rx
            {
                s.ranges.remove(&start);
                debug_assert_eq!(end, s.next_rx);
            }
        } else {
            s.ahead.insert(seq, payload);
            add_range(&mut s.ranges, seq);
            self.held += 1;
        }
        if (!s.ready.is_empty() || s.rx_done())
            && let Some(w) = s.read_waker.take()
        {
            w.wake();
        }
        if fin || s.rx_done() {
            self.ack_now(id);
        } else {
            self.ack_later(id);
        }
    }

    fn on_ack(&mut self, id: u32, cum: u32, info: Option<AckInfo>, now: Instant) {
        let Some(s) = self.streams.get_mut(&id) else { return };
        let end = s.base + s.sent as u32;
        let cum = cum.min(end);
        let mut acked = Acked::default();
        let advanced = cum > s.base;
        while s.base < cum {
            let mut c = s.chunks.pop_front().expect("chunk");
            acked.chunk(&mut c, &mut self.outstanding);
            s.base += 1;
            s.sent -= 1;
            s.buffered -= c.len;
            self.buffered -= c.len;
        }
        let legacy = info.is_none();
        let mut dup_lost = None;
        match &info {
            Some(i) => {
                for &(a, b) in &i.ranges {
                    for seq in a.max(s.base)..b.min(end) {
                        let c = &mut s.chunks[(seq - s.base) as usize];
                        if c.state != ChunkState::Acked {
                            acked.chunk(c, &mut self.outstanding);
                        }
                    }
                }
                // 迟到的旧确认不会把上限往回收
                s.limit = s.limit.max(cum.saturating_add(i.window));
            }
            None => s.limit = s.limit.max(cum.saturating_add(STREAM_RECV_CHUNKS as u32)),
        }
        s.dup_acks = if legacy && !advanced { s.dup_acks + 1 } else { 0 };
        if legacy && let Some(c) = s.chunks.front() {
            if c.kind == KIND_FIN && c.tries >= 2 {
                // 老版本收齐后仍确认到 FIN 自己的序号，不会再往前：重发过还是这样，就当它收到了
                let mut c = s.chunks.pop_front().expect("chunk");
                acked.chunk(&mut c, &mut self.outstanding);
                s.base += 1;
                s.sent -= 1;
            } else if s.dup_acks >= 3
                && let ChunkState::Flight(pn) = c.state
                && self.outstanding.get(&pn).is_some_and(|p| now.saturating_duration_since(p.at) > self.path.lock().loss_delay())
            {
                // 老版本没有选择确认，靠重复确认看出队首丢了
                s.dup_acks = 0;
                dup_lost = Some(pn);
            }
        }
        if let Some(pn) = dup_lost {
            self.mark_lost(pn);
        }
        if advanced {
            let s = self.streams.get_mut(&id).expect("stream");
            if let Some(w) = s.write_waker.take() {
                w.wake();
            }
        }
        self.on_acked(acked, now);
        self.activate(id);
        self.reap(id);
    }

    /// 条带齐了，里面的数据块就是送到了，不必等流自己的确认。
    fn on_delivered(&mut self) {
        let Some((tx, _)) = &mut self.stripes else { return };
        let mut ids = BTreeSet::new();
        for (id, seq) in std::mem::take(&mut tx.delivered) {
            if let Some(s) = self.streams.get_mut(&id)
                && seq >= s.base
                && let Some(c) = s.chunks.get_mut((seq - s.base) as usize)
            {
                c.state = ChunkState::Acked;
                ids.insert(id);
            }
        }
        for id in ids {
            let s = self.streams.get_mut(&id).expect("stream");
            while s.chunks.front().is_some_and(|c| c.state == ChunkState::Acked) {
                let c = s.chunks.pop_front().expect("chunk");
                s.base += 1;
                s.sent -= 1;
                s.buffered -= c.len;
                self.buffered -= c.len;
            }
            if let Some(w) = s.write_waker.take() {
                w.wake();
            }
            self.activate(id);
            self.reap(id);
        }
    }

    fn mark_lost(&mut self, pn: u64) {
        let Some(p) = self.outstanding.remove(&pn) else { return };
        if p.stream == DATAGRAMS {
            // 数据报不重传
            self.datagrams.flight.remove(&p.seq);
            return;
        }
        if let Some(s) = self.streams.get_mut(&p.stream)
            && p.seq >= s.base
            && let Some(c) = s.chunks.get_mut((p.seq - s.base) as usize)
            && c.state == ChunkState::Flight(pn)
        {
            c.state = ChunkState::Waiting;
            self.lost.insert((p.stream, p.seq));
        }
    }

    /// 比它晚发的已经到了、自己又等够了时间的，算丢。
    fn detect_losses(&mut self, now: Instant) {
        self.loss_due = None;
        let Some(largest) = self.largest_acked else { return };
        let delay = self.path.lock().loss_delay();
        let mut lost = Vec::new();
        for (&pn, p) in self.outstanding.range(..largest) {
            let due = p.at + delay;
            if due > now {
                self.loss_due = Some(due);
                break;
            }
            lost.push(pn);
        }
        for pn in lost {
            self.mark_lost(pn);
        }
    }

    // ---- 发送 ----

    fn transmit(&mut self, id: u32, seq: u32, now: Instant) -> Option<Vec<u8>> {
        let s = self.streams.get_mut(&id)?;
        let at = seq.checked_sub(s.base)? as usize;
        let c = s.chunks.get_mut(at)?;
        if c.state != ChunkState::Waiting {
            return None;
        }
        let pkt = encode(c.kind, id, seq, &c.data);
        if self.stripes.is_some() {
            c.data = BytesMut::new();
        }
        c.state = ChunkState::Flight(self.next_pn);
        c.tries += 1;
        let fresh = c.tries == 1;
        if at == s.sent {
            s.sent += 1;
        }
        self.on_sent(id, seq, fresh, now);
        Some(pkt)
    }

    fn transmit_datagram(&mut self, now: Instant) -> Option<Vec<u8>> {
        let d = &mut self.datagrams;
        let (_, id, data) = d.queue.pop_front()?;
        let seq = d.next_seq;
        d.next_seq = d.next_seq.wrapping_add(1);
        if self.stripes.is_none() {
            d.flight.insert(seq, self.next_pn);
        }
        let pkt = encode(KIND_DATAGRAM, id, seq, &data);
        self.on_sent(DATAGRAMS, seq, true, now);
        Some(pkt)
    }

    /// 有东西发出去了还没有结果。
    fn waiting(&self) -> bool {
        !self.outstanding.is_empty() || self.stripes.as_ref().is_some_and(|(tx, _)| !tx.is_empty())
    }

    /// 记下刚发出的包，编号是 `next_pn`。
    fn on_sent(&mut self, stream: u32, seq: u32, fresh: bool, now: Instant) {
        let pn = self.next_pn;
        self.next_pn += 1;
        if !self.waiting() {
            // 断线判断从有东西在途时算起
            self.heard = now;
        }
        self.asked.get_or_insert(now);
        if self.stripes.is_none() {
            self.outstanding.insert(pn, Sent { stream, seq, at: now });
        }
        self.last_send = now;
        self.sent += 1;
        self.retransmitted += !fresh as u64;
    }

    fn take_ack(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.ack_due.is_none_or(|d| d > now) {
            return None;
        }
        if self.datagrams.ack_count > 0 {
            self.datagrams.ack_count = 0;
            let info = AckInfo { window: 0, ranges: self.datagrams.seen.iter().map(|(&a, &b)| (a, b)).collect() };
            return Some(encode(KIND_ACK, DATAGRAMS, 0, &info.encode()));
        }
        while let Some(id) = self.acks.pop_front() {
            let Some(s) = self.streams.get(&id) else { continue };
            let window = self.recv_window(s);
            let s = self.streams.get_mut(&id).expect("stream");
            s.ack_count = 0;
            s.told = s.next_rx.saturating_add(window);
            let info = AckInfo { window, ranges: s.sacks() };
            let pkt = encode(KIND_ACK, id, s.cum_ack(), &info.encode());
            self.reap(id);
            return Some(pkt);
        }
        self.ack_due = None;
        None
    }

    /// 下一个要发的包。
    fn next_data(&mut self, now: Instant) -> Option<Vec<u8>> {
        if let Some((tx, _)) = &mut self.stripes
            && let Some(pkt) = tx.next_repair()
        {
            self.last_send = now;
            return Some(pkt);
        }
        let pkt = self.next_fresh(now)?;
        match &mut self.stripes {
            Some((tx, _)) => {
                let n = |i: usize| u32::from_be_bytes([pkt[i], pkt[i + 1], pkt[i + 2], pkt[i + 3]]);
                let chunk = (pkt[0] != KIND_DATAGRAM).then(|| (n(1), n(5)));
                Some(tx.push(pkt, chunk, now))
            }
            None => Some(pkt),
        }
    }

    /// 数据报和流都有时轮流发，谁也饿不着谁。
    fn next_fresh(&mut self, now: Instant) -> Option<Vec<u8>> {
        while self.datagrams.queue.front().is_some_and(|(at, ..)| now.saturating_duration_since(*at) > DATAGRAM_MAX_AGE) {
            self.datagrams.queue.pop_front();
        }
        // 流的 OPEN 还没发出去时先等它，否则对端不认识这条流，会把数据报丢掉
        let unopened = self.datagrams.queue.front().is_some_and(|(_, id, _)| self.streams.get(id).is_some_and(|s| s.base == 0 && s.sent == 0));
        if unopened {
            return self.next_chunk(now);
        }
        self.datagrams.last = !self.datagrams.last;
        if self.datagrams.last {
            self.transmit_datagram(now).or_else(|| self.next_chunk(now))
        } else {
            self.next_chunk(now).or_else(|| self.transmit_datagram(now))
        }
    }

    fn next_chunk(&mut self, now: Instant) -> Option<Vec<u8>> {
        while let Some(&(id, seq)) = self.lost.range((self.lost_from.wrapping_add(1), 0)..).next().or_else(|| self.lost.first()) {
            self.lost.remove(&(id, seq));
            self.lost_from = id;
            if let Some(pkt) = self.transmit(id, seq, now) {
                return Some(pkt);
            }
        }
        while let Some(id) = self.active.pop_front() {
            let Some(s) = self.streams.get_mut(&id) else { continue };
            s.queued = false;
            if !s.sendable() {
                continue;
            }
            let seq = s.base + s.sent as u32;
            let pkt = self.transmit(id, seq, now);
            self.activate(id);
            if pkt.is_some() {
                return pkt;
            }
        }
        None
    }

    fn on_timers(&mut self, now: Instant) {
        // 换了线路：在途的多半都丢了，马上从头补，不等超时
        let moves = self.path.lock().moves;
        if moves != self.moves {
            self.moves = moves;
            self.pto_count = 0;
            self.probes = 2;
            for pn in self.outstanding.keys().copied().collect::<Vec<_>>() {
                self.mark_lost(pn);
            }
            if let Some((tx, _)) = &mut self.stripes {
                tx.lose_all();
            }
        }
        if self.loss_due.is_some_and(|d| d <= now) {
            self.detect_losses(now);
        }
        if let Some(due) = self.pto_due()
            && due <= now
        {
            self.pto_count += 1;
            self.last_send = now;
            // 头两次只探测队首；还没有回音就当在途的全丢了
            let n = if self.pto_count >= 3 { usize::MAX } else { 2 };
            let pns: Vec<u64> = self.outstanding.keys().take(n).copied().collect();
            for pn in pns {
                self.mark_lost(pn);
            }
            if let Some((tx, _)) = &mut self.stripes {
                if self.pto_count >= 3 { tx.lose_all() } else { tx.probe() }
            }
            if self.pto_count == 3 {
                self.path.lock().on_outage(now);
            }
            self.probes = 2;
        }
        // 对端窗口关着：定期往外试一块，防止打开窗口的那个确认丢了
        if self.persist_due.is_none_or(|d| d <= now) {
            let blocked: Vec<u32> = self.streams.iter().filter(|(_, s)| s.blocked()).map(|(&id, _)| id).collect();
            if self.persist_due.is_some() {
                for id in &blocked {
                    let s = self.streams.get_mut(id).expect("stream");
                    if s.sent == 0 || s.chunks.iter().take(s.sent).all(|c| c.state == ChunkState::Acked) {
                        s.limit += 1;
                        self.activate(*id);
                    }
                }
            }
            self.persist_due = (!blocked.is_empty()).then(|| now + PERSIST);
        }
        if self.sweep_due.is_some_and(|d| d <= now) {
            let old: Vec<u32> =
                self.streams.iter().filter(|(_, s)| s.dropped.is_some_and(|d| now.saturating_duration_since(d) >= LINGER)).map(|(&id, _)| id).collect();
            for id in old {
                self.control(encode(KIND_RST, id, 0, &[]));
                self.remove(id, true);
            }
            self.sweep_due = self.streams.values().filter_map(|s| s.dropped).min().map(|d| d + LINGER);
        }
    }

    fn pto_due(&self) -> Option<Instant> {
        self.waiting().then(|| self.last_send + (self.path.lock().pto() * (1 << self.pto_count.min(5))).min(Duration::from_secs(3)))
    }

    fn next(&mut self, now: Instant) -> Next {
        if self.dead || (self.waiting() && now.saturating_duration_since(self.heard) > DEAD_AFTER) {
            return Next::Closed;
        }
        self.on_timers(now);
        if let Some(p) = self.take_ack(now).or_else(|| self.ctrl.pop_front()) {
            return Next::Send(p, false);
        }
        let quiet = self.lost.is_empty() && self.active.is_empty() && self.datagrams.queue.is_empty();
        let mut close = None;
        if let Some((tx, rx)) = &mut self.stripes {
            if let Some(p) = rx.report(now) {
                return Next::Send(p, false);
            }
            let room = self.path.lock().has_room();
            if quiet && let Some(due) = tx.close_due(room) {
                if due <= now {
                    tx.close_tail(room);
                } else {
                    close = Some(due);
                }
            }
        }
        let owes = self.stripes.as_ref().is_some_and(|(tx, _)| tx.owes());
        let report = self.stripes.as_ref().and_then(|(_, rx)| rx.due);
        let mut paced = None;
        if self.probes > 0 {
            self.probes -= 1;
            if let Some(p) = self.next_data(now) {
                return Next::Send(p, true);
            }
            self.probes = 0;
        }
        let idle = quiet && !owes;
        let path = self.path.clone();
        let mut path = path.lock();
        let expiry = path.expire(now);
        if path.inflight() + HEADER + MAX_CHUNK <= path.window() {
            if idle {
                path.on_app_limited();
            } else {
                match path.pace(now) {
                    Ok(()) => match self.next_data(now) {
                        Some(p) => return Next::Send(p, true),
                        None => path.on_app_limited(),
                    },
                    Err(wait) => paced = Some(now + wait),
                }
            }
        } else if !idle {
            paced = expiry;
        }
        drop(path);
        let dead = self.waiting().then(|| self.heard + DEAD_AFTER + Duration::from_millis(1));
        Next::Wait([self.ack_due, self.loss_due, self.pto_due(), self.persist_due, self.sweep_due, paced, dead, close, report].into_iter().flatten().min())
    }
}

/// 发送任务：按 [`State::next`] 的安排往外发，直到会话结束。
async fn send_loop<F, Fut>(shared: Arc<Shared>, mut send: F)
where
    F: FnMut(Vec<u8>, bool) -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    let path = shared.lock().path.clone();
    loop {
        let next = shared.lock().next(Instant::now());
        match next {
            // 发送缓冲一时满之类的错误当作丢包，由重传补上
            Next::Send(pkt, data) => {
                let _ = send(pkt, data).await;
            }
            Next::Wait(None) => {
                tokio::select! {
                    _ = shared.wake.notified() => {}
                    _ = path.heard.notified() => {}
                }
            }
            Next::Wait(Some(at)) => {
                tokio::select! {
                    _ = shared.wake.notified() => {}
                    _ = path.heard.notified() => {}
                    _ = tokio::time::sleep_until(at) => {}
                }
            }
            Next::Closed => break,
        }
    }
    shared.close();
}

/// 服务端交出新流的两个队列。
struct Accept {
    tcp: mpsc::Sender<(Target, TsubasaStream)>,
    udp: mpsc::Sender<(Target, TsubasaUdp)>,
}

impl Accept {
    /// 队列满了（或应用不收这种流）返回 `false`。
    fn offer(&self, target: Target, open: impl FnOnce() -> TsubasaStream) -> bool {
        match udp_target(&target) {
            Some(target) => self.udp.try_reserve().map(|slot| slot.send((target, TsubasaUdp(open())))).is_ok(),
            None => self.tcp.try_reserve().map(|slot| slot.send((target, open()))).is_ok(),
        }
    }
}

/// `udp:<主机>` 去掉前缀；不是 UDP 流的目标返回 `None`。
fn udp_target(t: &Target) -> Option<Target> {
    let Host::Domain(d) = &t.host else { return None };
    let host = d.as_str().strip_prefix(UDP_PREFIX)?;
    match host.parse::<IpAddr>() {
        Ok(ip) => Some(Target::from(SocketAddr::new(ip, t.port))),
        Err(_) => Target::domain(host, t.port).ok(),
    }
}

fn handle_incoming(shared: &Arc<Shared>, frame: MuxFrame, accept: Option<&Accept>) {
    let now = Instant::now();
    let mut st = shared.lock();
    st.heard = now;
    st.asked = None;
    match frame.kind {
        stripe::KIND_PIECE | stripe::KIND_REPAIR => {
            let Some((_, rx)) = &mut st.stripes else { return };
            for inner in rx.on_packet(frame.kind, frame.stream_id, frame.seq, frame.payload, now) {
                if let Some(f) = MuxFrame::decode(inner) {
                    handle_frame(shared, &mut st, f, accept, now);
                }
            }
        }
        stripe::KIND_HAVE => {
            let loss = st.path.lock().loss();
            let Some((tx, _)) = &mut st.stripes else { return };
            tx.loss = loss;
            if tx.on_have(frame.stream_id, frame.seq, &frame.payload) {
                st.pto_count = 0;
            }
            st.on_delivered();
        }
        _ => handle_frame(shared, &mut st, frame, accept, now),
    }
    drop(st);
    shared.wake.notify_one();
}

fn handle_frame(shared: &Arc<Shared>, st: &mut State, frame: MuxFrame, accept: Option<&Accept>, now: Instant) {
    let id = frame.stream_id;
    if st.stripes.is_some()
        && accept.is_some()
        && matches!(frame.kind, KIND_DATA | KIND_FIN | KIND_DATAGRAM)
        && !st.streams.contains_key(&id)
        && !st.closed.contains_key(&id)
    {
        if st.early_count < SESSION_RECV_CHUNKS {
            st.early_count += 1;
            st.early.entry(id).or_default().push(frame);
        } else {
            st.early_count -= st.early.remove(&id).map_or(0, |v| v.len());
            st.remember_closed(id, 1, true);
            st.control(encode(KIND_RST, id, 0, &[]));
        }
        return;
    }
    match frame.kind {
        KIND_OPEN => {
            let Some(accept) = accept else { return };
            if st.streams.contains_key(&id) {
                st.ack_now(id);
            } else if let Some(&(cum, reset)) = st.closed.get(&id) {
                let pkt = if reset { encode(KIND_RST, id, 0, &[]) } else { encode(KIND_ACK, id, cum, &[]) };
                st.control(pkt);
            } else if let Ok(target) = parse_socks_target(&mut &frame.payload[..]) {
                let room = st.streams.len() < MAX_STREAMS;
                if room && accept.offer(target, || TsubasaStream { id, shared: shared.clone() }) {
                    st.streams.insert(id, StreamState::new());
                    st.ack_now(id);
                } else {
                    st.remember_closed(id, 1, true);
                    st.control(encode(KIND_RST, id, 0, &[]));
                }
                let early = st.early.remove(&id).unwrap_or_default();
                st.early_count -= early.len();
                for f in early {
                    handle_frame(shared, st, f, Some(accept), now);
                }
            }
        }
        KIND_DATA => st.on_data(id, frame.seq, frame.payload, false),
        KIND_FIN => st.on_data(id, frame.seq, Bytes::new(), true),
        KIND_DATAGRAM => st.on_datagram(id, frame.seq, frame.payload),
        KIND_ACK if id == DATAGRAMS => st.on_datagram_ack(AckInfo::decode(&frame.payload), now),
        KIND_ACK => st.on_ack(id, frame.seq, AckInfo::decode(&frame.payload), now),
        KIND_RST => {
            st.discard_tx(id);
            if let Some(s) = st.streams.get_mut(&id) {
                s.failed.get_or_insert(io::ErrorKind::ConnectionReset);
                s.wake_all();
            }
            st.reap(id);
        }
        _ => {}
    }
}

struct MuxGuard {
    shared: Arc<Shared>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for MuxGuard {
    fn drop(&mut self) {
        self.shared.close();
        for t in &self.tasks {
            t.abort();
        }
    }
}

type UdpAccepted = mpsc::Receiver<(Target, TsubasaUdp)>;

/// 一个会话上的多路复用器。最后一个副本丢弃时会话结束，还开着的流随之出错。
#[derive(Clone)]
pub struct TsubasaMux {
    shared: Arc<Shared>,
    next_stream_id: Arc<AtomicU32>,
    /// 服务端：客户端打开的 UDP 流。
    udp: Option<Arc<tokio::sync::Mutex<UdpAccepted>>>,
    client: Option<super::session::Rebinder>,
    _guard: Arc<MuxGuard>,
}

impl TsubasaMux {
    /// 基于已建连的 [`TsubasaClient`] 创建客户端多路复用器。
    pub fn from_client(client: Arc<TsubasaClient>) -> Self {
        let shared = Shared::new(client.path(), client.stripes);
        let tx = client.clone();
        let t1 = tokio::spawn(send_loop(shared.clone(), move |pkt, data| {
            let tx = tx.clone();
            async move { tx.send_stream(&pkt, data).await }
        }));
        let rx = shared.clone();
        let rebinder = client.rebinder();
        let t2 = tokio::spawn(async move {
            client.stream_mode().await;
            let mut check = tokio::time::interval(Duration::from_secs(5));
            check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let pkt = tokio::select! {
                    p = client.recv() => p,
                    _ = rx.closed.notified() => break,
                    // 没有流也保活：服务端 180 秒收不到包会清掉会话，NAT 过期得更早；断了要尽早知道，好让调用方重连
                    _ = check.tick() => {
                        if matches!(client.check_liveness().await, Err(e) if e.kind() == io::ErrorKind::TimedOut) {
                            break;
                        }
                        continue;
                    }
                };
                let Ok(pkt) = pkt else { break };
                if let Some(frame) = MuxFrame::decode(Bytes::from(pkt)) {
                    handle_incoming(&rx, frame, None);
                }
            }
            rx.close();
        });
        Self { client: Some(rebinder), ..Self::build(shared, 1, vec![t1, t2], None) }
    }

    /// 基于服务端接入的 [`TsubasaServerStream`] 创建服务端多路复用器，返回 `(mux, accepted_streams_rx)`。
    pub fn from_server(server: TsubasaServerStream) -> (Self, mpsc::Receiver<(Target, TsubasaStream)>) {
        let server = Arc::new(server);
        let (accept_tx, accept_rx) = mpsc::channel(256);
        let (udp_tx, udp_rx) = mpsc::channel(256);
        let accept = Accept { tcp: accept_tx, udp: udp_tx };
        let shared = Shared::new(server.path(), server.stripes);
        let tx = server.clone();
        let t1 = tokio::spawn(send_loop(shared.clone(), move |pkt, data| {
            let tx = tx.clone();
            async move { tx.send_stream(&pkt, data).await }
        }));
        let rx = shared.clone();
        let t2 = tokio::spawn(async move {
            server.stream_mode().await;
            loop {
                let pkt = tokio::select! {
                    p = server.recv() => p,
                    _ = rx.closed.notified() => break,
                };
                let Some(pkt) = pkt else { break };
                if let Some(frame) = MuxFrame::decode(Bytes::from(pkt)) {
                    handle_incoming(&rx, frame, Some(&accept));
                }
            }
            rx.close();
        });
        (Self::build(shared, 2, vec![t1, t2], Some(udp_rx)), accept_rx)
    }

    fn build(shared: Arc<Shared>, first_id: u32, tasks: Vec<tokio::task::JoinHandle<()>>, udp: Option<UdpAccepted>) -> Self {
        let guard = Arc::new(MuxGuard { shared: shared.clone(), tasks });
        Self { shared, next_stream_id: Arc::new(AtomicU32::new(first_id)), udp: udp.map(|r| Arc::new(tokio::sync::Mutex::new(r))), client: None, _guard: guard }
    }

    /// 客户端打开一条新流并发送目标地址。会话已断时返回错误，调用方应重新建连。
    pub async fn open_stream(&self, target: &Target) -> io::Result<TsubasaStream> {
        let mut addr_buf = BytesMut::with_capacity(64);
        addr::write(&mut addr_buf, target, addr::SOCKS);
        let id = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        {
            let mut st = self.shared.lock();
            if st.dead {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let mut s = StreamState::new();
            s.base = 0;
            st.buffered += addr_buf.len();
            s.push_chunk(KIND_OPEN, addr_buf);
            st.streams.insert(id, s);
            st.activate(id);
        }
        self.shared.wake.notify_one();
        Ok(TsubasaStream { id, shared: self.shared.clone() })
    }

    /// 客户端打开一条到 `target` 的 UDP 流。需要服务端 0.3.0 以上；更老的服务端会很快把流关掉。
    pub async fn open_udp(&self, target: &Target) -> io::Result<TsubasaUdp> {
        let host = match &target.host {
            Host::Ip(ip) => format!("{UDP_PREFIX}{ip}"),
            Host::Domain(d) => format!("{UDP_PREFIX}{}", d.as_str()),
        };
        Ok(TsubasaUdp(self.open_stream(&Target::domain(&host, target.port)?).await?))
    }

    /// 服务端等客户端打开下一条 UDP 流；会话结束后（以及在客户端）返回 `None`。
    pub async fn accept_udp(&self) -> Option<(Target, TsubasaUdp)> {
        self.udp.as_ref()?.lock().await.recv().await
    }

    pub fn is_closed(&self) -> bool {
        self.shared.lock().dead
    }

    /// 换一批新的套接字：设备换了网络时调用，会话和已打开的流不受影响。
    /// 只对 [`TsubasaClient::connect_with`] 和 [`TsubasaClient::connect`] 建的会话有效。
    pub async fn rebind(&self) -> io::Result<()> {
        match &self.client {
            Some(c) => c.rebind().await,
            None => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    /// 多久没有动静：没收到对端的包，空闲时也没有开始发新的。每 20 秒左右保活一次，远超过它就是线路断了。
    pub fn idle(&self) -> Duration {
        self.shared.lock().heard.elapsed()
    }

    /// 发出去数据之后，多久没收到对端的任何包；收到过了就是 `None`。
    /// 远超过往返时延就是线路不通了，不必等到会话自己断开。
    pub fn unanswered(&self) -> Option<Duration> {
        self.shared.lock().asked.map(|t| t.elapsed())
    }

    pub fn stats(&self) -> MuxStats {
        let st = self.shared.lock();
        let path = st.path.lock();
        MuxStats {
            streams: st.streams.len(),
            srtt: path.srtt(),
            bandwidth: path.bandwidth(),
            window: path.window(),
            inflight: path.inflight(),
            sent: st.sent,
            retransmitted: st.retransmitted + st.stripes.as_ref().map_or(0, |(tx, _)| tx.repairs),
        }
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

/// 一条到固定目标的 UDP 流：数据报可能丢、可能乱序，不会重传。放掉即关闭。
pub struct TsubasaUdp(TsubasaStream);

impl TsubasaUdp {
    /// 发一个数据报，不等待。线路忙不过来时，排队太久的会被丢掉。
    pub fn send(&self, data: &[u8]) -> io::Result<()> {
        if data.len() > MAX_DATAGRAM {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut st = self.0.shared.lock();
        if st.streams.get(&self.0.id).is_none_or(|s| s.failed.is_some()) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if st.datagrams.queue.len() >= DATAGRAM_QUEUE {
            st.datagrams.queue.pop_front();
        }
        st.datagrams.queue.push_back((Instant::now(), self.0.id, Bytes::copy_from_slice(data)));
        drop(st);
        self.0.shared.wake.notify_one();
        Ok(())
    }

    /// 收一个数据报；对端关掉这条流或会话断开后返回 `None`。同时只能有一处在等。
    pub async fn recv(&self) -> Option<Bytes> {
        std::future::poll_fn(|cx| {
            let mut st = self.0.shared.lock();
            let Some(s) = st.streams.get_mut(&self.0.id) else { return Poll::Ready(None) };
            if let Some(d) = s.datagrams.pop_front() {
                return Poll::Ready(Some(d));
            }
            if s.failed.is_some() || s.rx_done() {
                return Poll::Ready(None);
            }
            s.read_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

/// 一条可靠、按序的双向字节流。放掉后已写入的数据仍会送完。
pub struct TsubasaStream {
    id: u32,
    shared: Arc<Shared>,
}

impl Drop for TsubasaStream {
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        let Some(s) = st.streams.get_mut(&self.id) else { return };
        let now = Instant::now();
        s.dropped = Some(now);
        s.read_waker = None;
        s.write_waker = None;
        let unread = s.ready.len();
        s.ready.clear();
        if !s.fin_queued && s.failed.is_none() {
            s.fin_queued = true;
            s.push_chunk(KIND_FIN, BytesMut::new());
        }
        st.held -= unread;
        st.sweep_due.get_or_insert(now + LINGER);
        st.activate(self.id);
        st.reap(self.id);
        drop(st);
        self.shared.wake.notify_one();
    }
}

impl AsyncRead for TsubasaStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut st = self.shared.lock();
        let Some(s) = st.streams.get_mut(&self.id) else {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        };
        // 缓冲里可能本来就有内容（`read_to_end` 就是这样），只看这次有没有读到
        let before = buf.filled().len();
        let mut freed = 0;
        while buf.remaining() > 0
            && let Some(b) = s.ready.front_mut()
        {
            let n = b.len().min(buf.remaining());
            buf.put_slice(&b.split_to(n));
            if b.is_empty() {
                s.ready.pop_front();
                freed += 1;
            }
        }
        if buf.filled().len() == before {
            if s.rx_done() {
                return Poll::Ready(Ok(()));
            }
            if let Some(e) = s.failed {
                return Poll::Ready(Err(e.into()));
            }
            s.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        st.held -= freed;
        // 读走不少之后，把变大的窗口告诉对端
        let s = &st.streams[&self.id];
        if !s.rx_done() && (s.next_rx + st.recv_window(s)).saturating_sub(s.told) >= STREAM_RECV_CHUNKS as u32 / 4 {
            st.ack_now(self.id);
            drop(st);
            self.shared.wake.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TsubasaStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut st = self.shared.lock();
        let session_full = st.buffered >= SESSION_SEND_BUF;
        let Some(s) = st.streams.get_mut(&self.id) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        if s.fin_queued || s.failed.is_some() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let cap = if session_full { STREAM_SEND_MIN } else { STREAM_SEND_BUF };
        let room = cap.saturating_sub(s.buffered);
        if room == 0 {
            // 没收下任何字节；本流的数据被确认后唤醒
            s.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(room);
        let mut rest = &buf[..n];
        // 小块写入并进最后一个还没发的块
        if s.chunks.len() > s.sent
            && let Some(c) = s.chunks.back_mut()
            && c.kind == KIND_DATA
        {
            let k = (MAX_CHUNK - c.data.len()).min(rest.len());
            c.data.extend_from_slice(&rest[..k]);
            c.len += k;
            s.buffered += k;
            rest = &rest[k..];
        }
        for piece in rest.chunks(MAX_CHUNK) {
            s.push_chunk(KIND_DATA, BytesMut::from(piece));
        }
        st.buffered += n;
        st.activate(self.id);
        drop(st);
        self.shared.wake.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.shared.lock();
        if let Some(s) = st.streams.get_mut(&self.id)
            && !s.fin_queued
            && s.failed.is_none()
        {
            s.fin_queued = true;
            s.push_chunk(KIND_FIN, BytesMut::new());
            st.activate(self.id);
            drop(st);
            self.shared.wake.notify_one();
        }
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
