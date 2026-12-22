//! 基于 Tsubasa 抗丢包数据报隧道的多路复用可靠流层（服务端与客户端共用）。
//!
//! 每条流拥有独立的 `stream_id` 与按序 `seq`，避免在 Tsubasa 之上再跑 `TCP-over-TUN` 造成的全局队头阻塞。
//! 一个会话的所有流共用一个发送任务和一份速率控制（[`super::rate`]）：确认、重传、新数据按这个顺序出队，
//! 在途量不超过发送窗口。对端读得慢时按它通告的接收窗口停下，写入方随之等待。
//!
//! 帧：`kind u8 | stream_id u32 | seq u32 | payload`。确认帧的 `seq` 是累计确认（下一个期望的序号），
//! `payload` 是选择确认和接收窗口（见 [`AckInfo`]）；老版本发来的确认没有 `payload`，收到时也会忽略它，两边可以混用。

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

use super::rate::{RateControl, SendMark};
use crate::addr::{self, Target};
use crate::tsubasa::session::{TsubasaClient, TsubasaServerStream};

const KIND_OPEN: u8 = 0x01;
const KIND_DATA: u8 = 0x02;
const KIND_ACK: u8 = 0x03;
const KIND_FIN: u8 = 0x04;
const KIND_RST: u8 = 0x05;

const HEADER: usize = 9;
const MAX_CHUNK: usize = 1100;
/// 每条流已写入、还没被对端确认的数据上限；到了就让写入方等。
const STREAM_SEND_BUF: usize = 4 << 20;
/// 整个会话的发送缓冲上限；到了以后每条流只保留 [`STREAM_SEND_MIN`]。
const SESSION_SEND_BUF: usize = 16 << 20;
const STREAM_SEND_MIN: usize = 64 << 10;
/// 每条流、每个会话替应用存着的接收数据上限，单位是块。
const STREAM_RECV_CHUNKS: usize = 4096;
const SESSION_RECV_CHUNKS: usize = 16384;
/// 攒够这么多块，或等了这么久，就发一次确认。
const ACK_EVERY: u32 = 8;
const ACK_DELAY: Duration = Duration::from_millis(5);
/// 一个确认最多带这么多段选择确认。
const MAX_SACKS: usize = 32;
const ACK_VERSION: u8 = 1;
/// 有数据在途却这么久什么也没收到，认定会话已断。
const DEAD_AFTER: Duration = Duration::from_secs(30);
/// 应用放掉流之后，最多再留这么久把剩下的数据送完。
const LINGER: Duration = Duration::from_secs(60);
const PERSIST: Duration = Duration::from_millis(500);
/// 记住最近关掉的流，迟到的重传据此应答，不会被当成新流。
const CLOSED_KEPT: usize = 8192;
const MAX_STREAMS: usize = 4096;

fn encode(kind: u8, stream_id: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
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
    fn decode(raw: Vec<u8>) -> Option<Self> {
        if raw.len() < HEADER {
            return None;
        }
        let kind = raw[0];
        let stream_id = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]);
        let seq = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]);
        Some(Self { kind, stream_id, seq, payload: Bytes::from(raw).slice(HEADER..) })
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
    data: BytesMut,
    state: ChunkState,
    tries: u32,
}

/// 在途的一次发送。
struct Sent {
    stream: u32,
    seq: u32,
    size: usize,
    mark: SendMark,
    fresh: bool,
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
    ready: VecDeque<Bytes>,
    fin_seq: Option<u32>,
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
            ready: VecDeque::new(),
            fin_seq: None,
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
        self.chunks.push_back(Chunk { kind, data, state: ChunkState::Waiting, tries: 0 });
    }

    fn add_range(&mut self, seq: u32) {
        let mut start = seq;
        let mut end = seq + 1;
        if let Some((&s, &e)) = self.ranges.range(..=seq).next_back()
            && e == seq
        {
            start = s;
        }
        if let Some(e) = self.ranges.remove(&end) {
            end = e;
        }
        self.ranges.insert(start, end);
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
    /// 发出的数据块（含重传）和其中重传的。
    pub sent: u64,
    pub retransmitted: u64,
}

struct State {
    streams: HashMap<u32, StreamState>,
    closed: HashMap<u32, (u32, bool)>,
    closed_order: VecDeque<u32>,
    /// 有新数据可发的流，轮流发。
    active: VecDeque<u32>,
    lost: VecDeque<(u32, u32)>,
    ctrl: VecDeque<Vec<u8>>,
    acks: VecDeque<u32>,
    ack_due: Option<Instant>,
    /// 在途的各次发送，按发送编号。
    outstanding: BTreeMap<u64, Sent>,
    next_pn: u64,
    largest_acked: Option<u64>,
    inflight: usize,
    rate: RateControl,
    loss_due: Option<Instant>,
    last_send: Instant,
    heard: Instant,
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
    Send(Vec<u8>),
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
    fn new() -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            st: Mutex::new(State {
                streams: HashMap::new(),
                closed: HashMap::new(),
                closed_order: VecDeque::new(),
                active: VecDeque::new(),
                lost: VecDeque::new(),
                ctrl: VecDeque::new(),
                acks: VecDeque::new(),
                ack_due: None,
                outstanding: BTreeMap::new(),
                next_pn: 0,
                largest_acked: None,
                inflight: 0,
                rate: RateControl::new(now),
                loss_due: None,
                last_send: now,
                heard: now,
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
            let due = if s.ack_count >= ACK_EVERY { now } else { now + ACK_DELAY };
            self.ack_due = Some(self.ack_due.map_or(due, |d| d.min(due)));
        }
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
            if let ChunkState::Flight(pn) = c.state
                && let Some(p) = self.outstanding.remove(&pn)
            {
                self.inflight -= p.size;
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
        let mut now = false;
        if fin {
            s.fin_seq = Some(seq);
            now = true;
        } else if seq < s.next_rx || s.ahead.contains_key(&seq) {
            now = true; // 重复：多半是确认丢了
        } else if (seq - s.next_rx) as usize + s.ready.len() > STREAM_RECV_CHUNKS + 64 || (seq > s.next_rx && self.held > 2 * SESSION_RECV_CHUNKS) {
            now = true; // 超出窗口，不收，把窗口再告诉对端一次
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
            if had_gap {
                now = true;
                if let Some((&start, &end)) = s.ranges.first_key_value()
                    && start < s.next_rx
                {
                    s.ranges.remove(&start);
                    debug_assert_eq!(end, s.next_rx);
                }
            }
        } else {
            s.ahead.insert(seq, payload);
            s.add_range(seq);
            self.held += 1;
            now = true;
        }
        if (!s.ready.is_empty() || s.rx_done())
            && let Some(w) = s.read_waker.take()
        {
            w.wake();
        }
        if now || s.rx_done() {
            self.ack_now(id);
        } else {
            self.ack_later(id);
        }
    }

    fn on_ack(&mut self, id: u32, cum: u32, info: Option<AckInfo>, now: Instant) {
        let Some(s) = self.streams.get_mut(&id) else { return };
        let end = s.base + s.sent as u32;
        let cum = cum.min(end);
        let mut acked = 0;
        let mut newest: Option<(u64, SendMark, bool)> = None;
        let mut take = |c: &mut Chunk, outstanding: &mut BTreeMap<u64, Sent>, inflight: &mut usize| {
            if let ChunkState::Flight(pn) = c.state
                && let Some(p) = outstanding.remove(&pn)
            {
                *inflight -= p.size;
                acked += p.size;
                if newest.is_none_or(|n| n.0 < pn) {
                    newest = Some((pn, p.mark, p.fresh));
                }
            }
            c.state = ChunkState::Acked;
        };
        let advanced = cum > s.base;
        while s.base < cum {
            let mut c = s.chunks.pop_front().expect("chunk");
            take(&mut c, &mut self.outstanding, &mut self.inflight);
            s.base += 1;
            s.sent -= 1;
            s.buffered -= c.data.len();
            self.buffered -= c.data.len();
        }
        let legacy = info.is_none();
        match &info {
            Some(i) => {
                for &(a, b) in &i.ranges {
                    for seq in a.max(s.base)..b.min(end) {
                        let c = &mut s.chunks[(seq - s.base) as usize];
                        if c.state != ChunkState::Acked {
                            take(c, &mut self.outstanding, &mut self.inflight);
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
                take(&mut c, &mut self.outstanding, &mut self.inflight);
                s.base += 1;
                s.sent -= 1;
            } else if s.dup_acks >= 3
                && let ChunkState::Flight(pn) = c.state
                && self.outstanding.get(&pn).is_some_and(|p| now.saturating_duration_since(p.mark.sent_at) > self.rate.loss_delay())
            {
                // 老版本没有选择确认，靠重复确认看出队首丢了
                s.dup_acks = 0;
                self.mark_lost(pn);
            }
        }
        if let Some((pn, mark, fresh)) = newest {
            // 靠冗余迟到补回来的包不能用来量时延，只看最晚发出的那个
            let latest = self.largest_acked.is_none_or(|l| pn > l);
            self.largest_acked = Some(self.largest_acked.map_or(pn, |l| l.max(pn)));
            self.rate.on_ack(acked, mark, fresh && latest, self.inflight, now);
            self.pto_count = 0;
        }
        if advanced {
            let s = self.streams.get_mut(&id).expect("stream");
            if let Some(w) = s.write_waker.take() {
                w.wake();
            }
        }
        self.detect_losses(now);
        self.activate(id);
        self.reap(id);
    }

    fn mark_lost(&mut self, pn: u64) {
        let Some(p) = self.outstanding.remove(&pn) else { return };
        self.inflight -= p.size;
        if let Some(s) = self.streams.get_mut(&p.stream)
            && p.seq >= s.base
            && let Some(c) = s.chunks.get_mut((p.seq - s.base) as usize)
            && c.state == ChunkState::Flight(pn)
        {
            c.state = ChunkState::Waiting;
            self.lost.push_back((p.stream, p.seq));
        }
    }

    /// 比它晚发的已经到了、自己又等够了时间的，算丢。
    fn detect_losses(&mut self, now: Instant) {
        self.loss_due = None;
        let Some(largest) = self.largest_acked else { return };
        let delay = self.rate.loss_delay();
        let mut lost = Vec::new();
        for (&pn, p) in self.outstanding.range(..largest) {
            let due = p.mark.sent_at + delay;
            if due > now {
                self.loss_due = Some(due);
                break;
            }
            lost.push(pn);
        }
        for pn in lost {
            self.rate.on_lost(self.outstanding[&pn].size);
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
        let size = pkt.len();
        let pn = self.next_pn;
        self.next_pn += 1;
        c.state = ChunkState::Flight(pn);
        c.tries += 1;
        let fresh = c.tries == 1;
        if at == s.sent {
            s.sent += 1;
        }
        if self.outstanding.is_empty() {
            // 断线判断从有东西在途时算起
            self.heard = now;
        }
        let mark = self.rate.on_send(size, self.inflight, now);
        self.inflight += size;
        self.outstanding.insert(pn, Sent { stream: id, seq, size, mark, fresh });
        self.last_send = now;
        self.sent += 1;
        self.retransmitted += !fresh as u64;
        Some(pkt)
    }

    fn take_ack(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.ack_due.is_none_or(|d| d > now) {
            return None;
        }
        while let Some(id) = self.acks.pop_front() {
            let Some(s) = self.streams.get(&id) else { continue };
            let window = self.recv_window(s);
            let s = self.streams.get_mut(&id).expect("stream");
            s.ack_count = 0;
            s.told = s.next_rx.saturating_add(window);
            let info = AckInfo { window, ranges: s.ranges.iter().take(MAX_SACKS).map(|(&a, &b)| (a, b)).collect() };
            let pkt = encode(KIND_ACK, id, s.cum_ack(), &info.encode());
            self.reap(id);
            return Some(pkt);
        }
        self.ack_due = None;
        None
    }

    fn next_data(&mut self, now: Instant) -> Option<Vec<u8>> {
        while let Some((id, seq)) = self.lost.pop_front() {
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
            if self.pto_count == 3 {
                self.rate.on_outage();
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
        (!self.outstanding.is_empty()).then(|| self.last_send + (self.rate.pto() * (1 << self.pto_count.min(5))).min(Duration::from_secs(3)))
    }

    fn next(&mut self, now: Instant) -> Next {
        if self.dead || (!self.outstanding.is_empty() && now.saturating_duration_since(self.heard) > DEAD_AFTER) {
            return Next::Closed;
        }
        self.on_timers(now);
        if let Some(p) = self.take_ack(now) {
            return Next::Send(p);
        }
        if let Some(p) = self.ctrl.pop_front() {
            return Next::Send(p);
        }
        let mut paced = None;
        if self.probes > 0 {
            self.probes -= 1;
            if let Some(p) = self.next_data(now) {
                return Next::Send(p);
            }
            self.probes = 0;
        }
        if self.inflight + HEADER + MAX_CHUNK <= self.rate.window() {
            if self.lost.is_empty() && self.active.is_empty() {
                self.rate.on_app_limited(self.inflight);
            } else {
                match self.rate.pace(now) {
                    Ok(()) => match self.next_data(now) {
                        Some(p) => return Next::Send(p),
                        None => self.rate.on_app_limited(self.inflight),
                    },
                    Err(wait) => paced = Some(now + wait),
                }
            }
        }
        let dead = (!self.outstanding.is_empty()).then(|| self.heard + DEAD_AFTER + Duration::from_millis(1));
        Next::Wait([self.ack_due, self.loss_due, self.pto_due(), self.persist_due, self.sweep_due, paced, dead].into_iter().flatten().min())
    }
}

/// 发送任务：按 [`State::next`] 的安排往外发，直到会话结束。
async fn send_loop<F, Fut>(shared: Arc<Shared>, mut send: F)
where
    F: FnMut(Vec<u8>, bool) -> Fut,
    Fut: Future<Output = io::Result<usize>>,
{
    loop {
        let (next, congested) = {
            let mut st = shared.lock();
            (st.next(Instant::now()), st.rate.congested())
        };
        match next {
            Next::Send(pkt) => {
                // 发送缓冲一时满之类的错误当作丢包，由重传补上
                if let Ok(extra) = send(pkt, congested).await
                    && extra > 0
                {
                    shared.lock().rate.on_extra(extra);
                }
            }
            Next::Wait(None) => shared.wake.notified().await,
            Next::Wait(Some(at)) => {
                tokio::select! {
                    _ = shared.wake.notified() => {}
                    _ = tokio::time::sleep_until(at.into()) => {}
                }
            }
            Next::Closed => break,
        }
    }
    shared.close();
}

type Accept = mpsc::Sender<(Target, TsubasaStream)>;

fn handle_incoming(shared: &Arc<Shared>, frame: MuxFrame, accept: Option<&Accept>) {
    let now = Instant::now();
    let id = frame.stream_id;
    let mut st = shared.lock();
    st.heard = now;
    match frame.kind {
        KIND_OPEN => {
            let Some(accept) = accept else { return };
            if st.streams.contains_key(&id) {
                st.ack_now(id);
            } else if let Some(&(cum, reset)) = st.closed.get(&id) {
                let pkt = if reset { encode(KIND_RST, id, 0, &[]) } else { encode(KIND_ACK, id, cum, &[]) };
                st.control(pkt);
            } else if let Ok(target) = parse_socks_target(&mut &frame.payload[..]) {
                match accept.try_reserve() {
                    Ok(slot) if st.streams.len() < MAX_STREAMS => {
                        st.streams.insert(id, StreamState::new());
                        st.ack_now(id);
                        slot.send((target, TsubasaStream { id, shared: shared.clone() }));
                    }
                    _ => {
                        st.remember_closed(id, 1, true);
                        st.control(encode(KIND_RST, id, 0, &[]));
                    }
                }
            }
        }
        KIND_DATA => st.on_data(id, frame.seq, frame.payload, false),
        KIND_FIN => st.on_data(id, frame.seq, Bytes::new(), true),
        KIND_ACK => st.on_ack(id, frame.seq, AckInfo::decode(&frame.payload), now),
        KIND_RST => {
            st.discard_tx(id);
            if let Some(s) = st.streams.get_mut(&id) {
                s.failed.get_or_insert(io::ErrorKind::ConnectionReset);
                s.wake_all();
            }
            st.reap(id);
        }
        _ => return,
    }
    drop(st);
    shared.wake.notify_one();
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

/// 一个会话上的多路复用器。最后一个副本丢弃时会话结束，还开着的流随之出错。
#[derive(Clone)]
pub struct TsubasaMux {
    shared: Arc<Shared>,
    next_stream_id: Arc<AtomicU32>,
    _guard: Arc<MuxGuard>,
}

impl TsubasaMux {
    /// 基于已建连的 [`TsubasaClient`] 创建客户端多路复用器。
    pub fn from_client(client: Arc<TsubasaClient>) -> Self {
        let shared = Shared::new();
        let tx = client.clone();
        let t1 = tokio::spawn(send_loop(shared.clone(), move |pkt, congested| {
            let tx = tx.clone();
            async move { tx.send_stream(&pkt, congested).await }
        }));
        let rx = shared.clone();
        let t2 = tokio::spawn(async move {
            client.stream_mode().await;
            loop {
                let pkt = tokio::select! {
                    p = client.recv() => p,
                    _ = rx.closed.notified() => break,
                };
                let Ok(pkt) = pkt else { break };
                if let Some(frame) = MuxFrame::decode(pkt) {
                    handle_incoming(&rx, frame, None);
                }
            }
            rx.close();
        });
        Self::build(shared, 1, vec![t1, t2])
    }

    /// 基于服务端接入的 [`TsubasaServerStream`] 创建服务端多路复用器，返回 `(mux, accepted_streams_rx)`。
    pub fn from_server(server: TsubasaServerStream) -> (Self, mpsc::Receiver<(Target, TsubasaStream)>) {
        let server = Arc::new(server);
        let (accept_tx, accept_rx) = mpsc::channel(256);
        let shared = Shared::new();
        let tx = server.clone();
        let t1 = tokio::spawn(send_loop(shared.clone(), move |pkt, congested| {
            let tx = tx.clone();
            async move { tx.send_stream(&pkt, congested).await }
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
                if let Some(frame) = MuxFrame::decode(pkt) {
                    handle_incoming(&rx, frame, Some(&accept_tx));
                }
            }
            rx.close();
        });
        (Self::build(shared, 2, vec![t1, t2]), accept_rx)
    }

    fn build(shared: Arc<Shared>, first_id: u32, tasks: Vec<tokio::task::JoinHandle<()>>) -> Self {
        let guard = Arc::new(MuxGuard { shared: shared.clone(), tasks });
        Self { shared, next_stream_id: Arc::new(AtomicU32::new(first_id)), _guard: guard }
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

    pub fn is_closed(&self) -> bool {
        self.shared.lock().dead
    }

    pub fn stats(&self) -> MuxStats {
        let st = self.shared.lock();
        MuxStats {
            streams: st.streams.len(),
            srtt: st.rate.srtt(),
            bandwidth: st.rate.bandwidth(),
            window: st.rate.window(),
            inflight: st.inflight,
            sent: st.sent,
            retransmitted: st.retransmitted,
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
