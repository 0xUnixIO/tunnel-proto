//! 条带：流层的数据丢了靠冗余补数量，不点名重传。
//!
//! 发出的包每几十个编成一条。一条里原来的包和冗余包（它们在 GF(256) 上的随机线性组合）作用相同，
//! 对端收到的总数够了就能还原全部。所以不必知道丢的是哪个：对端只报告每条收到几个，不够就补几个。
//! 重传的包和第一次一样会丢，按序读的一方总在等最倒霉的那个；补数量时任何一个到了都顶用。
//!
//! 冗余按丢包率先发在前头；没有后续数据时多发一些，免得最后一点东西丢了要多等一个来回。
//!
//! 帧（头部与 [`super::stream`] 相同，`kind u8 | u32 | u32 | payload`）：
//! - 原包：`条号 | (floor u16, last u8, index u8) | pn u32, 内层帧`
//! - 冗余：`条号 | (floor u16, 0, k u8) | pn u32, seed u32, 组合`
//! - 报告：`到达的最高 pn | base | cut u8, top u32, n × (条号 - base u16, 收到个数 u8)`
//!
//! `floor` 是条号减去发送方还在意的最早一条。报告里 `base` 之前的都齐了；`base..=top` 里没列出的也齐了；
//! `cut` 表示列不下，`top` 之后的情况没说。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;

use super::fec::{adaptive_repairs, gf_inv, gf_mul, gf_mul_add_slice};
use super::stream::{HEADER, encode};

pub const KIND_PIECE: u8 = 0x07;
pub const KIND_REPAIR: u8 = 0x08;
pub const KIND_HAVE: u8 = 0x09;

/// 一条最多这么多个原包。
const SIZE: usize = 64;
/// 后面还有数据时，允许这么多条要再补一次：补得少，省带宽。
const BULK_SHORT: f64 = 0.2;
/// 没有后续数据时允许的。
const TAIL_SHORT: f64 = 0.001;
/// 补发之后仍不够的。
const TOPUP_SHORT: f64 = 0.02;
/// 停笔这么久就把当前这条封上。线路紧时多等等：小条带至少也要带一个冗余，断断续续地发会平白多占不少。
const CLOSE_AFTER: Duration = Duration::from_millis(3);
const CLOSE_AFTER_BUSY: Duration = Duration::from_millis(25);
/// 一份报告最多列这么多条，正好一个包。
const MAX_LISTED: usize = 330;
/// 收的一方最多同时留着这么多没齐的条。
const MAX_OPEN: u32 = 4096;
const REPORT_EVERY: u32 = 8;
const REPORT_DELAY: Duration = Duration::from_millis(5);
const MAX_LATE: Duration = Duration::from_millis(100);

/// `a` 是否在 `b` 之后（编号会回绕）。
fn after(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) as i32 > 0
}

// ---- 发送 ----

#[derive(Default)]
struct TxStripe {
    pieces: Vec<Vec<u8>>,
    closed: bool,
    /// 里面各个流的数据块 `(流, 序号)`，必须送到。一个都没有（全是数据报）的不补发。
    chunks: Vec<(u32, u32)>,
    /// 还没有结果的各个包。
    flight: VecDeque<u32>,
    /// 对端说收到了几个。
    have: usize,
    /// 还要发几个冗余。
    owed: usize,
}

#[derive(Default)]
pub struct StripeTx {
    /// 第一条的条号是 `floor`；最后一条可能还没封上。
    stripes: VecDeque<TxStripe>,
    floor: u32,
    /// 有 `owed` 的条。
    owing: BTreeSet<u32>,
    next_pn: u32,
    seen_pn: u32,
    next_seed: u32,
    last_push: Option<Instant>,
    /// 确定送到了的数据块，等流层来取。
    pub delivered: Vec<(u32, u32)>,
    /// 线路的丢包率。
    pub loss: f64,
    pub repairs: u64,
}

impl StripeTx {
    pub fn is_empty(&self) -> bool {
        self.stripes.is_empty()
    }

    pub fn owes(&self) -> bool {
        !self.owing.is_empty()
    }

    fn pn(&mut self) -> u32 {
        self.next_pn = self.next_pn.wrapping_add(1);
        self.next_pn
    }

    fn slot(&self, i: usize, flags: u8, low: u8) -> u32 {
        (i.min(0xffff) as u32) << 16 | (flags as u32) << 8 | low as u32
    }

    /// 发一个原包。`chunk` 是它装的数据块，数据报没有。
    pub fn push(&mut self, inner: Vec<u8>, chunk: Option<(u32, u32)>, now: Instant) -> Vec<u8> {
        if self.stripes.back().is_none_or(|s| s.closed) {
            self.stripes.push_back(TxStripe::default());
        }
        let pn = self.pn();
        let at = self.stripes.len() - 1;
        let s = &mut self.stripes[at];
        s.chunks.extend(chunk);
        s.flight.push_back(pn);
        let index = s.pieces.len();
        let last = index + 1 == SIZE;
        let mut body = Vec::with_capacity(4 + inner.len());
        body.extend_from_slice(&pn.to_be_bytes());
        body.extend_from_slice(&inner);
        s.pieces.push(inner);
        self.last_push = Some(now);
        let pkt = encode(KIND_PIECE, self.floor.wrapping_add(at as u32), self.slot(at, last as u8, index as u8), &body);
        if last {
            self.close(BULK_SHORT);
        }
        pkt
    }

    /// 没有后续数据时，当前这条何时封上。
    pub fn close_due(&self, room: bool) -> Option<Instant> {
        self.stripes.back().filter(|s| !s.closed).and(self.last_push).map(|t| t + if room { CLOSE_AFTER } else { CLOSE_AFTER_BUSY })
    }

    /// 没有后续数据了，封上当前这条。`room` 表示线路空着，可以多补一些。
    pub fn close_tail(&mut self, room: bool) {
        self.close(if room { TAIL_SHORT } else { BULK_SHORT });
    }

    fn close(&mut self, short: f64) {
        let loss = self.loss;
        let Some(s) = self.stripes.back_mut().filter(|s| !s.closed) else { return };
        s.closed = true;
        // 不是攒满封上的，对端不知道一共几个，至少发一个冗余告诉它
        let least = (s.pieces.len() < SIZE) as usize;
        self.owe(self.stripes.len() - 1, adaptive_repairs(loss, self.stripes[self.stripes.len() - 1].pieces.len(), least, short).max(least));
    }

    fn owe(&mut self, at: usize, n: usize) {
        self.stripes[at].owed = n;
        let id = self.floor.wrapping_add(at as u32);
        if n > 0 {
            self.owing.insert(id);
        } else {
            self.owing.remove(&id);
        }
    }

    /// 该发的下一个冗余包，先补最早的。
    pub fn next_repair(&mut self) -> Option<Vec<u8>> {
        let id = *self.owing.range(self.floor..).next().or_else(|| self.owing.first())?;
        let at = id.wrapping_sub(self.floor) as usize;
        let pn = self.pn();
        self.next_seed = self.next_seed.wrapping_add(1);
        let seed = self.next_seed;
        let s = &mut self.stripes[at];
        let k = s.pieces.len();
        let e = s.pieces.iter().map(Vec::len).max().unwrap_or(0) + 2;
        let mut body = vec![0; 8 + e];
        body[..4].copy_from_slice(&pn.to_be_bytes());
        body[4..8].copy_from_slice(&seed.to_be_bytes());
        for (p, c) in s.pieces.iter().zip(coeffs(seed, k)) {
            add_symbol(&mut body[8..], p, c);
        }
        s.flight.push_back(pn);
        let left = s.owed - 1;
        self.owe(at, left);
        self.repairs += 1;
        Some(encode(KIND_REPAIR, id, self.slot(at, 0, k as u8), &body))
    }

    /// 对端的报告。返回有没有新的进展。
    pub fn on_have(&mut self, pn: u32, base: u32, body: &[u8]) -> bool {
        if body.len() < 5 || after(pn, self.next_pn) || after(self.seen_pn, pn) {
            return false;
        }
        let news = pn != self.seen_pn;
        self.seen_pn = pn;
        let top = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
        let listed: BTreeMap<u32, usize> =
            body[5..].as_chunks::<3>().0.iter().map(|c| (base.wrapping_add(u16::from_be_bytes([c[0], c[1]]) as u32), c[2] as usize)).collect();
        let known = if body[0] == 0 { self.stripes.len() } else { (top.wrapping_sub(self.floor).wrapping_add(1) as usize).min(self.stripes.len()) };
        for at in 0..known {
            let id = self.floor.wrapping_add(at as u32);
            let s = &mut self.stripes[at];
            while s.flight.front().is_some_and(|&p| !after(p, pn)) {
                s.flight.pop_front();
            }
            s.have = match listed.get(&id) {
                Some(&n) => s.have.max(n),
                None if after(id, top) => s.have,
                None => usize::MAX,
            };
        }
        self.settle(known);
        news
    }

    /// 在途的全当丢了：线路断过，或换了线路。
    pub fn lose_all(&mut self) {
        self.seen_pn = self.next_pn;
        for s in &mut self.stripes {
            s.flight.clear();
        }
        self.close_tail(true);
        self.settle(self.stripes.len());
    }

    /// 探一下最早的那条还差多少。
    pub fn probe(&mut self) {
        if self.stripes.len() == 1 {
            self.close_tail(true);
        }
        if let Some(s) = self.stripes.front()
            && s.closed
        {
            let n = s.owed.max(2);
            self.owe(0, n);
        }
    }

    /// 前 `known` 条的情况清楚了：不够的补，齐了的放掉。
    fn settle(&mut self, known: usize) {
        for at in 0..known {
            let s = &self.stripes[at];
            if !s.closed || s.have == usize::MAX && s.pieces.is_empty() {
                continue;
            }
            let k = s.pieces.len();
            let expect = s.have.saturating_add(s.flight.len());
            if s.have >= k || (s.chunks.is_empty() && s.flight.is_empty() && s.owed == 0) {
                let s = &mut self.stripes[at];
                // 前面还有没齐的时，内容先放掉
                (s.have, s.pieces, s.flight) = (usize::MAX, Vec::new(), VecDeque::new());
                self.delivered.append(&mut s.chunks);
                self.owe(at, 0);
            } else if !s.chunks.is_empty() && expect + s.owed < k {
                let need = k - expect;
                self.owe(at, need + adaptive_repairs(self.loss, need, 0, TOPUP_SHORT));
            }
        }
        while self.stripes.front().is_some_and(|s| s.closed && s.have == usize::MAX) {
            self.stripes.pop_front();
            self.floor = self.floor.wrapping_add(1);
        }
    }
}

/// 冗余包 `seed` 里各原包的系数。要像真的随机：`fec` 里那个生成器在 GF(2) 上是线性的，
/// 相邻的种子彼此相关，一条里超过八个冗余就不再添新东西。
fn coeffs(seed: u32, k: usize) -> Vec<u8> {
    let word = |i: usize| {
        let mut z = ((seed as u64) << 32 | i as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)).to_le_bytes()
    };
    (0..k.div_ceil(8)).flat_map(word).take(k).collect()
}

/// `dst` 加上 `c` 乘以一个符号：长度 u16，内容，补零。
fn add_symbol(dst: &mut [u8], piece: &[u8], c: u8) {
    gf_mul_add_slice(&mut dst[..2], &(piece.len() as u16).to_be_bytes(), c);
    gf_mul_add_slice(&mut dst[2..], piece, c);
}

// ---- 接收 ----

#[derive(Default)]
struct RxStripe {
    k: Option<usize>,
    pieces: BTreeMap<u8, Bytes>,
    repairs: Vec<(u32, Bytes)>,
    whole: bool,
}

impl RxStripe {
    fn have(&self) -> usize {
        let n = self.pieces.len() + self.repairs.len();
        // 够数却解不出来（组合碰巧线性相关）：说还差一个
        self.k.map_or(n, |k| n.min(k - 1)).min(255)
    }

    /// 数量够了就还原缺的，返回还原出来的包。
    fn solve(&mut self) -> Vec<Bytes> {
        let Some(k) = self.k else { return Vec::new() };
        if self.pieces.len() + self.repairs.len() < k {
            return Vec::new();
        }
        let missing: Vec<usize> = (0..k).filter(|&i| !self.pieces.contains_key(&(i as u8))).collect();
        let m = missing.len();
        let e = self.repairs.iter().map(|r| r.1.len()).max().unwrap_or(0);
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(m);
        // 每加一行就化简，相关的丢掉，凑够 m 行为止
        for (seed, coded) in &self.repairs {
            if rows.len() == m {
                break;
            }
            let all = coeffs(*seed, k);
            let mut a: Vec<u8> = missing.iter().map(|&i| all[i]).collect();
            // 先只看系数，有用的才去算内容
            let mut steps = Vec::with_capacity(rows.len());
            for (i, (ra, _)) in rows.iter().enumerate() {
                let lead = ra.iter().position(|&x| x != 0).expect("pivot");
                let f = a[lead];
                steps.push((i, f));
                for (x, &y) in a.iter_mut().zip(ra) {
                    *x ^= gf_mul(f, y);
                }
            }
            let Some(lead) = a.iter().position(|&x| x != 0) else { continue };
            let mut b = vec![0; e];
            b[..coded.len()].copy_from_slice(coded);
            for (&i, p) in &self.pieces {
                if p.len() + 2 > e {
                    return Vec::new();
                }
                add_symbol(&mut b, p, all[i as usize]);
            }
            for (i, f) in steps {
                gf_mul_add_slice(&mut b, &rows[i].1, f);
            }
            let inv = gf_inv(a[lead]);
            for x in a.iter_mut().chain(b.iter_mut()) {
                *x = gf_mul(*x, inv);
            }
            rows.push((a, b));
        }
        if rows.len() < m {
            return Vec::new();
        }
        self.whole = true;
        // 回代：从后往前消掉各行里别人的主元
        for i in (0..m).rev() {
            let (head, tail) = rows.split_at_mut(i);
            let (a, b) = &tail[0];
            let lead = a.iter().position(|&x| x != 0).expect("pivot");
            for (ra, rb) in head {
                let f = ra[lead];
                if f != 0 {
                    for (x, &y) in ra.iter_mut().zip(a) {
                        *x ^= gf_mul(f, y);
                    }
                    gf_mul_add_slice(rb, b, f);
                }
            }
        }
        let mut out: Vec<(usize, Bytes)> = Vec::with_capacity(m);
        for (a, b) in rows {
            let col = a.iter().position(|&x| x != 0).expect("pivot");
            let len = u16::from_be_bytes([b[0], b[1]]) as usize;
            if 2 + len <= b.len() {
                out.push((missing[col], Bytes::from(b).slice(2..2 + len)));
            }
        }
        out.sort_unstable_by_key(|x| x.0);
        out.into_iter().map(|x| x.1).collect()
    }
}

#[derive(Default)]
pub struct StripeRx {
    base: u32,
    /// 从 `base` 起的各条。
    stripes: VecDeque<RxStripe>,
    highest: u32,
    /// 最高编号随时间的变化，用来等一等乱序的包。
    marks: VecDeque<(Instant, u32)>,
    /// 乱序的包最近晚到多久。
    late: Duration,
    unreported: u32,
    pub due: Option<Instant>,
}

impl StripeRx {
    /// 收到一个原包或冗余包，返回可以处理的内层帧。
    pub fn on_packet(&mut self, kind: u8, id: u32, slot: u32, body: Bytes, now: Instant) -> Vec<Bytes> {
        let head = if kind == KIND_PIECE { 4 } else { 8 };
        if body.len() < head + if kind == KIND_PIECE { HEADER } else { 2 } {
            return Vec::new();
        }
        self.arrived(u32::from_be_bytes([body[0], body[1], body[2], body[3]]), now);
        let floor = id.wrapping_sub(slot >> 16);
        while after(floor, self.base) && !self.stripes.is_empty() {
            self.stripes.pop_front();
            self.base = self.base.wrapping_add(1);
        }
        if after(floor, self.base) {
            self.base = floor;
        }
        let at = id.wrapping_sub(self.base);
        if at >= MAX_OPEN {
            // 早就齐了的，或离谱的编号
            return Vec::new();
        }
        while self.stripes.len() <= at as usize {
            self.stripes.push_back(RxStripe::default());
        }
        let s = &mut self.stripes[at as usize];
        if s.whole {
            return Vec::new();
        }
        let low = slot as u8;
        let mut out = Vec::new();
        if kind == KIND_PIECE {
            if (slot >> 8) as u8 & 1 != 0 {
                s.k = Some(low as usize + 1);
            }
            if s.k.is_some_and(|k| low as usize >= k) || s.pieces.contains_key(&low) {
                return out;
            }
            let inner = body.slice(4..);
            s.pieces.insert(low, inner.clone());
            out.push(inner);
        } else {
            let seed = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            let k = low as usize;
            if k == 0 || s.pieces.keys().next_back().is_some_and(|&i| i as usize >= k) || s.repairs.iter().any(|r| r.0 == seed) {
                return out;
            }
            s.k = Some(k);
            s.repairs.push((seed, body.slice(8..)));
        }
        out.extend(s.solve());
        if s.whole {
            s.pieces = BTreeMap::new();
            s.repairs = Vec::new();
        }
        while self.stripes.front().is_some_and(|s| s.whole) {
            self.stripes.pop_front();
            self.base = self.base.wrapping_add(1);
        }
        out
    }

    fn arrived(&mut self, pn: u32, now: Instant) {
        self.unreported += 1;
        let due = if self.unreported >= REPORT_EVERY { now } else { now + REPORT_DELAY };
        self.due = Some(self.due.map_or(due, |d| d.min(due)));
        if after(pn, self.highest) {
            self.highest = pn;
            match self.marks.back_mut() {
                Some(m) if m.0 == now => m.1 = pn,
                _ => self.marks.push_back((now, pn)),
            }
        } else if let Some(m) = self.marks.iter().find(|m| after(m.1, pn)) {
            self.late = self.late.max((now - m.0).min(MAX_LATE));
        }
        while self.marks.len() > 1 && now - self.marks[1].0 > MAX_LATE {
            self.marks.pop_front();
        }
    }

    /// 到点了就给出要发的报告。
    pub fn report(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.due.is_none_or(|d| d > now) {
            return None;
        }
        self.unreported = 0;
        // 刚到的包前面若有缺口，缺的可能只是晚到，等过平常晚的那段时间再说
        let ripe = self.marks.iter().rev().find(|m| now - m.0 >= self.late).map(|m| m.1);
        self.due = match self.marks.back() {
            Some(m) if now - m.0 < self.late => Some(m.0 + self.late),
            _ => None,
        };
        self.late = self.late.mul_f64(0.99);
        let pn = ripe?;
        let top = self.base.wrapping_add(self.stripes.len() as u32).wrapping_sub(1);
        let open: Vec<(usize, usize)> = self.stripes.iter().enumerate().filter(|(_, s)| !s.whole).map(|(i, s)| (i, s.have())).collect();
        let cut = open.len() > MAX_LISTED;
        let mut body = Vec::with_capacity(5 + 3 * open.len().min(MAX_LISTED));
        body.push(cut as u8);
        let top = if cut { self.base.wrapping_add(open[MAX_LISTED - 1].0 as u32) } else { top };
        body.extend_from_slice(&top.to_be_bytes());
        for (i, n) in open.into_iter().take(MAX_LISTED) {
            body.extend_from_slice(&(i as u16).to_be_bytes());
            body.push(n as u8);
        }
        Some(encode(KIND_HAVE, pn, self.base, &body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngExt;

    fn split(p: &[u8]) -> (u8, u32, u32, Bytes) {
        let n = |i: usize| u32::from_be_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]);
        (p[0], n(1), n(5), Bytes::copy_from_slice(&p[HEADER..]))
    }

    /// 随机丢包、乱序，直到全部收齐：内容要对，每个包只交付一次，两头都不留东西。
    #[test]
    fn everything_arrives_once_despite_loss() {
        for loss in [0.0, 0.05, 0.3, 0.6] {
            let (mut tx, mut rx) = (StripeTx { loss, ..Default::default() }, StripeRx::default());
            let mut rng = rand::rng();
            let mut now = Instant::now();
            let sent: Vec<Vec<u8>> = (0..1000u32).map(|i| encode(2, 9, i, &vec![i as u8; rng.random_range(0..1100)])).collect();
            let mut todo = sent.iter();
            let mut got: Vec<Bytes> = Vec::new();
            for round in 0.. {
                assert!(round < 100_000, "丢 {loss}：收到 {}，还欠 {}", got.len(), tx.stripes.len());
                now += Duration::from_millis(1);
                let mut wire = Vec::new();
                for _ in 0..10 {
                    if let Some(p) = tx.next_repair() {
                        wire.push(p);
                    } else if let Some(p) = todo.next() {
                        wire.push(tx.push(p.clone(), Some((9, 0)), now));
                    } else if tx.close_due(true).is_some_and(|d| d <= now) {
                        tx.close_tail(true);
                    }
                }
                if wire.is_empty() && todo.len() == 0 && !tx.is_empty() && round % 50 == 0 {
                    tx.probe();
                }
                if wire.len() > 2 {
                    wire.swap(0, 1);
                }
                for p in wire.iter().filter(|_| !rng.random_bool(loss)) {
                    let (kind, id, slot, body) = split(p);
                    got.extend(rx.on_packet(kind, id, slot, body, now));
                }
                if let Some(r) = rx.report(now)
                    && !rng.random_bool(loss)
                {
                    let (_, pn, base, body) = split(&r);
                    tx.on_have(pn, base, &body);
                }
                if todo.len() == 0 && tx.is_empty() {
                    break;
                }
            }
            got.sort_unstable_by_key(|p| p[5..9].to_vec());
            assert_eq!(got.len(), sent.len(), "丢 {loss}");
            assert!(got.iter().zip(&sent).all(|(a, b)| a[..] == b[..]), "丢 {loss}：内容不对");
            assert!(tx.owing.is_empty());
            assert_eq!(tx.delivered.len(), sent.len());
        }
    }

    /// 收到任意 `k` 个就该能还原：原包只到一半，其余全靠冗余。
    #[test]
    fn as_many_as_there_were_is_enough() {
        let mut short = 0;
        for _ in 0..300 {
            let (mut tx, mut rx, now) = (StripeTx::default(), StripeRx::default(), Instant::now());
            let sent: Vec<Vec<u8>> = (0..SIZE as u32).map(|i| encode(2, 9, i, &[i as u8; 20])).collect();
            let pieces: Vec<Vec<u8>> = sent.iter().map(|p| tx.push(p.clone(), Some((9, 0)), now)).collect();
            tx.owe(0, SIZE / 2);
            let repairs: Vec<Vec<u8>> = std::iter::from_fn(|| tx.next_repair()).collect();
            let mut got = 0;
            for p in pieces.iter().step_by(2).chain(&repairs) {
                let (kind, id, slot, body) = split(p);
                got += rx.on_packet(kind, id, slot, body, now).len();
            }
            short += (got < SIZE) as u32;
        }
        assert!(short <= 8, "300 次里 {short} 次还原不出来");
    }

    #[test]
    fn stripes_of_datagrams_are_let_go() {
        let (mut tx, now) = (StripeTx { loss: 0.1, ..Default::default() }, Instant::now());
        tx.push(encode(6, 1, 0, b"voice"), None, now);
        tx.close_tail(true);
        while tx.next_repair().is_some() {}
        // 全丢了，对端什么也没收到
        tx.lose_all();
        assert!(tx.is_empty());
    }
}
