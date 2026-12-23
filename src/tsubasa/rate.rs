//! 一条路径的账和发送速率控制。
//!
//! 路径上发出的每个包都记在同一本账里：数据、冗余、重传、确认，按线上字节算。对端的 `ACK` 报告说明
//! 收到的最高序号、那时它自己的时钟、以及一共收到多少包和字节；报告是累计的，丢几份不影响结果。
//! 由此得到往返时延、去程排队（到达时刻减发出时刻，不含回程）、交付速率（按对端的时钟）和丢包率。
//!
//! 速率按 BBR（Cardwell 等，2016）的思路定：线路看作一个瓶颈速率加一段最短时延，按测到的交付速率发。
//! - 丢包本身不当成拥塞。随机丢 `p` 的线路上多发到 `1/(1-p)` 倍，否则每轮送达的都比估计少，估计会一轮轮往下掉。
//! - 发得越多丢得越多的，是限速器：比较低于、等于、高于估计速率时各丢多少，多发的送不到就退到实际送达的速率。
//! - 起步每轮翻倍，看到去程排队就放慢、停下（思路同 RFC 9406 的 HyStart++）；只因随机丢包而停的，补偿之后重新起步。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

const PACKET: f64 = 1200.0;
/// 首个窗口：还没测到线路时最多在途这么多字节。
const INITIAL_WINDOW: f64 = 32.0 * PACKET;
const MIN_WINDOW: f64 = 8.0 * PACKET;
const MAX_WINDOW: f64 = 16.0 * 1048576.0;
/// 每轮翻倍所需的增益 2/ln2。
const STARTUP_GAIN: f64 = 2.885;
/// 看到排队后，起步只按四分之一的增幅继续。
const SLOW_START_GAIN: f64 = 1.0 + (STARTUP_GAIN - 1.0) / 4.0;
/// 带宽取最近这么多轮的最大值。
const BW_ROUNDS: u64 = 10;
/// 最短时延这么久没得到印证，就短暂减少在途量重测一次。
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
const CYCLE: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
/// 没测到时延前的假设值。
const DEFAULT_RTT: Duration = Duration::from_millis(250);
/// 定时器最多按迟到这么久来补（Windows 上常见 15.6 ms）。
const MAX_TIMER_LAG: Duration = Duration::from_millis(20);
/// 下结论至少要这么多个包。
const ENOUGH: f64 = 30.0;
/// 限速器的天花板每次试着抬高的起始比例。
const RAISE: f64 = 1.0 / 32.0;

/// 路径的账，会话（记发送、收报告）和流层（决定何时发）共用。
pub(super) struct Path {
    account: Mutex<Account>,
    /// 收到了新报告，可能又能发了。
    pub heard: Notify,
}

impl Path {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { account: Mutex::new(Account::new(Instant::now())), heard: Notify::new() })
    }

    /// 换了一条路径：另起一本账，从那条路径已经发出和报告过的数接着记。
    pub fn restart(&self, sent: u64, packets: u64, bytes: u64) {
        let mut a = Account::new(Instant::now());
        a.settled = sent;
        a.limited_until = sent + 1;
        a.packets = packets;
        a.delivered = bytes;
        a.round_end = bytes;
        a.round_start.0 = bytes;
        let mut now = self.lock();
        a.moves = now.moves + 1;
        *now = a;
        drop(now);
        self.heard.notify_one();
    }

    pub fn lock(&self) -> MutexGuard<'_, Account> {
        self.account.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 对端报告的内容。
#[derive(Clone, Copy)]
pub(super) struct Report {
    /// 收到的最高的包，是这条路径上发出的第几个（从 0 起）。
    pub highest: u64,
    pub packets: u64,
    pub bytes: u64,
    /// 那个包到达时对端的时钟，微秒。
    pub at: u64,
    /// 从那时到发出报告隔了多久。
    pub held: Duration,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Startup,
    Drain,
    Steady,
    ProbeRtt(Instant),
}

/// 包是在什么速率下发的，据此分开统计丢包。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pace {
    /// 低于估计的速率，或没有数据填满线路：丢的是线路自己丢的。
    Below,
    At,
    Above,
    Startup,
}

/// 一个发出的包。
struct Sent {
    at: Instant,
    /// 到它为止一共发了多少字节。
    total: u64,
    // 发出那一刻的交付情况
    delivered: u64,
    delivered_at: i64,
    first_sent: Instant,
    limited: bool,
    pace: Pace,
    cycle: u32,
}

/// 发出和丢掉的包数。
#[derive(Clone, Copy, Default)]
struct Fate {
    sent: f64,
    lost: f64,
}

impl Fate {
    fn add(&mut self, sent: f64, lost: f64) {
        self.sent += sent;
        self.lost = (self.lost + lost).clamp(0.0, self.sent);
    }

    /// 同 [`Self::add`]，但旧的逐渐淡出，约以最近一千个包为准。
    fn blend(&mut self, sent: f64, lost: f64) {
        if self.sent > 1000.0 {
            self.sent *= 0.5;
            self.lost *= 0.5;
        }
        self.add(sent, lost);
    }

    fn share(&self) -> f64 {
        if self.sent > 0.0 { self.lost / self.sent } else { 0.0 }
    }

    /// 比 `base` 丢得多，且不像是碰巧（两倍标准差，外加两个百分点）。成串丢包时波动更大，按平均连丢三个放宽。
    fn worse_than(&self, base: &Fate) -> bool {
        let p = (self.lost + base.lost) / (self.sent + base.sent).max(1.0);
        let noise = (3.0 * p * (1.0 - p) * (1.0 / self.sent.max(1.0) + 1.0 / base.sent.max(1.0))).sqrt();
        self.share() > base.share() + 2.0 * noise + 0.02
    }
}

/// 一个增益周期里，三种速率各自的结果。
#[derive(Clone, Copy, Default)]
struct Cycle {
    id: u32,
    below: Fate,
    at: Fate,
    above: Fate,
}

pub(super) struct Account {
    epoch: Instant,
    /// 换过几次路径。变了说明之前在途的都不必等了。
    pub moves: u32,
    // 发送
    sent: VecDeque<Sent>,
    /// `sent[0]` 是第几个包。
    settled: u64,
    total: u64,
    /// 到哪个字节为止已经有了结果（送达或丢失），其余算在途。
    settled_total: u64,
    /// 第几个包之前的已经因为太久没有结果而不算在途了。
    expired: u64,
    /// 发到第几个包之前，发送方没有足够的数据填满线路。
    limited_until: u64,
    // 对端的累计数
    packets: u64,
    delivered: u64,
    delivered_at: i64,
    first_sent: Instant,
    // 时延
    srtt: Option<Duration>,
    rttvar: Duration,
    min_rtt: Option<Duration>,
    min_out: i64,
    min_at: Instant,
    retest: Option<(Duration, i64)>,
    queue: Duration,
    report_at: Option<Instant>,
    report_gap: Duration,
    // 轮次
    round: u64,
    round_end: u64,
    round_queue: Duration,
    round_fate: Fate,
    round_start: (u64, i64),
    round_limited: bool,
    // 带宽
    bw: VecDeque<(u64, f64)>,
    mode: Mode,
    mode_at: Instant,
    filled: bool,
    full_bw: f64,
    flat_rounds: u32,
    queue_reports: u32,
    /// 起步最后两轮的丢包，等测出线路自己的丢包后判断是不是停早了。
    top: Option<Fate>,
    last_round_fate: Fate,
    step: usize,
    step_at: Instant,
    cycle: Cycle,
    prev_cycle: Cycle,
    below: Fate,
    at: Fate,
    /// 最近约五百个包，不论以什么速率发的。
    recent: Fate,
    /// 限速器放行的速率，以及下次抬高的比例、等几个周期再试。
    knee: Option<f64>,
    raise: f64,
    raised: bool,
    patience: u32,
    wait: u32,
    // 节奏
    credit: f64,
    credit_at: Instant,
    /// 上次说好要等到的时刻，据此知道定时器迟到了多久。
    wake_at: Option<Instant>,
}

impl Account {
    pub fn new(now: Instant) -> Self {
        Self {
            epoch: now,
            moves: 0,
            sent: VecDeque::new(),
            settled: 0,
            total: 0,
            settled_total: 0,
            expired: 0,
            limited_until: 1,
            packets: 0,
            delivered: 0,
            delivered_at: 0,
            first_sent: now,
            srtt: None,
            rttvar: Duration::ZERO,
            min_rtt: None,
            min_out: i64::MAX,
            min_at: now,
            retest: None,
            queue: Duration::ZERO,
            report_at: None,
            report_gap: Duration::from_millis(15),
            round: 0,
            round_end: 0,
            round_queue: Duration::MAX,
            round_fate: Fate::default(),
            round_start: (0, 0),
            round_limited: false,
            bw: VecDeque::new(),
            mode: Mode::Startup,
            mode_at: now,
            filled: false,
            full_bw: 0.0,
            flat_rounds: 0,
            queue_reports: 0,
            top: None,
            last_round_fate: Fate::default(),
            step: 2,
            step_at: now,
            cycle: Cycle::default(),
            prev_cycle: Cycle::default(),
            below: Fate::default(),
            at: Fate::default(),
            recent: Fate::default(),
            knee: None,
            raise: RAISE,
            raised: false,
            patience: 1,
            wait: 0,
            credit: INITIAL_WINDOW,
            credit_at: now,
            wake_at: None,
        }
    }

    // ---- 时延 ----

    pub fn srtt(&self) -> Duration {
        self.srtt.unwrap_or(DEFAULT_RTT)
    }

    /// 配冗余用的丢包率。发得太快挤掉的不算：为它加冗余只会更挤。
    pub fn loss(&self) -> f64 {
        let recent = if self.recent.sent < 32.0 { 0.0 } else { self.recent.share() };
        self.quality().map_or(recent, |(line, ..)| recent.min(line * 1.5 + 0.01))
    }

    /// 线路大半空着，多发一点不占谁的地方。
    pub fn has_room(&self) -> bool {
        self.bw.is_empty() || (self.inflight() as f64) < 0.4 * self.bandwidth() * self.min_rtt().as_secs_f64() || self.inflight() < MIN_WINDOW as usize
    }

    /// 线路自己的丢包率（不算发得太快挤掉的）、依据多少个包，和不排队时的往返。还没测出来就是 `None`。
    pub fn quality(&self) -> Option<(f64, f64, Duration)> {
        (self.below.sent >= 50.0).then(|| (self.below.share(), self.below.sent, self.min_rtt()))
    }

    fn min_rtt(&self) -> Duration {
        self.min_rtt.unwrap_or(DEFAULT_RTT)
    }

    /// 尾部丢包的探测超时（RFC 9002 的 PTO，外加隧道内 FEC 与对端攒确认的等待时间）。
    pub fn pto(&self) -> Duration {
        match self.srtt {
            Some(s) => s + (self.rttvar * 4).max(Duration::from_millis(1)) + Duration::from_millis(60),
            None => DEFAULT_RTT * 2,
        }
    }

    /// 比它晚发的包已被确认、自己又超过这么久没确认，就算丢了。留出 FEC 恢复与重排的时间。
    pub fn loss_delay(&self) -> Duration {
        self.srtt().mul_f64(1.125) + Duration::from_millis(25)
    }

    // ---- 发送 ----

    pub fn inflight(&self) -> usize {
        (self.total - self.settled_total) as usize
    }

    /// 发出太久还没有结果的不再算在途。报告只说到收到的最高一个，最后一批全丢了就不会有报告来结清它们，
    /// 窗口会一直占着。返回还占着窗口的包里最早的一个何时到期。
    pub fn expire(&mut self, now: Instant) -> Option<Instant> {
        let limit = self.pto() * 2;
        self.expired = self.expired.max(self.settled);
        while self.settled_total < self.total {
            let s = self.sent.get((self.expired - self.settled) as usize)?;
            if s.at + limit > now {
                return Some(s.at + limit);
            }
            self.settled_total = self.settled_total.max(s.total);
            self.expired += 1;
        }
        None
    }

    fn micros(&self, at: Instant) -> i64 {
        at.saturating_duration_since(self.epoch).as_micros() as i64
    }

    /// 记下发出的一个包，每个包都要记，顺序与它在路径上的编号一致。
    /// `filler` 表示它不是因为有数据要发才发的（确认、保活等）：不占窗口，也不拿来量速率。
    pub fn on_send(&mut self, size: usize, filler: bool, now: Instant) {
        if self.inflight() == 0 {
            // 空闲后重新开始计时，空闲的时间不算进速率
            self.first_sent = now;
            if self.min_out != i64::MAX {
                self.delivered_at = self.micros(now) + self.min_out;
            }
        }
        if !filler {
            self.total += size as u64;
            self.credit -= size as f64;
        }
        let limited = filler || self.limited_until > self.settled;
        let pace = match self.mode {
            Mode::Startup => Pace::Startup,
            _ if limited => Pace::Below,
            Mode::Steady if self.gain() > 1.0 => Pace::Above,
            Mode::Steady if self.gain() == 1.0 => Pace::At,
            _ => Pace::Below,
        };
        self.sent.push_back(Sent {
            at: now,
            total: self.total,
            delivered: self.delivered,
            delivered_at: self.delivered_at,
            first_sent: self.first_sent,
            limited,
            pace,
            cycle: self.cycle.id,
        });
        // 对端很久没有报告：最早的当作丢了，账本不无限增长
        if self.sent.len() > 1 << 16 {
            self.settled_total = self.settled_total.max(self.sent.pop_front().expect("sent").total);
            self.settled += 1;
        }
    }

    /// 窗口还有空，但没有数据可发。
    pub fn on_app_limited(&mut self) {
        self.limited_until = self.settled + self.sent.len() as u64 + 1;
    }

    /// 估计的交付速率，线上字节每秒。
    pub fn bandwidth(&self) -> f64 {
        self.bw.iter().map(|x| x.1).fold(0.0, f64::max)
    }

    /// 为了让估计的速率送达，要多发多少倍。
    fn makeup(&self) -> f64 {
        if self.below.sent < ENOUGH || self.knee.is_some() || (self.at.sent >= ENOUGH && self.at.worse_than(&self.below)) {
            return 1.0;
        }
        let (sent, lost) = (self.below.sent + self.at.sent, self.below.lost + self.at.lost);
        1.0 / (1.0 - (lost / sent).min(0.8))
    }

    fn bdp(&self, gain: f64) -> f64 {
        // 对端攒几个包才报告一次，窗口要盖住这段间隔
        self.bandwidth() * self.makeup() * (self.min_rtt().as_secs_f64() * gain + self.report_gap.as_secs_f64())
    }

    pub fn window(&self) -> usize {
        let w = match self.mode {
            Mode::Startup => self.bdp(STARTUP_GAIN).max(INITIAL_WINDOW),
            Mode::ProbeRtt(_) => self.bdp(0.5),
            _ => self.bdp(2.0),
        };
        w.clamp(MIN_WINDOW, MAX_WINDOW) as usize
    }

    fn gain(&self) -> f64 {
        match self.mode {
            Mode::Startup if self.queue_reports >= 4 => SLOW_START_GAIN,
            Mode::Startup => STARTUP_GAIN,
            Mode::Drain => 1.0 / STARTUP_GAIN,
            // 限速器面前多发的只会被丢掉，隔几个周期才试一次
            Mode::Steady if self.knee.is_some() && self.step < 2 && !self.cycle.id.is_multiple_of(4) => 1.0,
            Mode::Steady => CYCLE[self.step],
            Mode::ProbeRtt(_) => 1.0,
        }
    }

    fn pacing_rate(&self) -> f64 {
        let first = INITIAL_WINDOW / self.srtt().as_secs_f64().max(0.001);
        let rate = self.bandwidth() * self.gain() * self.makeup();
        // 没见到线路跑满之前，头几个小包测出的速率不作数
        if self.filled { rate.max(MIN_WINDOW / self.srtt().as_secs_f64().max(0.001)) } else { rate.max(first * STARTUP_GAIN) }
    }

    /// 按节奏现在能不能发；不能时返回要等多久。
    pub fn pace(&mut self, now: Instant) -> Result<(), Duration> {
        let rate = self.pacing_rate();
        // 每次醒来放行几毫秒的量；定时器醒晚了，晚的那段也补上，否则精度粗的系统上发不满
        let lag = self.wake_at.take().map_or(Duration::ZERO, |at| now.saturating_duration_since(at)).min(MAX_TIMER_LAG);
        let burst = (rate * 0.004).max(16.0 * PACKET) + rate * lag.as_secs_f64();
        let earned = self.credit + rate * now.saturating_duration_since(self.credit_at).as_secs_f64();
        self.credit = self.credit.max(earned.min(burst));
        self.credit_at = now;
        if self.credit > 0.0 {
            return Ok(());
        }
        let wait = Duration::from_secs_f64((PACKET - self.credit) / rate).max(Duration::from_millis(1));
        self.wake_at = Some(now + wait);
        Err(wait)
    }

    // ---- 报告 ----

    pub fn on_report(&mut self, r: Report, now: Instant) {
        let arrived = r.packets.saturating_sub(self.packets);
        let bytes = r.bytes.saturating_sub(self.delivered);
        let fresh = r.highest >= self.settled && r.highest < self.settled + self.sent.len() as u64;
        if !fresh {
            // 没有更新的包；晚到的那些之前算作丢失，更正过来
            if arrived > 0 && r.highest < self.settled {
                self.packets = r.packets;
                self.delivered += bytes;
                self.below.add(0.0, -(arrived as f64));
            }
            return;
        }
        self.packets = r.packets;
        self.delivered += bytes;
        let n = (r.highest - self.settled + 1) as usize;
        let lost = (n as f64 - arrived as f64) / n as f64;
        let mut last = None;
        for s in self.sent.drain(..n) {
            self.round_fate.add(1.0, lost);
            if self.recent.sent > 512.0 {
                self.recent.sent *= 0.5;
                self.recent.lost *= 0.5;
            }
            self.recent.add(1.0, lost);
            match s.pace {
                Pace::Below => self.below.blend(1.0, lost),
                Pace::At => self.at.blend(1.0, lost),
                _ => {}
            }
            for c in [&mut self.cycle, &mut self.prev_cycle] {
                if c.id == s.cycle && !s.limited {
                    match s.pace {
                        Pace::Below => c.below.add(1.0, lost),
                        Pace::At => c.at.add(1.0, lost),
                        Pace::Above => c.above.add(1.0, lost),
                        Pace::Startup => {}
                    }
                }
            }
            last = Some(s);
        }
        let s = last.expect("sent");
        self.settled += n as u64;
        self.settled_total = self.settled_total.max(s.total);

        if let Some(at) = self.report_at.replace(now)
            && !s.limited
        {
            let gap = now.saturating_duration_since(at).clamp(Duration::from_millis(5), Duration::from_millis(120));
            self.report_gap = (self.report_gap * 7 + gap) / 8;
        }
        self.on_rtt(now.saturating_duration_since(s.at).saturating_sub(r.held), r.at as i64 - self.micros(s.at), now);

        let new_round = s.delivered >= self.round_end;
        let (began, began_at) = self.round_start;
        let round_rate = (self.delivered - began) as f64 / ((r.at as i64 - began_at) as f64 * 1e-6).max(self.min_rtt().as_secs_f64());

        // 这个包发出以来送达了多少、用了多久（发送和到达两头取慢的）
        let took = ((r.at as i64 - s.delivered_at) as f64 * 1e-6)
            .max(s.at.saturating_duration_since(s.first_sent).as_secs_f64())
            .max(self.min_rtt().as_secs_f64())
            .max(0.0002);
        let rate = ((self.delivered - s.delivered) as f64 / took).min(self.knee.unwrap_or(f64::INFINITY));
        self.delivered_at = r.at as i64;
        self.first_sent = s.at;
        if !s.limited || rate >= self.bandwidth() {
            while self.bw.back().is_some_and(|x| x.1 <= rate) {
                self.bw.pop_back();
            }
            self.bw.push_back((self.round, rate));
        }
        self.round_limited |= s.limited;

        if self.mode == Mode::Startup && !s.limited {
            self.queue_reports = if self.queue > self.queue_limit() { self.queue_reports + 1 } else { 0 };
        }
        if new_round {
            self.round += 1;
            self.round_end = self.delivered;
            self.round_start = (self.delivered, r.at as i64);
            while self.bw.len() > 1 && self.bw[0].0 + BW_ROUNDS < self.round {
                self.bw.pop_front();
            }
            if self.mode == Mode::Startup && !self.round_limited {
                self.check_full(round_rate, now);
            }
            self.last_round_fate = std::mem::take(&mut self.round_fate);
            self.round_queue = Duration::MAX;
            self.round_limited = false;
        }
        self.advance(now);
    }

    /// 去程排队超过这么久，算线路已经跑满。
    fn queue_limit(&self) -> Duration {
        (self.min_rtt() / 8).clamp(Duration::from_millis(8), Duration::from_millis(40))
    }

    fn on_rtt(&mut self, rtt: Duration, out: i64, now: Instant) {
        let rtt = rtt.max(Duration::from_micros(50));
        match self.srtt {
            None => {
                self.srtt = Some(rtt);
                self.rttvar = rtt / 2;
            }
            Some(s) => {
                self.rttvar = (self.rttvar * 3 + s.abs_diff(rtt)) / 4;
                self.srtt = Some((s * 7 + rtt) / 8);
            }
        }
        if let Mode::ProbeRtt(_) = self.mode
            && now.saturating_duration_since(self.mode_at) > self.srtt()
        {
            let (r, o) = self.retest.unwrap_or((rtt, out));
            self.retest = Some((r.min(rtt), o.min(out)));
        }
        // 去程和最短时差不多：线路还是那么长，不必清空它去重测
        let near = 2000 + (self.min_rtt().as_micros() / 50) as i64;
        if out <= self.min_out.saturating_add(near) {
            self.min_at = now;
        }
        self.min_out = self.min_out.min(out);
        self.min_rtt = Some(self.min_rtt.map_or(rtt, |m| m.min(rtt)));
        self.queue = Duration::from_micros((out - self.min_out) as u64);
        self.round_queue = self.round_queue.min(self.queue);
    }

    /// 起步的一轮结束：线路跑满了没有。
    fn check_full(&mut self, round_rate: f64, now: Instant) {
        let queued = self.round_queue != Duration::MAX && self.round_queue > self.queue_limit();
        let bw = self.bandwidth();
        if bw >= self.full_bw * 1.25 {
            self.full_bw = bw;
            self.flat_rounds = 0;
        } else {
            self.flat_rounds += 1;
        }
        if !queued && self.flat_rounds < 3 {
            return;
        }
        let mut top = self.round_fate;
        top.add(self.last_round_fate.sent, self.last_round_fate.lost);
        if !queued && top.worse_than(&self.below) {
            // 不排队却大量丢：前面测到的可能是限速器攒下的额度，以最后一轮实际送达的为准
            self.bw.clear();
            self.bw.push_back((self.round, round_rate.min(bw)));
        }
        self.top = (!queued).then_some(top);
        self.filled = true;
        self.enter(Mode::Drain, now);
    }

    fn enter(&mut self, mode: Mode, now: Instant) {
        self.mode = mode;
        self.mode_at = now;
        if mode == Mode::Steady {
            self.step = 2;
            self.step_at = now;
        }
    }

    fn advance(&mut self, now: Instant) {
        let here = now.saturating_duration_since(self.mode_at);
        match self.mode {
            Mode::Drain if self.inflight() as f64 <= self.bdp(1.0) || here > self.min_rtt() * 3 => self.enter(Mode::Steady, now),
            Mode::ProbeRtt(until) if now >= until => {
                if let Some((rtt, out)) = self.retest.take() {
                    self.min_rtt = Some(rtt);
                    self.min_out = out;
                }
                self.min_at = now;
                let to = if self.filled { Mode::Steady } else { Mode::Startup };
                self.enter(to, now);
            }
            Mode::Steady | Mode::Startup if self.filled && now.saturating_duration_since(self.min_at) > MIN_RTT_WINDOW => {
                self.retest = None;
                self.enter(Mode::ProbeRtt(now + PROBE_RTT_TIME + self.srtt()), now);
            }
            _ => {}
        }
        // 起步是因为丢包停的：线路平时就丢这么多的话，补上再起步
        if self.mode == Mode::Steady
            && self.below.sent >= ENOUGH
            && let Some(top) = self.top.take()
            && !top.worse_than(&self.below)
            && self.below.share() > 0.02
        {
            self.full_bw = 0.0;
            self.flat_rounds = 0;
            self.queue_reports = 0;
            self.enter(Mode::Startup, now);
        }
        if self.mode == Mode::Steady && now.saturating_duration_since(self.step_at) > self.min_rtt().max(Duration::from_millis(5)) {
            self.step = (self.step + 1) % CYCLE.len();
            self.step_at = now;
            if self.step == 0 {
                self.prev_cycle = self.cycle;
                self.cycle = Cycle { id: self.prev_cycle.id + 1, ..Cycle::default() };
            } else if self.step == 3 {
                // 上个周期的包这时都有结果了
                self.judge(self.prev_cycle);
            }
        }
    }

    /// 看上个周期三种速率的结果，判断线路有没有限速器。
    fn judge(&mut self, c: Cycle) {
        if c.at.sent < ENOUGH {
            return;
        }
        let base = if c.below.sent >= ENOUGH { c.below } else { self.below };
        let overdriven = c.at.worse_than(&base);
        // 多发的那四分之一，送到了多少
        let room = if c.above.sent >= ENOUGH { (1.25 * (1.0 - c.above.share()) - (1.0 - c.at.share())) / 0.25 } else { 0.0 };
        if overdriven && room < 0.5 * (1.0 - base.share()) {
            let sent = self.bandwidth() * if self.knee.is_some() { 1.0 } else { self.makeup() };
            // 送达的就是限速器放行的
            let passed = sent * (1.0 - c.at.share()) / (1.0 - base.share()).max(0.2);
            if self.raised {
                self.patience = (self.patience * 2).min(16);
            }
            self.wait = self.patience;
            self.raise = RAISE;
            self.raised = false;
            self.set_knee(passed);
        } else if let Some(k) = self.knee {
            if self.wait > 0 {
                self.wait -= 1;
            } else if self.raise >= 0.25 {
                // 一路抬高都没事：没有天花板了
                self.knee = None;
                self.raise = RAISE;
                self.raised = false;
                self.patience = 1;
            } else {
                self.set_knee(k * (1.0 + self.raise));
                self.raise *= 2.0;
                self.raised = true;
            }
        }
    }

    fn set_knee(&mut self, rate: f64) {
        self.knee = Some(rate);
        self.bw.clear();
        self.bw.push_back((self.round, rate));
        self.at = Fate::default();
    }

    /// 连续多次探测都没有回音：线路断了或变了，在途的都算丢，从头测。
    pub fn on_outage(&mut self, now: Instant) {
        self.settled_total = self.total;
        self.bw.clear();
        self.full_bw = 0.0;
        self.flat_rounds = 0;
        self.queue_reports = 0;
        self.filled = false;
        self.top = None;
        self.knee = None;
        self.below = Fate::default();
        self.at = Fate::default();
        self.enter(Mode::Startup, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 按 `rate` 发 2 秒，定时器总是拖到 `tick` 的整数倍才醒，返回实际速率与 `rate` 之比。
    fn paced(rate: f64, tick: Duration) -> f64 {
        let start = Instant::now();
        let mut a = Account::new(start);
        a.bw.push_back((0, rate));
        a.mode = Mode::Steady;
        a.filled = true;
        let (mut now, mut sent) = (start, 0);
        while now - start < Duration::from_secs(2) {
            match a.pace(now) {
                Ok(()) => {
                    a.on_send(1200, false, now);
                    sent += 1200;
                }
                Err(wait) => {
                    let ticks = ((now - start + wait).as_secs_f64() / tick.as_secs_f64() - 1e-6).ceil();
                    now = start + tick.mul_f64(ticks);
                }
            }
        }
        sent as f64 / 2.0 / rate
    }

    /// Windows 的定时器约 15.6 ms 才醒一次，不能因此发不满。
    #[test]
    fn coarse_timers_do_not_slow_sending() {
        for rate in [0.2e6, 2.5e6, 25e6] {
            for tick in [1000, 15_600] {
                let got = paced(rate, Duration::from_micros(tick));
                assert!((0.95..1.1).contains(&got), "速率 {rate}、定时器 {tick} µs：发到 {got:.2} 倍");
            }
        }
    }
}
