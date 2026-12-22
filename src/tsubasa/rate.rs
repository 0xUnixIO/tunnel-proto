//! 可靠流层的发送速率控制：按实测的交付速率和往返时延定发送窗口与节奏（BBR 的思路）。
//!
//! 隧道跑在会随机丢包的线路上，丢包不代表拥塞，所以单凭丢包不降速；
//! 丢包的同时时延明显高于最低值，说明是把线路塞满了，这时收小窗口。
//! 窗口约为两倍带宽时延积，不会像无限制发送那样把线路和对端的接收缓冲冲垮。

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// 首个窗口：还没测到线路时最多在途这么多字节。
const INITIAL_WINDOW: usize = 32 * 1200;
const MIN_WINDOW: usize = 8 * 1200;
const MAX_WINDOW: usize = 16 << 20;
/// 每轮翻倍所需的增益 2/ln2。
const STARTUP_GAIN: f64 = 2.885;
/// 带宽取最近这么多轮的最大值。
const BW_ROUNDS: u64 = 10;
/// 最短时延这么久没刷新，就短暂减少在途量重测一次。
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
const CYCLE: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
/// 没测到时延前的假设值。
const DEFAULT_RTT: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Startup,
    Drain,
    Steady,
    ProbeRtt(Instant),
}

/// 一个包发出时的快照，收到确认时据此算交付速率。
#[derive(Clone, Copy, Debug)]
pub(super) struct SendMark {
    pub sent_at: Instant,
    delivered: u64,
    delivered_at: Instant,
    first_sent: Instant,
    app_limited: bool,
}

pub(super) struct RateControl {
    mode: Mode,
    window: usize,
    // 时延
    srtt: Option<Duration>,
    rttvar: Duration,
    min_rtt: Option<Duration>,
    min_rtt_at: Instant,
    last_rtt: Duration,
    // 本轮里拥塞时丢的、交付的字节；上一轮丢得多不多
    round_lost: usize,
    round_acked: usize,
    overfull: bool,
    // 交付计数
    delivered: u64,
    delivered_at: Instant,
    first_sent: Instant,
    /// 交付量超过它之前，应用没给够数据，测到的速率偏低。
    app_limited_until: u64,
    round: u64,
    round_end: u64,
    bw: VecDeque<(u64, f64)>,
    full_bw: f64,
    full_rounds: u32,
    filled: bool,
    cycle: usize,
    cycle_at: Instant,
    // 发送节奏
    credit: f64,
    credit_at: Instant,
    /// 上次说好要等到的时刻，据此知道定时器迟到了多久。
    wake_at: Option<Instant>,
}

/// 定时器最多按迟到这么久来补（Windows 上常见 15.6 ms）。
const MAX_TIMER_LAG: Duration = Duration::from_millis(20);

impl RateControl {
    pub fn new(now: Instant) -> Self {
        Self {
            mode: Mode::Startup,
            window: INITIAL_WINDOW,
            srtt: None,
            rttvar: Duration::ZERO,
            min_rtt: None,
            min_rtt_at: now,
            last_rtt: Duration::ZERO,
            round_lost: 0,
            round_acked: 0,
            overfull: false,
            delivered: 0,
            delivered_at: now,
            first_sent: now,
            app_limited_until: 0,
            round: 0,
            round_end: 0,
            bw: VecDeque::new(),
            full_bw: 0.0,
            full_rounds: 0,
            filled: false,
            cycle: 2,
            cycle_at: now,
            credit: INITIAL_WINDOW as f64,
            credit_at: now,
            wake_at: None,
        }
    }

    pub fn srtt(&self) -> Duration {
        self.srtt.unwrap_or(DEFAULT_RTT)
    }

    /// 尾部丢包的探测超时（RFC 9002 的 PTO，外加隧道内 FEC 与重排的等待时间）。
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

    /// 线路正在排队：时延明显高于最低值。
    pub fn congested(&self) -> bool {
        self.min_rtt.is_some_and(|m| self.last_rtt > m.mul_f64(1.5) + Duration::from_millis(10))
    }

    /// 随数据一起发出的冗余包也占线路，计入发送节奏。
    pub fn on_extra(&mut self, size: usize) {
        self.credit -= size as f64;
    }

    pub fn on_lost(&mut self, size: usize) {
        if self.congested() {
            self.round_lost += size;
        }
    }

    /// 估计的交付速率，字节每秒。
    pub fn bandwidth(&self) -> f64 {
        self.bw.iter().map(|x| x.1).fold(0.0, f64::max)
    }

    fn bdp(&self, gain: f64) -> usize {
        let Some(rtt) = self.min_rtt else { return INITIAL_WINDOW };
        // 确认是攒着发的，时延很小的线路上窗口要盖住这段间隔
        (self.bandwidth() * (rtt.as_secs_f64() * gain + 0.01)) as usize
    }

    pub fn window(&self) -> usize {
        match self.mode {
            Mode::ProbeRtt(_) => (self.bdp(0.5)).clamp(MIN_WINDOW, self.window.max(MIN_WINDOW)),
            _ => self.window,
        }
    }

    fn pacing_rate(&self) -> f64 {
        let bw = self.bandwidth();
        if bw <= 0.0 {
            return INITIAL_WINDOW as f64 / self.srtt().as_secs_f64().max(0.001) * STARTUP_GAIN;
        }
        let gain = match self.mode {
            Mode::Startup => STARTUP_GAIN,
            Mode::Drain => 1.0 / STARTUP_GAIN,
            Mode::Steady => CYCLE[self.cycle],
            Mode::ProbeRtt(_) => 1.0,
        };
        (bw * gain).max(MIN_WINDOW as f64)
    }

    /// 按节奏现在能不能发；不能时返回要等多久。
    pub fn pace(&mut self, now: Instant) -> Result<(), Duration> {
        let rate = self.pacing_rate();
        // 每次醒来放行几毫秒的量；定时器醒晚了，晚的那段也补上，否则精度粗的系统上发不满
        let lag = self.wake_at.take().map_or(Duration::ZERO, |at| now.saturating_duration_since(at)).min(MAX_TIMER_LAG);
        let burst = (rate * 0.004).max(16.0 * 1200.0) + rate * lag.as_secs_f64();
        let earned = self.credit + rate * now.saturating_duration_since(self.credit_at).as_secs_f64();
        self.credit = self.credit.max(earned.min(burst));
        self.credit_at = now;
        if self.credit > 0.0 {
            return Ok(());
        }
        let wait = Duration::from_secs_f64((1200.0 - self.credit) / rate).max(Duration::from_millis(1));
        self.wake_at = Some(now + wait);
        Err(wait)
    }

    pub fn on_send(&mut self, size: usize, inflight: usize, now: Instant) -> SendMark {
        if inflight == 0 {
            // 空闲后重新开始计时，空闲的时间不算进速率
            self.first_sent = now;
            self.delivered_at = now;
        }
        self.credit -= size as f64;
        SendMark {
            sent_at: now,
            delivered: self.delivered,
            delivered_at: self.delivered_at,
            first_sent: self.first_sent,
            app_limited: self.app_limited_until > self.delivered,
        }
    }

    /// 窗口还有空，但没有数据可发。
    pub fn on_app_limited(&mut self, inflight: usize) {
        self.app_limited_until = self.delivered + inflight.max(1) as u64;
    }

    /// 处理一次确认：`size` 是新确认的字节，`newest` 是其中最晚发出的包，`fresh` 表示它只发过一次（可以量时延）。
    pub fn on_ack(&mut self, size: usize, newest: SendMark, fresh: bool, inflight: usize, now: Instant) {
        self.delivered += size as u64;
        self.delivered_at = now;
        self.first_sent = newest.sent_at;
        if fresh {
            self.on_rtt(now.saturating_duration_since(newest.sent_at), now);
        }
        let new_round = newest.delivered >= self.round_end;
        if new_round {
            self.round += 1;
            self.round_end = self.delivered;
            // 排着队还丢了 2% 以上：线路的缓冲满了，不用再往上试
            self.overfull = self.round_lost * 50 > self.round_acked;
            self.filled |= self.overfull;
            self.round_lost = 0;
            self.round_acked = 0;
        }
        self.round_acked += size;

        let send_took = newest.sent_at.saturating_duration_since(newest.first_sent);
        let ack_took = now.saturating_duration_since(newest.delivered_at);
        let took = send_took.max(ack_took).max(self.min_rtt.unwrap_or_default()).max(Duration::from_micros(200));
        let rate = (self.delivered - newest.delivered) as f64 / took.as_secs_f64();
        if !newest.app_limited || rate >= self.bandwidth() {
            while self.bw.back().is_some_and(|x| x.1 <= rate) {
                self.bw.pop_back();
            }
            self.bw.push_back((self.round, rate));
        }
        while self.bw.len() > 1 && self.bw[0].0 + BW_ROUNDS < self.round {
            self.bw.pop_front();
        }

        if new_round && !self.filled && !newest.app_limited {
            let bw = self.bandwidth();
            if bw >= self.full_bw * 1.25 {
                self.full_bw = bw;
                self.full_rounds = 0;
            } else {
                self.full_rounds += 1;
                self.filled = self.full_rounds >= 3;
            }
        }
        self.advance(inflight, now);

        let gain = if self.overfull {
            1.25
        } else if self.filled {
            2.0
        } else {
            STARTUP_GAIN
        };
        let target = self.bdp(gain).clamp(MIN_WINDOW, MAX_WINDOW);
        self.window = if self.filled { (self.window + size).min(target) } else { (self.window + size).min(target.max(self.window)).max(INITIAL_WINDOW) };
        self.window = self.window.clamp(MIN_WINDOW, MAX_WINDOW);
    }

    fn on_rtt(&mut self, rtt: Duration, now: Instant) {
        self.last_rtt = rtt;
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
        if self.min_rtt.is_none_or(|m| rtt <= m) {
            self.min_rtt = Some(rtt);
            self.min_rtt_at = now;
        } else if now.saturating_duration_since(self.min_rtt_at) > MIN_RTT_WINDOW && !matches!(self.mode, Mode::ProbeRtt(_)) && self.filled {
            self.mode = Mode::ProbeRtt(now + PROBE_RTT_TIME + self.srtt());
            // 从这次重测里取新的最短时延
            self.min_rtt = Some(rtt);
            self.min_rtt_at = now;
        }
    }

    fn advance(&mut self, inflight: usize, now: Instant) {
        match self.mode {
            Mode::Startup if self.filled => self.mode = Mode::Drain,
            Mode::ProbeRtt(until) if now >= until => self.enter_steady(now),
            _ => {}
        }
        if self.mode == Mode::Drain && inflight <= self.bdp(1.0) {
            self.enter_steady(now);
        }
        if self.mode == Mode::Steady && now.saturating_duration_since(self.cycle_at) > self.min_rtt.unwrap_or(DEFAULT_RTT).max(Duration::from_millis(5)) {
            self.cycle = (self.cycle + 1) % CYCLE.len();
            self.cycle_at = now;
        }
    }

    fn enter_steady(&mut self, now: Instant) {
        self.mode = Mode::Steady;
        self.cycle = 2;
        self.cycle_at = now;
    }

    /// 连续多次探测都没有回音：线路断了或变了，从小窗口重新测。
    pub fn on_outage(&mut self) {
        self.window = MIN_WINDOW;
        self.bw.clear();
        self.full_bw = 0.0;
        self.full_rounds = 0;
        self.filled = false;
        self.overfull = false;
        self.mode = Mode::Startup;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 按 `rate` 发 2 秒，定时器总是拖到 `tick` 的整数倍才醒，返回实际速率与 `rate` 之比。
    fn paced(rate: f64, tick: Duration) -> f64 {
        let start = Instant::now();
        let mut rc = RateControl::new(start);
        rc.bw.push_back((0, rate));
        rc.mode = Mode::Steady;
        let (mut now, mut sent) = (start, 0);
        while now - start < Duration::from_secs(2) {
            match rc.pace(now) {
                Ok(()) => {
                    rc.on_send(1200, 1, now);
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
