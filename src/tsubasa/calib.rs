//! Drop-Window 与 Path MTU 自动探测（PROTOCOL.md 第 5.2 节）。
//!
//! 原理：
//! 1. 粗扫（Coarse sweep）：发送一组覆盖 [128, max_mtu] 的探测尺寸，并附带已知可通过的 canary（金丝雀）小包，
//!    区分“随机丢包”与“特定长度区间被中间盒静默丢弃”。
//! 2. 二分精确定位（Binary search）：对粗扫发现的丢包区间下界与上界做二分搜索，精确到字节级 `[low, high]`。
//! 3. PMTU 探测：向上探测最大可通过的 UDP 载荷尺寸 `largest`。

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use rand::seq::SliceRandom;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Coarse,
    BinaryLow { pass_lo: u16, drop_hi: u16 },
    BinaryHigh { drop_lo: u16, pass_hi: u16 },
    PmtuProbe { pass_lo: u16, fail_hi: u16 },
    Done,
}

/// 一组探测请求：`(round, [(size, count)])`。
pub type ProbeRequest = (u32, Vec<(u16, u8)>);
/// 校准器单步输出：`(待发送探测请求, 校准完成结果)`。
pub type CalibStep = (Option<ProbeRequest>, Option<CalibResult>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalibResult {
    pub low: u16,
    pub high: u16,
    pub largest: u16,
}

pub struct Calibrator {
    phase: Phase,
    round: u32,
    max_mtu: u16,
    canary_size: u16,
    requested: Vec<u16>,
    received: HashSet<u16>,
    sent_at: Option<Instant>,
    retries: u8,
    discovered_low: u16,
    discovered_high: u16,
    discovered_largest: u16,
    last_completed: Option<Instant>,
}

impl Calibrator {
    pub fn new(max_mtu: u16) -> Self {
        Self {
            phase: Phase::Idle,
            round: 1,
            max_mtu,
            canary_size: 160,
            requested: Vec::new(),
            received: HashSet::new(),
            sent_at: None,
            retries: 0,
            discovered_low: 0,
            discovered_high: 0,
            discovered_largest: max_mtu,
            last_completed: None,
        }
    }

    pub fn is_done(&self) -> bool {
        matches!(self.phase, Phase::Done)
    }

    pub fn result(&self) -> CalibResult {
        CalibResult { low: self.discovered_low, high: self.discovered_high, largest: self.discovered_largest }
    }

    /// 启动新一轮探测，返回需要发送的 `PROBEREQ(round, [(size, count)])`。
    pub fn start(&mut self) -> Option<(u32, Vec<(u16, u8)>)> {
        self.phase = Phase::Coarse;
        self.retries = 0;
        self.prepare_coarse()
    }

    /// 若超时未收到足够回复，重试或推进状态机。
    /// 返回 `Some((round, probes))` 表示需发送新探测请求，或 `Some(CalibResult)` 表示探测完成。
    pub fn poll(&mut self) -> CalibStep {
        if matches!(self.phase, Phase::Idle) {
            return (self.start(), None);
        }
        if matches!(self.phase, Phase::Done) {
            // 每 5 分钟重校准一次
            if let Some(t) = self.last_completed
                && t.elapsed() >= Duration::from_secs(300)
            {
                return (self.start(), None);
            }
            return (None, None);
        }

        let Some(sent) = self.sent_at else {
            return (None, None);
        };
        if sent.elapsed() < Duration::from_millis(600) {
            return (None, None);
        }

        // 若金丝雀都没回来，说明请求包或通路丢了，重试最多 3 次
        if !self.received.contains(&self.canary_size) && self.retries < 3 {
            self.retries += 1;
            self.sent_at = Some(Instant::now());
            let probes = self.requested.iter().map(|&s| (s, 2u8)).collect();
            return (Some((self.round, probes)), None);
        }

        self.advance()
    }

    /// 收到一个 `PROBE(round, size)` 响应。
    pub fn on_probe(&mut self, round: u32, size: u16) -> CalibStep {
        if round != self.round || matches!(self.phase, Phase::Idle | Phase::Done) {
            return (None, None);
        }
        self.received.insert(size);
        // 若所有请求的尺寸都已收到，提前推进
        if self.requested.iter().all(|s| self.received.contains(s)) {
            return self.advance();
        }
        (None, None)
    }

    fn prepare_coarse(&mut self) -> Option<(u32, Vec<(u16, u8)>)> {
        self.round = self.round.wrapping_add(1).max(1);
        self.received.clear();
        let mut sizes = vec![self.canary_size];
        let mut s = 224u16;
        while s <= self.max_mtu {
            sizes.push(s);
            s = s.saturating_add(64);
        }
        if *sizes.last().unwrap_or(&0) != self.max_mtu {
            sizes.push(self.max_mtu);
        }
        sizes.shuffle(&mut rand::rng());
        self.requested = sizes;
        self.sent_at = Some(Instant::now());
        self.retries = 0;
        let probes = self.requested.iter().map(|&sz| (sz, 2u8)).collect();
        Some((self.round, probes))
    }

    fn prepare_sizes(&mut self, mut sizes: Vec<u16>) -> Option<(u32, Vec<(u16, u8)>)> {
        self.round = self.round.wrapping_add(1).max(1);
        self.received.clear();
        if !sizes.contains(&self.canary_size) {
            sizes.push(self.canary_size);
        }
        sizes.shuffle(&mut rand::rng());
        self.requested = sizes;
        self.sent_at = Some(Instant::now());
        self.retries = 0;
        let probes = self.requested.iter().map(|&sz| (sz, 2u8)).collect();
        Some((self.round, probes))
    }

    fn advance(&mut self) -> CalibStep {
        match self.phase {
            Phase::Coarse => {
                let mut status: BTreeMap<u16, bool> = BTreeMap::new();
                for &sz in &self.requested {
                    status.insert(sz, self.received.contains(&sz));
                }
                let sorted: Vec<(u16, bool)> = status.into_iter().collect();

                // 寻找连续丢包窗口（中间丢、前后通）以及尾部 PMTU 失败
                let mut first_drop: Option<(u16, u16)> = None; // (prev_pass, drop)
                let mut last_pass_after_drop: Option<(u16, u16)> = None; // (last_drop, pass)
                let mut prev_pass = self.canary_size;
                let mut in_drop = false;
                let mut last_drop = 0u16;

                for &(sz, ok) in &sorted {
                    if !ok {
                        if !in_drop && first_drop.is_none() {
                            first_drop = Some((prev_pass, sz));
                        }
                        in_drop = true;
                        last_drop = sz;
                    } else {
                        if in_drop && first_drop.is_some() && last_pass_after_drop.is_none() {
                            last_pass_after_drop = Some((last_drop, sz));
                        }
                        in_drop = false;
                        prev_pass = sz;
                    }
                }

                if let Some((pass_lo, drop_hi)) = first_drop {
                    if let Some((_drop_lo, pass_hi)) = last_pass_after_drop {
                        // 发现中间丢包窗口，先二分下界
                        self.discovered_largest = prev_pass.max(pass_hi);
                        self.phase = Phase::BinaryLow { pass_lo, drop_hi };
                        let mid = pass_lo + (drop_hi - pass_lo) / 2;
                        self.discovered_high = pass_hi;
                        return (self.prepare_sizes(vec![mid]), None);
                    } else {
                        // 只有尾部不通 -> PMTU 受限
                        self.discovered_low = 0;
                        self.discovered_high = 0;
                        self.phase = Phase::PmtuProbe { pass_lo, fail_hi: drop_hi };
                        let mid = pass_lo + (drop_hi - pass_lo) / 2;
                        return (self.prepare_sizes(vec![mid]), None);
                    }
                }

                // 全部通过
                self.discovered_low = 0;
                self.discovered_high = 0;
                self.discovered_largest = self.max_mtu;
                self.phase = Phase::Done;
                self.last_completed = Some(Instant::now());
                (None, Some(self.result()))
            }
            Phase::BinaryLow { mut pass_lo, mut drop_hi } => {
                let mid = pass_lo + (drop_hi - pass_lo) / 2;
                if self.received.contains(&mid) {
                    pass_lo = mid;
                } else {
                    drop_hi = mid;
                }
                if drop_hi - pass_lo <= 2 {
                    self.discovered_low = drop_hi;
                    // 转入二分上界
                    let drop_lo = self.discovered_low;
                    let pass_hi = self.discovered_high.max(drop_lo + 1);
                    self.phase = Phase::BinaryHigh { drop_lo, pass_hi };
                    let mid_h = drop_lo + (pass_hi - drop_lo) / 2;
                    return (self.prepare_sizes(vec![mid_h]), None);
                }
                self.phase = Phase::BinaryLow { pass_lo, drop_hi };
                let next_mid = pass_lo + (drop_hi - pass_lo) / 2;
                (self.prepare_sizes(vec![next_mid]), None)
            }
            Phase::BinaryHigh { mut drop_lo, mut pass_hi } => {
                let mid = drop_lo + (pass_hi - drop_lo) / 2;
                if self.received.contains(&mid) {
                    pass_hi = mid;
                } else {
                    drop_lo = mid;
                }
                if pass_hi - drop_lo <= 2 {
                    self.discovered_high = drop_lo;
                    self.phase = Phase::Done;
                    self.last_completed = Some(Instant::now());
                    return (None, Some(self.result()));
                }
                self.phase = Phase::BinaryHigh { drop_lo, pass_hi };
                let next_mid = drop_lo + (pass_hi - drop_lo) / 2;
                (self.prepare_sizes(vec![next_mid]), None)
            }
            Phase::PmtuProbe { mut pass_lo, mut fail_hi } => {
                let mid = pass_lo + (fail_hi - pass_lo) / 2;
                if self.received.contains(&mid) {
                    pass_lo = mid;
                } else {
                    fail_hi = mid;
                }
                if fail_hi - pass_lo <= 8 {
                    self.discovered_largest = pass_lo;
                    self.phase = Phase::Done;
                    self.last_completed = Some(Instant::now());
                    return (None, Some(self.result()));
                }
                self.phase = Phase::PmtuProbe { pass_lo, fail_hi };
                let next_mid = pass_lo + (fail_hi - pass_lo) / 2;
                (self.prepare_sizes(vec![next_mid]), None)
            }
            Phase::Idle | Phase::Done => (None, None),
        }
    }
}
