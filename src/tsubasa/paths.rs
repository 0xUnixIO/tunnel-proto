//! 多路径状态管理与发送调度（PROTOCOL.md 第 4.1、5.4、5.7 节）。
//!
//! 每条路径编号 `0..=15`：
//! - 维护 `(phase, path)` 对应的防重放窗口与发送包计数；
//! - 接收端统计该路径收到的包数与字节数，定期发送 `ACK` 报告；
//! - 发送端根据对端 `ACK` 估算 RTT 与丢包率；数据只走一条路径，分散开会乱序，也没法测速。其余的定时探测，
//!   备着在这条断了、或明显不如它们时换过去。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::Instant;

use super::crypto::{ReplayWindow, pack_counter, unpack_counter};

pub const MAX_PATHS: usize = 16;

/// 有流量时，待命的路径和没有回音的路径隔这么久探一次。
const PROBE_EVERY: Duration = Duration::from_millis(100);
/// 断了的路径隔这么久再试一次。
const RETRY_EVERY: Duration = Duration::from_secs(1);
/// 线路没断却碰巧这么多次都没有回音的概率低于它，才算断了。
const CHANCE: f64 = 1e-6;
/// 停止收发这么久之后就不再探测待命的路径。
const BUSY: Duration = Duration::from_secs(2);

/// 丢包率估计：应到和实到的包数，按包数衰减，约以最近一千个包为准。
/// 先各自累计再相除，乱序或一次报告里多到几个包不会被当成丢包。
#[derive(Clone, Copy, Debug, Default)]
pub struct LossMeter {
    expected: f64,
    arrived: f64,
}

impl LossMeter {
    fn add(&mut self, expected: u64, arrived: u64) {
        let keep = (-(expected as f64) / 1000.0).exp();
        self.expected = self.expected * keep + expected as f64;
        self.arrived = self.arrived * keep + arrived as f64;
    }

    /// 丢包率；样本太少时为 0。
    pub fn loss(&self) -> f64 {
        if self.expected < 32.0 { 0.0 } else { (1.0 - self.arrived / self.expected).clamp(0.0, 1.0) }
    }
}

/// 单条路径的双向状态。
pub struct PathState {
    pub id: u8,
    pub peer_addr: Option<SocketAddr>,
    pub local_socket_idx: usize,
    /// 发送计数器（按 phase 分开，切换 phase 后从 0 开始）。
    pub tx_seq: [u64; 2],
    /// 接收防重放窗口（按 phase 分开）。
    pub rx_window: [ReplayWindow; 2],
    /// 接收到的最高包序号（用于路径地址更新防乱序回退）。
    pub rx_highest_counter: u64,
    /// 接收统计（用于生成 ACK）。
    pub rx_packets: u64,
    pub rx_bytes: u64,
    /// 序号最高的包是何时到的。
    pub rx_highest_at: Option<Instant>,
    /// 上次报告之后又收到几个要报告的包。
    pub unreported: u32,
    pub ack_needed: bool,
    /// 发送统计（用于对比对端 ACK 计算丢包率与 RTT）。
    pub tx_packets: u64,
    pub tx_sent_times: HashMap<u64, Instant>,
    pub last_ack_peer_packets: u64,
    pub last_ack_peer_bytes: u64,
    last_acked_sent: u64,
    /// 发送方向的丢包（对端报告的收包数对比到那时为止发出的包数）。
    pub tx_loss: LossMeter,
    /// 收过对端的报告，`tx_loss` 可用。
    pub tx_reported: bool,
    /// 接收方向的丢包（按包序号的缺口算）。
    pub rx_loss: LossMeter,
    pub rtt_ms_ewma: f64,
    /// 通着。断了的不发数据，隔一阵探一次，有回音就恢复。
    pub active: bool,
    /// 上次有回音之后，第一个等回音的包是何时发的，以及隔开一阵问过几次。
    asked_at: Option<Instant>,
    asked: u32,
    last_asked: Option<Instant>,
}

impl PathState {
    pub fn new(id: u8, peer_addr: Option<SocketAddr>, local_socket_idx: usize) -> Self {
        Self {
            id,
            peer_addr,
            local_socket_idx,
            tx_seq: [0, 0],
            rx_window: [ReplayWindow::new(), ReplayWindow::new()],
            rx_highest_counter: 0,
            rx_packets: 0,
            rx_bytes: 0,
            rx_highest_at: None,
            unreported: 0,
            ack_needed: false,
            tx_packets: 0,
            tx_sent_times: HashMap::new(),
            last_ack_peer_packets: 0,
            last_ack_peer_bytes: 0,
            last_acked_sent: 0,
            tx_loss: LossMeter::default(),
            tx_reported: false,
            rx_loss: LossMeter::default(),
            rtt_ms_ewma: 0.0,
            active: peer_addr.is_some(),
            asked_at: None,
            asked: 0,
            last_asked: None,
        }
    }

    /// 分配下一个发送 counter 并记录发送时间（用于 RTT 测量）。
    pub fn next_tx_counter(&mut self, phase: u8) -> u64 {
        let p = (phase & 1) as usize;
        let seq = self.tx_seq[p];
        self.tx_seq[p] = seq + 1;
        let counter = pack_counter(phase, self.id, seq);
        self.tx_packets += 1;
        if self.tx_sent_times.len() > 256 {
            self.tx_sent_times.clear();
        }
        self.tx_sent_times.insert(counter, Instant::now());
        counter
    }

    /// 验证并接收数据包 counter（在 AEAD 校验通过后调用）。
    /// 若该包是此路径上迄今为止最新的 counter，则允许更新对端地址。
    /// 返回 `None` 表示重放；否则返回对端是不是换了地址。
    pub fn accept_rx(&mut self, counter: u64, packet_len: usize, from_addr: SocketAddr, socket: usize, is_ack_only: bool) -> Option<bool> {
        let (phase, _, seq) = unpack_counter(counter);
        let p = (phase & 1) as usize;
        if !self.rx_window[p].accept(seq) {
            return None;
        }
        self.active = true;
        self.asked_at = None;
        self.asked = 0;
        let mut moved = false;
        // 新的最高序号带来它与上一个之间的缺口；切换 phase 后序号从 0 重新开始
        let (top_phase, _, top) = unpack_counter(self.rx_highest_counter);
        let expected = if self.rx_packets == 0 || phase != top_phase { 1 } else { seq.saturating_sub(top) };
        self.rx_loss.add(expected, 1);
        if counter >= self.rx_highest_counter || self.peer_addr.is_none() {
            self.local_socket_idx = socket;
            if self.peer_addr != Some(from_addr) {
                // 换了地址就是另一条线路，以前测到的不作数
                moved = self.peer_addr.replace(from_addr).is_some();
                if moved {
                    self.forget();
                }
            }
            self.rx_highest_counter = counter;
            self.rx_highest_at = Some(Instant::now());
        }
        self.rx_packets += 1;
        self.rx_bytes += packet_len as u64;
        if !is_ack_only {
            self.ack_needed = true;
            self.unreported += 1;
        }
        Some(moved)
    }

    /// 这个编号换到了另一条线路上：丢掉测量结果，之前发出的不再等回音。
    pub fn forget(&mut self) {
        self.tx_loss = LossMeter::default();
        self.tx_reported = false;
        self.rx_loss = LossMeter::default();
        self.last_acked_sent = self.tx_seq[0] + self.tx_seq[1];
        self.tx_sent_times.clear();
        self.rtt_ms_ewma = 0.0;
        self.active = true;
        self.asked_at = None;
        self.asked = 0;
    }

    /// 发出了一个对端会应答的包。
    pub fn on_ask(&mut self, now: Instant) {
        self.asked_at.get_or_insert(now);
        if self.asked == 0 || self.last_asked.is_none_or(|t| now - t >= PROBE_EVERY) {
            self.asked += 1;
            self.last_asked = Some(now);
        }
    }

    /// 问过多少次都没有回音才算断了：一来一回都没丢才有回音。
    fn enough(&self) -> u32 {
        let through = (1.0 - self.tx_loss.loss()) * (1.0 - self.rx_loss.loss());
        (CHANCE.ln() / (1.0 - through).clamp(0.05, 0.75).ln()).ceil() as u32
    }

    /// 一问一答最多等多久。
    fn patience(&self) -> Duration {
        let rtt = if self.rtt_ms_ewma > 0.0 { self.rtt_ms_ewma } else { 250.0 };
        Duration::from_secs_f64((rtt * 1.5 + 100.0) / 1000.0)
    }

    /// 看这条路径是不是断了、现在要不要探一次。`standby` 表示有流量，而这条在待命。
    pub fn check(&mut self, now: Instant, standby: bool) -> bool {
        let silent = self.asked_at.is_some_and(|t| now - t > self.patience());
        // 最后几次问的可能还在路上，多等一轮
        if silent && self.asked >= self.enough() && self.asked_at.is_some_and(|t| now - t > self.patience() + PROBE_EVERY * self.enough()) {
            self.active = false;
        }
        let every = match (self.active, silent || standby) {
            (true, true) => PROBE_EVERY,
            (false, _) => RETRY_EVERY,
            (true, false) => return false,
        };
        self.peer_addr.is_some() && self.last_asked.is_none_or(|t| now - t >= every)
    }

    /// `counter` 是这条路径上发出的第几个包（从 0 起，两个 phase 连着数）。
    pub fn sent_index(&self, counter: u64) -> u64 {
        let (phase, _, seq) = unpack_counter(counter);
        if phase & 1 == 1 { self.tx_seq[0] + seq } else { seq }
    }

    /// 处理来自对端的 `ACK` 帧，更新路径 RTT 与丢包率估计。
    pub fn on_ack(&mut self, counter: u64, peer_rx_packets: u64, held_us: u32) {
        if let Some(sent) = self.tx_sent_times.remove(&counter) {
            let total_us = sent.elapsed().as_micros() as i64;
            let rtt_us = (total_us - held_us as i64).max(100) as f64;
            let rtt_ms = rtt_us / 1000.0;
            self.rtt_ms_ewma = if self.rtt_ms_ewma > 0.0 { self.rtt_ms_ewma * 0.75 + rtt_ms * 0.25 } else { rtt_ms };
        }
        // 只算到对端报告的那个包为止：之后发的还在路上，不是丢了
        let sent = self.sent_index(counter) + 1;
        if sent > self.last_acked_sent && peer_rx_packets >= self.last_ack_peer_packets {
            self.tx_loss.add(sent - self.last_acked_sent, peer_rx_packets - self.last_ack_peer_packets);
            self.tx_reported = true;
            self.last_acked_sent = sent;
            self.last_ack_peer_packets = peer_rx_packets;
        }
    }

    /// 发送方向的丢包率；报告过的包太少、还说不准时为 `None`。
    pub fn measured_tx_loss(&self) -> Option<f64> {
        (self.tx_reported && self.tx_loss.expected >= 32.0).then(|| self.tx_loss.loss())
    }

    /// 丢包率、依据多少个包，和往返。样本不够时为 `None`。
    pub fn quality(&self) -> Option<(f64, f64, Duration)> {
        (self.tx_reported && self.tx_loss.expected >= 50.0 && self.rtt_ms_ewma > 0.0)
            .then(|| (self.tx_loss.loss(), self.tx_loss.expected, Duration::from_secs_f64(self.rtt_ms_ewma / 1000.0)))
    }
}

/// 多路径表。
pub struct PathTable {
    pub paths: Vec<PathState>,
    pub epoch: Instant,
    /// 上次收发数据的时刻。
    pub busy_at: Option<Instant>,
}

impl PathTable {
    pub fn new(initial_peer: SocketAddr) -> Self {
        let mut paths = Vec::with_capacity(MAX_PATHS);
        paths.push(PathState::new(0, Some(initial_peer), 0));
        for id in 1..MAX_PATHS as u8 {
            paths.push(PathState::new(id, None, 0));
        }
        Self { paths, epoch: Instant::now(), busy_at: None }
    }

    /// 最近有数据来往。
    pub fn busy(&self, now: Instant) -> bool {
        self.busy_at.is_some_and(|t| now - t < BUSY)
    }

    /// 除 `main` 之外，通着的路径里最好的一条。没测过的排在后面。
    pub fn best_other(&self, main: u8) -> Option<&PathState> {
        let cost = |p: &PathState| p.quality().map_or(f64::MAX, |(loss, _, rtt)| cost(loss, rtt));
        self.paths.iter().filter(|p| p.id != main && p.active && p.peer_addr.is_some()).min_by(|a, b| cost(a).total_cmp(&cost(b)))
    }

    /// 接收方向的丢包率，取各路径中最高的。
    pub fn rx_loss(&self) -> f64 {
        self.paths.iter().map(|p| p.rx_loss.loss()).fold(0.0, f64::max)
    }
}

/// 一条线路有多差：每丢百分之一算一分，往返每 15 毫秒算一分。
fn cost(loss: f64, rtt: Duration) -> f64 {
    loss * 100.0 + rtt.as_secs_f64() / 0.015
}

/// `new` 是不是明显比 `old` 好。换一次要重新测速，拿不准的不换。
pub fn clearly_better(new: (f64, f64, Duration), old: (f64, f64, Duration)) -> bool {
    // 丢包常常成串，按平均连丢三个放宽误差
    let noise = |(loss, n, _): (f64, f64, Duration)| 2.0 * (3.0 * loss.max(0.01) * (1.0 - loss) / n).sqrt();
    cost(new.0 + noise(new), new.2) + 3.0 < cost((old.0 - noise(old)).max(0.0), old.2)
}
