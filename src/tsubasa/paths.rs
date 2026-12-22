//! 多路径状态管理与发送调度（PROTOCOL.md 第 4.1、5.4、5.7 节）。
//!
//! 每条路径编号 `0..=15`：
//! - 维护 `(phase, path)` 对应的防重放窗口与发送包计数；
//! - 接收端统计该路径收到的包数与字节数，定期发送 `ACK` 报告；
//! - 发送端根据对端 `ACK` 估算 RTT 与丢包率，优先选择丢包最低、延迟最稳的路径发送数据。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Instant;

use super::crypto::{ReplayWindow, pack_counter, unpack_counter};

pub const MAX_PATHS: usize = 16;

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
    pub rx_last_counter: u64,
    pub rx_last_at: Option<Instant>,
    pub ack_needed: bool,
    /// 发送统计（用于对比对端 ACK 计算丢包率与 RTT）。
    pub tx_packets: u64,
    pub tx_sent_times: HashMap<u64, Instant>,
    last_ack_peer_packets: u64,
    last_acked_sent: u64,
    /// 发送方向的丢包（对端报告的收包数对比到那时为止发出的包数）。
    pub tx_loss: LossMeter,
    /// 收过对端的报告，`tx_loss` 可用。
    pub tx_reported: bool,
    /// 接收方向的丢包（按包序号的缺口算）。
    pub rx_loss: LossMeter,
    pub rtt_ms_ewma: f64,
    pub active: bool,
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
            rx_last_counter: 0,
            rx_last_at: None,
            ack_needed: false,
            tx_packets: 0,
            tx_sent_times: HashMap::new(),
            last_ack_peer_packets: 0,
            last_acked_sent: 0,
            tx_loss: LossMeter::default(),
            tx_reported: false,
            rx_loss: LossMeter::default(),
            rtt_ms_ewma: 50.0,
            active: peer_addr.is_some(),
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
    pub fn accept_rx(&mut self, counter: u64, packet_len: usize, from_addr: SocketAddr, is_ack_only: bool) -> bool {
        let (phase, _, seq) = unpack_counter(counter);
        let p = (phase & 1) as usize;
        if !self.rx_window[p].accept(seq) {
            return false;
        }
        // 新的最高序号带来它与上一个之间的缺口；切换 phase 后序号从 0 重新开始
        let (top_phase, _, top) = unpack_counter(self.rx_highest_counter);
        let expected = if self.rx_packets == 0 || phase != top_phase { 1 } else { seq.saturating_sub(top) };
        self.rx_loss.add(expected, 1);
        if counter >= self.rx_highest_counter || self.peer_addr.is_none() {
            if self.peer_addr != Some(from_addr) {
                self.peer_addr = Some(from_addr);
                self.active = true;
            }
            self.rx_highest_counter = counter;
        }
        self.rx_packets += 1;
        self.rx_bytes += packet_len as u64;
        self.rx_last_counter = counter;
        self.rx_last_at = Some(Instant::now());
        if !is_ack_only {
            self.ack_needed = true;
        }
        true
    }

    /// 处理来自对端的 `ACK` 帧，更新路径 RTT 与丢包率估计。
    pub fn on_ack(&mut self, counter: u64, peer_rx_packets: u64, held_us: u32) {
        if let Some(sent) = self.tx_sent_times.remove(&counter) {
            let total_us = sent.elapsed().as_micros() as i64;
            let rtt_us = (total_us - held_us as i64).max(100) as f64;
            let rtt_ms = rtt_us / 1000.0;
            self.rtt_ms_ewma = self.rtt_ms_ewma * 0.75 + rtt_ms * 0.25;
        }
        // 只算到对端报告的那个包为止：之后发的还在路上，不是丢了
        let (phase, _, seq) = unpack_counter(counter);
        let sent = if phase & 1 == 1 { self.tx_seq[0] + seq + 1 } else { seq + 1 };
        if sent > self.last_acked_sent && peer_rx_packets >= self.last_ack_peer_packets {
            self.tx_loss.add(sent - self.last_acked_sent, peer_rx_packets - self.last_ack_peer_packets);
            self.tx_reported = true;
            self.last_acked_sent = sent;
            self.last_ack_peer_packets = peer_rx_packets;
        }
    }

    /// 路径综合评分（越低越好：优先低丢包，其次低延迟）。
    pub fn score(&self) -> f64 {
        self.tx_loss.loss() * 1000.0 + self.rtt_ms_ewma * 0.1
    }
}

/// 多路径表。
pub struct PathTable {
    pub paths: Vec<PathState>,
    pub epoch: Instant,
}

impl PathTable {
    pub fn new(initial_peer: SocketAddr) -> Self {
        let mut paths = Vec::with_capacity(MAX_PATHS);
        paths.push(PathState::new(0, Some(initial_peer), 0));
        for id in 1..MAX_PATHS as u8 {
            paths.push(PathState::new(id, None, 0));
        }
        Self { paths, epoch: Instant::now() }
    }

    /// 选择当前最优的活跃路径 ID。
    pub fn best_path_id(&self) -> u8 {
        self.paths
            .iter()
            .filter(|p| p.active && p.peer_addr.is_some())
            .min_by(|a, b| a.score().partial_cmp(&b.score()).unwrap_or(std::cmp::Ordering::Equal))
            .map(|p| p.id)
            .unwrap_or(0)
    }

    /// 发送方向的丢包率；还没收到对端报告时为 `None`。
    pub fn tx_loss(&self) -> Option<f64> {
        let p = &self.paths[self.best_path_id() as usize];
        p.tx_reported.then(|| p.tx_loss.loss())
    }

    /// 接收方向的丢包率，取各路径中最高的。
    pub fn rx_loss(&self) -> f64 {
        self.paths.iter().map(|p| p.rx_loss.loss()).fold(0.0, f64::max)
    }
}
