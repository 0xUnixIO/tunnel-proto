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
    pub last_ack_peer_packets: u64,
    pub last_tx_at_ack: u64,
    pub loss_ewma: f64,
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
            last_tx_at_ack: 0,
            loss_ewma: 0.0,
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
        let d_tx = self.tx_packets.saturating_sub(self.last_tx_at_ack);
        let d_rx = peer_rx_packets.saturating_sub(self.last_ack_peer_packets);
        if d_tx >= 8 {
            let sample_loss = if d_rx >= d_tx { 0.0 } else { (d_tx - d_rx) as f64 / d_tx as f64 };
            self.loss_ewma = self.loss_ewma * 0.7 + sample_loss * 0.3;
            self.last_tx_at_ack = self.tx_packets;
            self.last_ack_peer_packets = peer_rx_packets;
        }
    }

    /// 路径综合评分（越低越好：优先低丢包，其次低延迟）。
    pub fn score(&self) -> f64 {
        self.loss_ewma * 1000.0 + self.rtt_ms_ewma * 0.1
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

    /// 返回当前全会话的综合估计丢包率。
    pub fn estimated_loss(&self) -> f64 {
        let best = self.best_path_id() as usize;
        self.paths[best].loss_ewma
    }
}
