//! 包长整形（Drop-Window 规避与 PMTU 限制，PROTOCOL.md 第 5.2 节）。

use super::crypto::PACKET_OVERHEAD;
use super::frame::Frame;

/// 默认最大 UDP 载荷长度。
pub const DEFAULT_MTU: u16 = 1380;

/// 整形策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ShapingPolicy {
    /// 自动根据窗口位置与 MTU 选择 PadUp 或 Split。
    #[default]
    Auto,
    /// 落在窗口内时向后填充至 `high + 1`。
    PadUp,
    /// 落在窗口内或超 MTU 时拆分为小分片。
    Split,
}

/// 路径丢包长度窗口与最大可用载荷（UDP payload 字节数）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShapeConfig {
    /// 丢包窗口下界（含），0 表示无窗口。
    pub low: u16,
    /// 丢包窗口上界（含），0 表示无窗口。
    pub high: u16,
    /// 路径最大可用 UDP payload，0 表示使用默认 MTU。
    pub largest: u16,
    /// 额外外层开销（如混淆层 17 字节）。
    pub outer_overhead: u16,
}

impl Default for ShapeConfig {
    fn default() -> Self {
        Self { low: 0, high: 0, largest: DEFAULT_MTU, outer_overhead: 0 }
    }
}

impl ShapeConfig {
    pub fn has_window(&self) -> bool {
        self.low > 0 && self.high >= self.low
    }

    pub fn effective_largest(&self) -> usize {
        if self.largest > 0 { self.largest as usize } else { DEFAULT_MTU as usize }
    }

    /// 给定帧编码后的明文长度，计算需要填充到的目标明文长度（以使最终线缆 UDP payload 避开 `[low, high]`）。
    pub fn target_plaintext_len(&self, pt_len: usize) -> usize {
        if !self.has_window() {
            return pt_len;
        }
        let wire_len = pt_len + PACKET_OVERHEAD + self.outer_overhead as usize;
        let low = self.low as usize;
        let high = self.high as usize;
        if wire_len >= low && wire_len <= high {
            let target_wire = high + 1;
            if target_wire <= self.effective_largest() {
                return target_wire.saturating_sub(PACKET_OVERHEAD + self.outer_overhead as usize);
            }
        }
        pt_len
    }

    /// 单个分片可承载的最大应用层数据长度（避开窗口与 MTU）。
    pub fn max_chunk_data_len(&self, policy: ShapingPolicy) -> usize {
        let overhead = PACKET_OVERHEAD + self.outer_overhead as usize + 13; // FRAG header = 13B
        let max_by_mtu = self.effective_largest().saturating_sub(overhead).max(64);
        if !self.has_window() {
            return max_by_mtu;
        }
        let use_split = match policy {
            ShapingPolicy::Split => true,
            ShapingPolicy::PadUp => false,
            ShapingPolicy::Auto => (self.high as usize + 1) > self.effective_largest(),
        };
        if use_split {
            let below_window = (self.low as usize).saturating_sub(1 + overhead);
            if below_window >= 64 {
                return below_window.min(max_by_mtu);
            }
        }
        max_by_mtu
    }

    /// 将应用层数据报打包为一帧 `DATA` 或多帧 `FRAG`（满足 MTU 与整形策略）。
    pub fn packetize_datagram(&self, seq: u32, next_msg_id: &mut u16, data: &[u8], policy: ShapingPolicy) -> Vec<Frame> {
        let max_single = self.effective_largest().saturating_sub(PACKET_OVERHEAD + self.outer_overhead as usize + 7);
        let need_split_for_window = self.has_window() && {
            let wire = data.len() + 7 + PACKET_OVERHEAD + self.outer_overhead as usize;
            wire >= self.low as usize && wire <= self.high as usize && matches!(policy, ShapingPolicy::Split)
                || (matches!(policy, ShapingPolicy::Auto) && (self.high as usize + 1) > self.effective_largest())
        };

        if data.len() <= max_single && !need_split_for_window {
            return vec![Frame::Data { seq, data: data.to_vec() }];
        }

        let chunk_max = self.max_chunk_data_len(policy);
        let msg_id = *next_msg_id;
        *next_msg_id = next_msg_id.wrapping_add(1);
        let total = data.len() as u16;

        let mut frames = Vec::new();
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + chunk_max).min(data.len());
            frames.push(Frame::Frag { message: msg_id, seq, offset: offset as u16, total, data: data[offset..end].to_vec() });
            offset = end;
        }
        frames
    }
}
