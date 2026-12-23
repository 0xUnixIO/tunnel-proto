//! 接收端乱序重排缓冲（Reorder Buffer）。
//!
//! 对外层路径产生的乱序包，短暂等待（默认 40ms）使后续到达或 FEC 恢复的包按 `seq` 顺序递交，
//! 避免隧道内层的 TCP 将乱序误判为丢包；超时后推进期望序号，迟到包在 1 秒去重窗口内仍可递交。

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::time::Duration;

use tokio::time::Instant;

pub const DEFAULT_REORDER_HOLD: Duration = Duration::from_millis(40);
pub const LATE_DEDUP_WINDOW: Duration = Duration::from_secs(1);

pub struct ReorderBuffer {
    enabled: bool,
    hold: Duration,
    next_seq: u32,
    initialized: bool,
    held: BTreeMap<u32, Vec<u8>>,
    gap_since: Option<Instant>,
    recent_delivered: HashSet<u32>,
    recent_order: VecDeque<(u32, Instant)>,
}

impl ReorderBuffer {
    pub fn new(enabled: bool, hold: Duration) -> Self {
        Self {
            enabled,
            hold,
            next_seq: 0,
            initialized: false,
            held: BTreeMap::new(),
            gap_since: None,
            recent_delivered: HashSet::new(),
            recent_order: VecDeque::new(),
        }
    }

    /// 不再排序，之后收到就递交（仍去重）。只有已经存着的包等到期后递交。
    pub fn disable(&mut self) {
        self.enabled = false;
    }

    /// 插入一个已解码的应用层数据报 `(seq, data)`，返回当前可按序递交的数据报列表。
    pub fn push(&mut self, seq: u32, data: Vec<u8>) -> Vec<Vec<u8>> {
        let now = Instant::now();
        self.prune_recent(now);

        if !self.enabled {
            if self.recent_delivered.insert(seq) {
                self.recent_order.push_back((seq, now));
                return vec![data];
            }
            return Vec::new();
        }

        if !self.initialized {
            self.initialized = true;
            self.next_seq = seq.wrapping_add(1);
            self.recent_delivered.insert(seq);
            self.recent_order.push_back((seq, now));
            return vec![data];
        }

        // 已经递交过的重复包
        if self.recent_delivered.contains(&seq) {
            return Vec::new();
        }

        // 迟到包（seq < next_seq，使用回绕有符号差判断）
        let diff = seq.wrapping_sub(self.next_seq) as i32;
        if diff < 0 {
            if diff >= -4096 && self.recent_delivered.insert(seq) {
                self.recent_order.push_back((seq, now));
                return vec![data];
            }
            return Vec::new();
        }

        if seq == self.next_seq {
            let mut out = vec![data];
            self.recent_delivered.insert(seq);
            self.recent_order.push_back((seq, now));
            self.next_seq = self.next_seq.wrapping_add(1);
            self.drain_contiguous(&mut out, now);
            return out;
        }

        // 乱序超前包，暂存等待空洞填补
        self.held.entry(seq).or_insert(data);
        if self.gap_since.is_none() {
            self.gap_since = Some(now);
        }
        Vec::new()
    }

    /// 定期检查超时空洞，强制推进 `next_seq` 并释放后续包。
    pub fn flush_expired(&mut self) -> Vec<Vec<u8>> {
        if !self.enabled || self.held.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        self.prune_recent(now);
        let Some(since) = self.gap_since else {
            return Vec::new();
        };
        if now.duration_since(since) < self.hold {
            return Vec::new();
        }

        let mut out = Vec::new();
        if let Some(&first_seq) = self.held.keys().next() {
            self.next_seq = first_seq;
            self.drain_contiguous(&mut out, now);
        }
        out
    }

    fn drain_contiguous(&mut self, out: &mut Vec<Vec<u8>>, now: Instant) {
        while let Some(data) = self.held.remove(&self.next_seq) {
            self.recent_delivered.insert(self.next_seq);
            self.recent_order.push_back((self.next_seq, now));
            out.push(data);
            self.next_seq = self.next_seq.wrapping_add(1);
        }
        if self.held.is_empty() {
            self.gap_since = None;
        } else {
            self.gap_since = Some(now);
        }
    }

    fn prune_recent(&mut self, now: Instant) {
        while let Some(&(seq, ts)) = self.recent_order.front() {
            if now.duration_since(ts) > LATE_DEDUP_WINDOW {
                self.recent_order.pop_front();
                self.recent_delivered.remove(&seq);
            } else {
                break;
            }
        }
    }
}
