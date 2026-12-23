//! 探测线路悄悄丢掉哪些长度的包，以及最大能过多长的包。
//!
//! 客户端请对端发回指定长度的探测包，看哪些回不来。线路本来就会随机丢包，没回来不等于过不去：
//! - 一次请求里只要有任何一个长度回来了，才说明请求到了，没回来的才算一次落空；
//! - 按已知能过的长度平时落空的比例，落空的次数多到不可能是碰巧，才判定这个长度过不去；
//! - 回来过一次就是能过，晚到的也算；
//! - 问不出结果就什么都不改，过一会儿再来。
//!
//! 先问一遍间隔 64 字节的各个长度，再在“能过”与“过不去”之间二分，直到确定边界。

use std::collections::BTreeMap;
use std::time::Duration;

use rand::RngExt;
use rand::seq::SliceRandom;
use tokio::time::Instant;

/// 一组探测请求：`(round, [(size, count)])`。
pub type ProbeRequest = (u32, Vec<(u16, u8)>);

/// 每个长度一次请求几个。
const COPIES: u8 = 2;
/// 粗扫的间隔。
const STEP: u16 = 64;
const SMALLEST: u16 = 160;
/// 能过的长度碰巧连续落空这么多次的概率要低于它，才判定过不去。
const CHANCE: f64 = 1e-5;
/// 最大长度精确到这么多字节就够了。
const LARGEST_PRECISION: u16 = 8;
/// 连续这么多次请求完全没有回音就放弃这一轮。
const MAX_SILENT: u32 = 12;
const MAX_ASKS: u32 = 200;
const RETRY: Duration = Duration::from_secs(10);
const RECHECK: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalibResult {
    /// 被丢弃的长度区间（含两端），0 表示没有。
    pub low: u16,
    pub high: u16,
    pub largest: u16,
}

/// 对一个长度目前知道什么。
#[derive(Clone, Copy, Default)]
struct Evidence {
    passed: bool,
    misses: u32,
}

pub struct Calibrator {
    max: u16,
    round: u32,
    sizes: BTreeMap<u16, Evidence>,
    /// 当前这次请求问的长度，和各自是否已经回来。
    asked: Vec<(u16, bool)>,
    asked_at: Option<Instant>,
    asks: u32,
    silent: u32,
    /// 已知能过的长度，回来和落空的次数。
    returned: u32,
    missed: u32,
    /// 不在探测时，下次何时开始。
    next_run: Option<Instant>,
}

impl Calibrator {
    pub fn new(max_mtu: u16) -> Self {
        Self { max: max_mtu, round: 1, sizes: BTreeMap::new(), asked: Vec::new(), asked_at: None, asks: 0, silent: 0, returned: 0, missed: 0, next_run: None }
    }

    /// 定时调用。`wait` 是探测包一来一回最多要多久。返回要发的请求，和刚得出的结论。
    pub fn poll(&mut self, wait: Duration) -> (Option<ProbeRequest>, Option<CalibResult>) {
        let Some(at) = self.asked_at else {
            if self.next_run.is_none_or(|t| Instant::now() >= t) {
                self.start();
                return (self.ask(), None);
            }
            return (None, None);
        };
        let answered = self.asked.iter().filter(|a| a.1).count();
        if answered < self.asked.len() && at.elapsed() < wait {
            return (None, None);
        }
        self.settle(answered > 0);
        if self.silent >= MAX_SILENT || self.asks >= MAX_ASKS {
            self.rest(RETRY);
            return (None, None);
        }
        if let Some(result) = self.conclusion() {
            self.rest(RECHECK);
            return (None, Some(result));
        }
        (self.ask(), None)
    }

    /// 收到一个探测包。
    pub fn on_probe(&mut self, round: u32, size: u16) {
        if self.asked_at.is_none() {
            return;
        }
        let Some(e) = self.sizes.get_mut(&size) else { return };
        if !e.passed {
            // 之前的落空都只是碰巧
            e.passed = true;
            self.missed += std::mem::take(&mut e.misses);
        }
        if round == self.round
            && let Some(a) = self.asked.iter_mut().find(|a| a.0 == size)
        {
            a.1 = true;
        }
    }

    fn start(&mut self) {
        // 每轮的长度错开几个字节，不留固定的样子
        let shift = rand::rng().random_range(0..16u16);
        self.sizes = (SMALLEST + shift..self.max).step_by(STEP as usize).chain([self.max]).map(|s| (s, Evidence::default())).collect();
        self.asks = 0;
        self.silent = 0;
        self.returned = 0;
        self.missed = 0;
    }

    fn rest(&mut self, time: Duration) {
        self.asked_at = None;
        self.asked.clear();
        self.next_run = Some(Instant::now() + time.mul_f64(rand::rng().random_range(0.8..1.2)));
    }

    /// 当前这次请求等够了：记下各长度的结果。
    fn settle(&mut self, answered: bool) {
        self.silent = if answered { 0 } else { self.silent + 1 };
        if !answered {
            return;
        }
        for (size, back) in std::mem::take(&mut self.asked) {
            let e = self.sizes.entry(size).or_default();
            match (back, e.passed) {
                (true, _) => self.returned += 1,
                (false, true) => self.missed += 1,
                (false, false) => e.misses += 1,
            }
        }
    }

    /// 落空几次才算过不去。
    fn enough(&self) -> u32 {
        let p = (self.missed as f64 + 1.0) / ((self.missed + self.returned) as f64 + 10.0);
        (CHANCE.ln() / p.clamp(0.05, 0.8).ln()).ceil() as u32
    }

    /// 已有定论的长度，从小到大；还有没定论的就返回 `None`。
    fn verdicts(&self) -> Option<Vec<(u16, bool)>> {
        let enough = self.enough();
        self.sizes.iter().map(|(&s, e)| (e.passed || e.misses >= enough).then_some((s, e.passed))).collect()
    }

    /// 相邻的“一个能过、一个过不去”。
    fn edges(v: &[(u16, bool)]) -> Vec<(u16, u16)> {
        let mut edges: Vec<(u16, u16)> = v.windows(2).filter(|w| w[0].1 != w[1].1).map(|w| (w[0].0, w[1].0)).collect();
        // 只处理一个区间，加上最末尾过不去的那段
        if edges.len() > 3 {
            let last = edges[edges.len() - 1];
            edges.truncate(2);
            if !v[v.len() - 1].1 {
                edges.push(last);
            }
        }
        edges
    }

    /// 还要问哪些长度才能确定边界。
    fn open_questions(&self, v: &[(u16, bool)]) -> Vec<u16> {
        let tail = if v.last().is_some_and(|x| !x.1) { v.iter().rfind(|x| x.1).map(|x| x.0) } else { None };
        Self::edges(v).into_iter().filter(|&(a, b)| b - a > if tail == Some(a) { LARGEST_PRECISION } else { 1 }).map(|(a, b)| a + (b - a) / 2).collect()
    }

    fn conclusion(&self) -> Option<CalibResult> {
        let v = self.verdicts()?;
        // 一个都过不去，不是长度的问题
        let largest = v.iter().rfind(|x| x.1)?.0;
        if !self.open_questions(&v).is_empty() {
            return None;
        }
        let first = v.iter().position(|x| !x.1).filter(|&i| v[i].0 < largest);
        let (low, high) = match first {
            Some(i) => {
                let end = v[i..].iter().position(|x| x.1).expect("a passing size above") + i;
                (v[i].0, v[end - 1].0)
            }
            None => (0, 0),
        };
        Some(CalibResult { low, high, largest })
    }

    fn ask(&mut self) -> Option<ProbeRequest> {
        let enough = self.enough();
        let mut sizes: Vec<u16> = self.sizes.iter().filter(|(_, e)| !e.passed && e.misses < enough).map(|(&s, _)| s).collect();
        if sizes.is_empty()
            && let Some(v) = self.verdicts()
        {
            sizes = self.open_questions(&v);
            for &s in &sizes {
                self.sizes.entry(s).or_default();
            }
        }
        // 带上一个已知能过的：它回来说明请求到了
        if let Some((&s, _)) = self.sizes.iter().find(|(_, e)| e.passed) {
            sizes.push(s);
        }
        sizes.shuffle(&mut rand::rng());
        self.round = self.round.wrapping_add(1).max(1);
        self.asks += 1;
        self.asked_at = Some(Instant::now());
        self.asked = sizes.iter().map(|&s| (s, false)).collect();
        Some((self.round, sizes.into_iter().map(|s| (s, COPIES)).collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 线路按 `loss` 随机丢包，另外 `passes` 说过不去的长度全丢。返回探测的结论。
    async fn probe(loss: f64, passes: impl Fn(u16) -> bool) -> Option<CalibResult> {
        let lost = || rand::rng().random_bool(loss);
        let mut c = Calibrator::new(1380);
        let begun = Instant::now();
        while begun.elapsed() < Duration::from_secs(400) {
            let (req, done) = c.poll(Duration::from_millis(500));
            if done.is_some() {
                return done;
            }
            if let Some((round, sizes)) = req
                && !lost()
            {
                for (s, n) in sizes {
                    for _ in 0..n {
                        if passes(s) && !lost() {
                            c.on_probe(round, s);
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        None
    }

    #[tokio::test(start_paused = true)]
    async fn random_loss_is_not_a_size_limit() {
        for loss in [0.0, 0.07, 0.2, 0.4] {
            for _ in 0..200 {
                assert_eq!(probe(loss, |_| true).await, Some(CalibResult { low: 0, high: 0, largest: 1380 }), "丢包 {loss}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn finds_the_window_and_the_limit_despite_loss() {
        for loss in [0.0, 0.2] {
            for _ in 0..100 {
                let r = probe(loss, |s| !(312..=532).contains(&s) && s <= 1300).await.expect("result");
                assert_eq!((r.low, r.high), (312, 532), "丢包 {loss}");
                assert!((1292..=1300).contains(&r.largest), "丢包 {loss}：{}", r.largest);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silence_changes_nothing() {
        assert_eq!(probe(1.0, |_| true).await, None);
    }
}
