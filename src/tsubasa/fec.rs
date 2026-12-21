//! GF(256) 自适应前向纠错（FEC）与 HARQ 重传修复（PROTOCOL.md 第 5.3 节）。
//!
//! - 域多项式：`x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`)
//! - 系数生成：`s = (seed << 1) | 1; xorshift64`
//! - 系统码：源包原样发送（零丢包时零解码开销），修复包为 `k` 个源包的随机线性组合。

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::LazyLock;

/// GF(256) 乘法表与逆元表（预计算，零 unsafe，O(1) 查表）。
struct GfTables {
    mul: [[u8; 256]; 256],
    inv: [u8; 256],
}

static GF: LazyLock<GfTables> = LazyLock::new(|| {
    let mut mul = [[0u8; 256]; 256];
    let mut inv = [0u8; 256];

    for (a, row) in mul.iter_mut().enumerate() {
        for (b, cell) in row.iter_mut().enumerate() {
            *cell = gf_mul_slow(a as u8, b as u8);
        }
    }
    for (a, row) in mul.iter().enumerate().skip(1) {
        for (b, &val) in row.iter().enumerate().skip(1) {
            if val == 1 {
                inv[a] = b as u8;
                break;
            }
        }
    }
    GfTables { mul, inv }
});

const fn gf_mul_slow(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1D; // 0x11D & 0xFF
        }
        b >>= 1;
        i += 1;
    }
    p
}

#[inline]
pub fn gf_mul(a: u8, b: u8) -> u8 {
    GF.mul[a as usize][b as usize]
}

#[inline]
pub fn gf_inv(a: u8) -> u8 {
    GF.inv[a as usize]
}

/// dst[i] ^= coeff * src[i]（8 路展开，消除循环内边界检查）
#[inline]
pub fn gf_mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    let len = dst.len().min(src.len());
    let dst = &mut dst[..len];
    let src = &src[..len];
    if coeff == 1 {
        let (d_chunks, d_rem) = dst.as_chunks_mut::<8>();
        let (s_chunks, s_rem) = src.as_chunks::<8>();
        for (d, s) in d_chunks.iter_mut().zip(s_chunks.iter()) {
            d[0] ^= s[0];
            d[1] ^= s[1];
            d[2] ^= s[2];
            d[3] ^= s[3];
            d[4] ^= s[4];
            d[5] ^= s[5];
            d[6] ^= s[6];
            d[7] ^= s[7];
        }
        for (d, &s) in d_rem.iter_mut().zip(s_rem.iter()) {
            *d ^= s;
        }
        return;
    }
    let row = &GF.mul[coeff as usize];
    let (d_chunks, d_rem) = dst.as_chunks_mut::<8>();
    let (s_chunks, s_rem) = src.as_chunks::<8>();
    for (d, s) in d_chunks.iter_mut().zip(s_chunks.iter()) {
        d[0] ^= row[s[0] as usize];
        d[1] ^= row[s[1] as usize];
        d[2] ^= row[s[2] as usize];
        d[3] ^= row[s[3] as usize];
        d[4] ^= row[s[4] as usize];
        d[5] ^= row[s[5] as usize];
        d[6] ^= row[s[6] as usize];
        d[7] ^= row[s[7] as usize];
    }
    for (d, &s) in d_rem.iter_mut().zip(s_rem.iter()) {
        *d ^= row[s as usize];
    }
}

/// PROTOCOL.md 第 5.3 节规定的确定性系数生成。
pub fn generate_coeffs(seed: u32, k: usize) -> Vec<u8> {
    let mut s = ((seed as u64) << 1) | 1;
    let mut coeffs = Vec::with_capacity(k);
    for _ in 0..k {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let c = (s & 0xff) as u8;
        coeffs.push(if c == 0 { 1 } else { c });
    }
    coeffs
}

/// 将源帧编码为长度为 `e` 的符号：`len(u16 BE) || source || zero_pad`。
pub fn encode_symbol(source: &[u8], e: usize) -> Vec<u8> {
    let mut sym = vec![0u8; e];
    sym[..2].copy_from_slice(&(source.len() as u16).to_be_bytes());
    let copy_len = source.len().min(e.saturating_sub(2));
    sym[2..2 + copy_len].copy_from_slice(&source[..copy_len]);
    sym
}

/// 从符号中提取原始源帧。
pub fn decode_symbol(sym: &[u8]) -> Option<Vec<u8>> {
    if sym.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([sym[0], sym[1]]) as usize;
    if 2 + len > sym.len() {
        return None;
    }
    Some(sym[2..2 + len].to_vec())
}

/// 为一批源帧生成一个修复符号（长度为 `e = max_len + 2`）。
pub fn make_repair(sources: &[Vec<u8>], seed: u32) -> (usize, Vec<u8>) {
    let k = sources.len();
    let max_len = sources.iter().map(|s| s.len()).max().unwrap_or(0);
    let e = max_len + 2;
    let coeffs = generate_coeffs(seed, k);
    let mut coded = vec![0u8; e];
    let mut tmp = vec![0u8; e];
    for (idx, src) in sources.iter().enumerate() {
        tmp.fill(0);
        tmp[..2].copy_from_slice(&(src.len() as u16).to_be_bytes());
        tmp[2..2 + src.len()].copy_from_slice(src);
        gf_mul_add_slice(&mut coded, &tmp, coeffs[idx]);
    }
    (e, coded)
}

/// 修复符号列表：`[(seed, coded)]`。
pub type RepairList = Vec<(u32, Vec<u8>)>;
/// 已关闭 generation 的 FEC 输出：`(generation, k, e, repairs)`。
pub type FlushedGen = (u32, u16, u16, RepairList);
/// HARQ 额外修复包输出：`(k, e, repairs)`。
pub type ExtraRepairs = (u16, u16, RepairList);

/// 单个 generation 的编码器（发送端）与 HARQ 源包缓存。
pub struct FecEncoder {
    generation: u32,
    sources: Vec<Vec<u8>>,
    next_seed: u32,
    /// HARQ：保留最近已关闭的 generation，用于响应 NACK 生成新修复包。
    retained: VecDeque<RetainedGen>,
    max_retained: usize,
}

struct RetainedGen {
    generation: u32,
    sources: Vec<Vec<u8>>,
    used_seeds: Vec<u32>,
}

impl FecEncoder {
    pub fn new(max_retained: usize) -> Self {
        Self { generation: 1, sources: Vec::new(), next_seed: 1, retained: VecDeque::new(), max_retained }
    }

    pub fn current_generation(&self) -> u32 {
        self.generation
    }

    pub fn pending_count(&self) -> usize {
        self.sources.len()
    }

    /// 添加一个源帧，返回 `(generation, index)`。
    pub fn push_source(&mut self, frame: Vec<u8>) -> (u32, u16) {
        let gen_id = self.generation;
        let idx = self.sources.len() as u16;
        self.sources.push(frame);
        (gen_id, idx)
    }

    /// 关闭当前 generation 并生成 `num_repairs` 个修复包。
    /// 返回 `(generation, k, e, Vec<(seed, coded)>)`。
    pub fn flush(&mut self, num_repairs: usize) -> Option<FlushedGen> {
        if self.sources.is_empty() {
            return None;
        }
        let gen_id = self.generation;
        self.generation = self.generation.wrapping_add(1).max(1);
        let k = self.sources.len() as u16;
        let max_len = self.sources.iter().map(|s| s.len()).max().unwrap_or(0);
        let e = (max_len + 2) as u16;

        let mut repairs = Vec::with_capacity(num_repairs);
        let mut used_seeds = Vec::with_capacity(num_repairs);
        for _ in 0..num_repairs {
            let seed = self.alloc_seed();
            used_seeds.push(seed);
            let (_, coded) = make_repair(&self.sources, seed);
            repairs.push((seed, coded));
        }

        let sources = std::mem::take(&mut self.sources);
        if self.max_retained > 0 {
            if self.retained.len() >= self.max_retained {
                self.retained.pop_front();
            }
            self.retained.push_back(RetainedGen { generation: gen_id, sources, used_seeds });
        }

        Some((gen_id, k, e, repairs))
    }

    /// 响应 HARQ NACK：为指定 generation 生成 `count` 个未使用过 seed 的新修复包。
    pub fn extra_repairs(&mut self, generation: u32, count: usize) -> Option<ExtraRepairs> {
        let mut seeds = Vec::with_capacity(count);
        for _ in 0..count {
            seeds.push(self.alloc_seed());
        }
        let entry = self.retained.iter_mut().find(|g| g.generation == generation)?;
        let k = entry.sources.len() as u16;
        let max_len = entry.sources.iter().map(|s| s.len()).max().unwrap_or(0);
        let e = (max_len + 2) as u16;
        let mut out = Vec::with_capacity(count);
        for seed in seeds {
            let mut s = seed;
            while entry.used_seeds.contains(&s) {
                s = s.wrapping_add(1).max(1);
            }
            entry.used_seeds.push(s);
            let (_, coded) = make_repair(&entry.sources, s);
            out.push((s, coded));
        }
        Some((k, e, out))
    }

    fn alloc_seed(&mut self) -> u32 {
        let s = self.next_seed;
        self.next_seed = self.next_seed.wrapping_add(1).max(1);
        s
    }
}

/// 单个 generation 的接收端解码状态。
struct RxGeneration {
    k: Option<usize>,
    e: usize,
    sources: BTreeMap<usize, Vec<u8>>,
    repairs: Vec<(u32, Vec<u8>)>,
    decoded: bool,
    nack_tries: u8,
}

impl RxGeneration {
    fn new() -> Self {
        Self { k: None, e: 0, sources: BTreeMap::new(), repairs: Vec::new(), decoded: false, nack_tries: 0 }
    }

    fn have_count(&self) -> usize {
        self.sources.len() + self.repairs.len()
    }

    /// 尝试高斯消元恢复缺失源包。返回新恢复出的 `(index, frame)` 列表。
    fn try_decode(&mut self) -> Vec<(usize, Vec<u8>)> {
        if self.decoded {
            return Vec::new();
        }
        let Some(k) = self.k else {
            return Vec::new();
        };
        if self.sources.len() == k {
            self.decoded = true;
            return Vec::new();
        }
        if self.sources.len() + self.repairs.len() < k || self.e < 2 {
            return Vec::new();
        }

        // 找出缺失的源包索引
        let missing: Vec<usize> = (0..k).filter(|i| !self.sources.contains_key(i)).collect();
        let m = missing.len();
        if self.repairs.len() < m {
            return Vec::new();
        }

        let e = self.e;
        // 构造增广矩阵 [A | B]，A 为 m x m 未知系数，B 为 m x e 已知右侧向量（已减去已知源包贡献）
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(self.repairs.len());
        let mut known_sym = vec![0u8; e];

        for (seed, coded) in &self.repairs {
            if coded.len() != e {
                continue;
            }
            let coeffs = generate_coeffs(*seed, k);
            let mut rhs = coded.clone();
            for (&idx, src) in &self.sources {
                known_sym.fill(0);
                known_sym[..2].copy_from_slice(&(src.len() as u16).to_be_bytes());
                let copy_len = src.len().min(e.saturating_sub(2));
                known_sym[2..2 + copy_len].copy_from_slice(&src[..copy_len]);
                gf_mul_add_slice(&mut rhs, &known_sym, coeffs[idx]);
            }
            let row_coeffs: Vec<u8> = missing.iter().map(|&idx| coeffs[idx]).collect();
            rows.push((row_coeffs, rhs));
        }

        if rows.len() < m {
            return Vec::new();
        }

        // GF(256) 高斯-约旦消元
        let mut pivot_row = 0;
        for col in 0..m {
            let found = rows.iter().enumerate().skip(pivot_row).find(|(_, (coeffs, _))| coeffs[col] != 0).map(|(r, _)| r);
            let Some(pr) = found else {
                return Vec::new(); // 秩不足，等待更多修复包
            };
            rows.swap(pivot_row, pr);
            let inv_p = gf_inv(rows[pivot_row].0[col]);
            if inv_p != 1 {
                for c in &mut rows[pivot_row].0[col..m] {
                    *c = gf_mul(*c, inv_p);
                }
                for b in &mut rows[pivot_row].1 {
                    *b = gf_mul(*b, inv_p);
                }
            }

            let (p_coeffs, p_rhs) = rows[pivot_row].clone();
            for (r, (r_coeffs, r_rhs)) in rows.iter_mut().enumerate() {
                if r == pivot_row || r_coeffs[col] == 0 {
                    continue;
                }
                let factor = r_coeffs[col];
                for c in col..m {
                    r_coeffs[c] ^= gf_mul(factor, p_coeffs[c]);
                }
                gf_mul_add_slice(r_rhs, &p_rhs, factor);
            }
            pivot_row += 1;
        }

        let mut recovered = Vec::with_capacity(m);
        for (i, &orig_idx) in missing.iter().enumerate() {
            if let Some(frame) = decode_symbol(&rows[i].1) {
                self.sources.insert(orig_idx, frame.clone());
                recovered.push((orig_idx, frame));
            }
        }
        if self.sources.len() == k {
            self.decoded = true;
        }
        recovered
    }
}

/// 接收端 FEC 解码器，支持多 generation 乱序到达与 HARQ NACK 追踪。
pub struct FecDecoder {
    gens: HashMap<u32, RxGeneration>,
    max_gens: usize,
}

impl FecDecoder {
    pub fn new(max_gens: usize) -> Self {
        Self { gens: HashMap::new(), max_gens }
    }

    /// 插入一个源包，返回可能触发解码恢复的源包列表（含刚收到的源包）。
    pub fn insert_source(&mut self, generation: u32, index: u16, frame: Vec<u8>) -> Vec<Vec<u8>> {
        self.evict_old(generation);
        let g = self.gens.entry(generation).or_insert_with(RxGeneration::new);
        let idx = index as usize;
        let mut out = Vec::new();
        if !g.sources.contains_key(&idx) {
            g.e = g.e.max(frame.len() + 2);
            g.sources.insert(idx, frame.clone());
            out.push(frame);
        }
        for (_, rec) in g.try_decode() {
            out.push(rec);
        }
        out
    }

    /// 插入一个修复包，返回新恢复出的源包列表。
    pub fn insert_repair(&mut self, generation: u32, k: u16, e: u16, seed: u32, coded: Vec<u8>) -> Vec<Vec<u8>> {
        self.evict_old(generation);
        let g = self.gens.entry(generation).or_insert_with(RxGeneration::new);
        g.k = Some(k as usize);
        g.e = g.e.max(e as usize);
        if !g.decoded && !g.repairs.iter().any(|(s, _)| *s == seed) {
            g.repairs.push((seed, coded));
        }
        g.try_decode().into_iter().map(|(_, f)| f).collect()
    }

    /// 收集需要 HARQ NACK 的未解码 generation：`(generation, have, try)`。
    pub fn pending_nacks(&mut self, max_tries: u8) -> Vec<(u32, u16, u8)> {
        let mut nacks = Vec::new();
        for (&gen_id, g) in &mut self.gens {
            if !g.decoded && g.k.is_some() && g.nack_tries < max_tries {
                g.nack_tries += 1;
                nacks.push((gen_id, g.have_count() as u16, g.nack_tries));
            }
        }
        nacks
    }

    fn evict_old(&mut self, current: u32) {
        if self.gens.len() > self.max_gens {
            self.gens.retain(|&id, _| current.wrapping_sub(id) < self.max_gens as u32);
        }
    }

    /// 若指定 generation 已集齐全部 `k` 个源包，则按顺序拼接并返回（用于 KEM 分片重组）。
    pub fn take_complete(&mut self, generation: u32, k: usize) -> Option<Vec<u8>> {
        let g = self.gens.get(&generation)?;
        if g.sources.len() < k {
            return None;
        }
        let mut out = Vec::new();
        for i in 0..k {
            out.extend_from_slice(g.sources.get(&i)?);
        }
        self.gens.remove(&generation);
        Some(out)
    }
}

/// 根据测量丢包率（0.0..1.0）与 generation 大小 `k`，计算满足目标残余丢包率 `target` 的最小修复包数。
pub fn adaptive_repairs(loss: f64, k: usize, min_repairs: usize, target: f64) -> usize {
    if k == 0 {
        return 0;
    }
    if loss <= 0.0001 {
        return min_repairs;
    }
    let p = loss.clamp(0.0, 0.85);
    // 二项分布尾概率：P(X > r) <= target，其中 X ~ Binomial(k + r, p)
    for r in min_repairs..=(k * 2).max(min_repairs + 4) {
        let n = k + r;
        let tail = binomial_tail(n, r + 1, p);
        if tail <= target {
            return r;
        }
    }
    k
}

fn binomial_tail(n: usize, min_losses: usize, p: f64) -> f64 {
    if min_losses == 0 {
        return 1.0;
    }
    if min_losses > n {
        return 0.0;
    }
    let q = 1.0 - p;
    let mut prob = q.powi(n as i32);
    let mut cdf = prob; // P(X <= 0)
    for i in 1..min_losses {
        prob *= ((n - i + 1) as f64 / i as f64) * (p / q);
        cdf += prob;
    }
    (1.0 - cdf).max(0.0)
}
