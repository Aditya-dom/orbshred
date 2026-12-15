//! Fixed-memory log-linear histogram for non-negative i64 values (ns, depths).
//!
//! 16 linear sub-buckets per power of two: a quantile read back from the
//! histogram is the lower edge of its bucket, so the relative error is below
//! 1/16 (6.25 %). Values below 16 are exact. Negative inputs are counted
//! separately and never enter the buckets.

use serde::Serialize;

const SUB_BITS: u32 = 4;
const SUB: usize = 1 << SUB_BITS;
const BUCKETS: usize = 64 * SUB;

#[derive(Clone)]
pub struct Hist {
    counts: Vec<u64>,
    count: u64,
    negative: u64,
    sum: i128,
    min: i64,
    max: i64,
}

impl Default for Hist {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct HistSummary {
    pub count: u64,
    pub negative: u64,
    pub min: i64,
    pub mean: f64,
    pub p50: i64,
    pub p90: i64,
    pub p99: i64,
    pub p999: i64,
    pub max: i64,
}

#[inline]
fn bucket_of(v: i64) -> usize {
    let v = v as u64;
    if v < SUB as u64 {
        return v as usize;
    }
    let b = 63 - v.leading_zeros(); // floor(log2 v), >= SUB_BITS
    let sub = ((v >> (b - SUB_BITS)) as usize) & (SUB - 1);
    ((b - SUB_BITS + 1) as usize) * SUB + sub
}

#[inline]
fn bucket_low(idx: usize) -> i64 {
    if idx < SUB {
        return idx as i64;
    }
    let group = idx / SUB; // >= 1
    let sub = (idx % SUB) as u64;
    let b = group as u32 + SUB_BITS - 1;
    (((SUB as u64) | sub) << (b - SUB_BITS)) as i64
}

impl Hist {
    pub fn new() -> Self {
        Hist { counts: vec![0; BUCKETS], count: 0, negative: 0, sum: 0, min: i64::MAX, max: i64::MIN }
    }

    #[inline]
    pub fn record(&mut self, v: i64) {
        if v < 0 {
            self.negative += 1;
            return;
        }
        self.counts[bucket_of(v)] += 1;
        self.count += 1;
        self.sum += v as i128;
        if v < self.min {
            self.min = v;
        }
        if v > self.max {
            self.max = v;
        }
    }

    pub fn merge(&mut self, o: &Hist) {
        for (a, b) in self.counts.iter_mut().zip(o.counts.iter()) {
            *a += *b;
        }
        self.count += o.count;
        self.negative += o.negative;
        self.sum += o.sum;
        self.min = self.min.min(o.min);
        self.max = self.max.max(o.max);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn quantile(&self, q: f64) -> i64 {
        if self.count == 0 {
            return 0;
        }
        let rank = ((self.count as f64) * q).ceil().max(1.0) as u64;
        let mut acc = 0u64;
        for (i, c) in self.counts.iter().enumerate() {
            acc += *c;
            if acc >= rank {
                return bucket_low(i).max(self.min).min(self.max);
            }
        }
        self.max
    }

    pub fn summary(&self) -> HistSummary {
        if self.count == 0 {
            return HistSummary { negative: self.negative, ..Default::default() };
        }
        HistSummary {
            count: self.count,
            negative: self.negative,
            min: self.min,
            mean: self.sum as f64 / self.count as f64,
            p50: self.quantile(0.50),
            p90: self.quantile(0.90),
            p99: self.quantile(0.99),
            p999: self.quantile(0.999),
            max: self.max,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_values_are_exact() {
        let mut h = Hist::new();
        for v in 0..16 {
            h.record(v);
        }
        assert_eq!(h.quantile(0.5), 7);
        assert_eq!(h.summary().min, 0);
        assert_eq!(h.summary().max, 15);
    }

    #[test]
    fn bucket_edges_round_trip() {
        for v in [16i64, 17, 31, 32, 33, 1000, 65_535, 1_000_000, 123_456_789, i64::MAX / 2] {
            let b = bucket_of(v);
            let lo = bucket_low(b);
            assert!(lo <= v, "v={v} lo={lo}");
            assert!((v - lo) as f64 / v as f64 <= 1.0 / 16.0 + 1e-12, "v={v} lo={lo}");
        }
    }

    #[test]
    fn quantiles_within_relative_error() {
        let mut h = Hist::new();
        for v in 1..=100_000i64 {
            h.record(v);
        }
        let p99 = h.quantile(0.99) as f64;
        assert!((p99 - 99_000.0).abs() / 99_000.0 < 0.07, "p99={p99}");
        let p50 = h.quantile(0.50) as f64;
        assert!((p50 - 50_000.0).abs() / 50_000.0 < 0.07, "p50={p50}");
    }

    #[test]
    fn negatives_are_counted_separately() {
        let mut h = Hist::new();
        h.record(-5);
        h.record(10);
        let s = h.summary();
        assert_eq!(s.negative, 1);
        assert_eq!(s.count, 1);
    }

    #[test]
    fn merge_adds_counts() {
        let mut a = Hist::new();
        let mut b = Hist::new();
        a.record(100);
        b.record(200);
        b.record(300);
        a.merge(&b);
        assert_eq!(a.count(), 3);
        assert_eq!(a.summary().max, 300);
    }
}
