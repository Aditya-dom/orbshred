//! Paired, slot-clustered latency statistics and coverage (Phase 3).
//!
//! ## Matching
//! Key `K = (slot, index, shred_type)`. For each source we take its earliest
//! *valid* arrival of K. A pair (A, B) contributes an observation for K only
//! when both sources have a valid arrival, the two stamps are in the same
//! clock domain (`Compat::Exact`), and neither stamp falls in a clock
//! discontinuity window. Everything excluded is counted by reason.
//!
//! ## Sign convention (used everywhere in orbshred)
//! `Δ = t_A − t_B`. **Negative ⇒ A received the shred first.** Because both
//! stamps refer to the same shred, the unknown leader send time cancels:
//! `t_A − t_B = L_A − L_B`.
//!
//! ## Inference
//! Shreds within a slot share a leader, a network path state and an FEC
//! batch, so they are not independent. We report:
//! - `naive_iid_ci_mean`: Student-t interval treating shreds as independent
//!   (shown for comparison only — it is too narrow under clustering);
//! - `cluster_robust_ci_mean`: CR1 sandwich SE with slots as clusters, t with
//!   G−1 df (analytic);
//! - `bootstrap`: slot-cluster bootstrap (resample slots with replacement),
//!   percentile CIs for the mean, the median and A's win rate;
//! - `sign_flip_p_*`: slot-level sign-flip randomisation test of "no
//!   systematic difference" (H0: each slot's summed Δ is symmetric about 0),
//!   for the mean and for wins−losses (a clustered sign test).
//!
//! ## Coverage (kept separate)
//! The reference universe is every key with at least one valid arrival from
//! any shred source. Coverage is computed on that universe, never on the
//! matched sample. Shreds no source received are invisible to this tool.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use crate::clock::{compat, ClockDomain, Compat, DomainKind};
use crate::registry::{Registry, SourceId};
use crate::rng::{derive_seed, Rng};
use crate::shred::{ShredKey, ShredType, Validity};

pub const SIGN_CONVENTION: &str = "delta = t_a - t_b (ns); negative => a received the shred first";

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct AnalysisCfg {
    pub bootstrap_reps: u32,
    pub sign_flip_reps: u32,
    pub seed: u64,
    pub ci_level: f64,
    /// Minimum matched shreds in a slot for it to count in slot stability.
    pub min_slot_obs: usize,
    /// Worker threads for the bootstrap (0 = available parallelism). The
    /// result does not depend on this.
    #[serde(skip)]
    pub threads: usize,
}

impl Default for AnalysisCfg {
    fn default() -> Self {
        AnalysisCfg { bootstrap_reps: 10_000, sign_flip_reps: 10_000, seed: 0x0b5_5eed, ci_level: 0.95, min_slot_obs: 5, threads: 0 }
    }
}

pub struct AnalysisInput<'a> {
    pub registry: &'a Registry,
    pub sources: &'a [(SourceId, String)],
    pub entry_sources: &'a [(SourceId, String)],
    pub suspect_windows: &'a [(i64, i64)],
    pub leader_of_slot: Option<&'a HashMap<u64, String>>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Output types
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SourceCoverage {
    pub source: String,
    pub observed_valid: u64,
    pub observed_any: u64,
    pub coverage: f64,
    pub unique_only: u64,
    pub missing: u64,
    pub arrivals_total: u64,
    pub arrivals_valid: u64,
    pub duplicate_arrivals: u64,
    pub duplicate_rate: f64,
    /// Keys this source delivered only invalid copies of.
    pub invalid_only_keys: u64,
    /// Arrival counts by clock domain.
    pub arrivals_by_clock: BTreeMap<String, u64>,
    pub coverage_data: f64,
    pub coverage_code: f64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PairCoverage {
    pub a: String,
    pub b: String,
    pub both: u64,
    pub a_only: u64,
    pub b_only: u64,
    pub neither: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Coverage {
    pub universe_definition: &'static str,
    pub universe: u64,
    pub universe_data: u64,
    pub universe_code: u64,
    pub keys_any_validity: u64,
    pub slots: u64,
    pub by_source: Vec<SourceCoverage>,
    pub pairwise: Vec<PairCoverage>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Bootstrap {
    pub reps: u32,
    pub seed: u64,
    pub ci_mean: [f64; 2],
    pub ci_median: [f64; 2],
    pub ci_win_rate_a: [f64; 2],
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SlotStability {
    pub slots_with_min_obs: u64,
    pub min_obs: usize,
    pub frac_slots_a_ahead: f64,
    pub frac_slots_b_ahead: f64,
    pub frac_slots_tied: f64,
    pub per_slot_median_p10: f64,
    pub per_slot_median_p50: f64,
    pub per_slot_median_p90: f64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Stratum {
    pub label: String,
    pub matched_count: u64,
    pub slots: u64,
    pub mean_delta_ns: f64,
    pub median_delta_ns: f64,
    pub p95_delta_ns: f64,
    pub p99_delta_ns: f64,
    pub win_rate_a: f64,
    pub win_rate_b: f64,
    pub cluster_robust_ci_mean: Option<[f64; 2]>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Strata {
    pub by_shred_type: Vec<Stratum>,
    /// Slots split into terciles of total arrivals per slot (all sources).
    pub by_congestion: Vec<Stratum>,
    pub congestion_cutpoints_arrivals_per_slot: [u64; 2],
    pub by_leader: Vec<Stratum>,
    pub by_leader_note: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PairStats {
    pub a: String,
    pub b: String,
    pub sign_convention: &'static str,
    pub clock: String,
    pub both_valid: u64,
    pub excluded_incompatible_clock: u64,
    pub excluded_converted_clock: u64,
    pub excluded_clock_suspect: u64,
    pub matched_count: u64,
    pub slots: u64,
    pub mean_delta_ns: f64,
    pub sd_delta_ns: f64,
    pub median_delta_ns: f64,
    pub p1_delta_ns: f64,
    pub p5_delta_ns: f64,
    pub p10_delta_ns: f64,
    pub p25_delta_ns: f64,
    pub p75_delta_ns: f64,
    pub p90_delta_ns: f64,
    pub p95_delta_ns: f64,
    pub p99_delta_ns: f64,
    pub min_delta_ns: f64,
    pub max_delta_ns: f64,
    pub win_rate_a: f64,
    pub win_rate_b: f64,
    pub tie_rate: f64,
    pub ci_level: f64,
    pub naive_iid_ci_mean: Option<[f64; 2]>,
    pub cluster_robust_se_ns: Option<f64>,
    pub cluster_robust_ci_mean: Option<[f64; 2]>,
    /// (cluster-robust SE / naive SE)²: how much clustering inflates variance.
    pub design_effect: Option<f64>,
    pub bootstrap: Option<Bootstrap>,
    pub sign_flip_p_mean: Option<f64>,
    pub sign_flip_p_winloss: Option<f64>,
    pub slot_stability: Option<SlotStability>,
    pub strata: Option<Strata>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SlotLevelPair {
    pub entry_source: String,
    pub shred_source: String,
    pub definition: &'static str,
    pub clock: String,
    pub slots: u64,
    pub mean_delta_ns: f64,
    pub median_delta_ns: f64,
    pub p90_delta_ns: f64,
    pub p99_delta_ns: f64,
    pub bootstrap_ci_median: Option<[f64; 2]>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SourceLag {
    pub source: String,
    pub definition: &'static str,
    pub count: u64,
    pub p50_ns: f64,
    pub p90_ns: f64,
    pub p99_ns: f64,
    pub p999_ns: f64,
    pub max_ns: f64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Analysis {
    pub config: AnalysisCfg,
    pub coverage: Coverage,
    pub pairwise: Vec<PairStats>,
    pub lag_vs_first_valid: Vec<SourceLag>,
    pub slot_level: Vec<SlotLevelPair>,
    pub arrivals_in_clock_suspect_windows: u64,
}

// ─────────────────────────────────────────────────────────────────────────────
// Table of earliest valid arrivals
// ─────────────────────────────────────────────────────────────────────────────

const MISSING: i64 = i64::MIN;

struct Table {
    keys: Vec<ShredKey>,
    s: usize,
    /// keys.len() × s: earliest valid arrival, MISSING if none.
    t: Vec<i64>,
    /// Domain index into `domains` for each cell.
    d: Vec<u8>,
    suspect: Vec<bool>,
    domains: Vec<ClockDomain>,
    slot_arrivals: BTreeMap<u64, u64>,
}

fn in_windows(t: i64, w: &[(i64, i64)]) -> bool {
    w.iter().any(|(a, b)| t >= *a && t <= *b)
}

fn build(input: &AnalysisInput, cov: &mut Coverage, suspect_count: &mut u64) -> Table {
    let s = input.sources.len();
    let idx_of: HashMap<SourceId, usize> = input.sources.iter().enumerate().map(|(i, (id, _))| (*id, i)).collect();
    let mut keys: Vec<ShredKey> = input.registry.shreds.iter().map(|e| *e.key()).collect();
    keys.sort_by_key(|k| (k.slot, k.shred_type, k.index));

    let n = keys.len();
    let mut t = vec![MISSING; n * s];
    let mut d = vec![0u8; n * s];
    let mut suspect = vec![false; n * s];
    let mut domains: Vec<ClockDomain> = Vec::new();
    let mut slot_arrivals: BTreeMap<u64, u64> = BTreeMap::new();

    let mut per = vec![
        SourceCoverage {
            source: String::new(),
            observed_valid: 0,
            observed_any: 0,
            coverage: 0.0,
            unique_only: 0,
            missing: 0,
            arrivals_total: 0,
            arrivals_valid: 0,
            duplicate_arrivals: 0,
            duplicate_rate: 0.0,
            invalid_only_keys: 0,
            arrivals_by_clock: BTreeMap::new(),
            coverage_data: 0.0,
            coverage_code: 0.0,
        };
        s
    ];
    for (i, (_, name)) in input.sources.iter().enumerate() {
        per[i].source = name.clone();
    }
    let mut obs_valid_by_type = vec![[0u64; 2]; s];
    let (mut universe, mut u_data, mut u_code, mut any_keys) = (0u64, 0u64, 0u64, 0u64);

    let mut any_cnt = vec![0u64; s];
    let mut valid_cnt = vec![0u64; s];
    for (row, key) in keys.iter().enumerate() {
        let rec = input.registry.shreds.get(key).expect("key from registry");
        any_cnt.iter_mut().for_each(|x| *x = 0);
        valid_cnt.iter_mut().for_each(|x| *x = 0);
        *slot_arrivals.entry(key.slot).or_default() += rec.arrivals.len() as u64;
        for a in &rec.arrivals {
            let Some(&i) = idx_of.get(&a.source) else { continue };
            any_cnt[i] += 1;
            *per[i].arrivals_by_clock.entry(a.domain.label()).or_default() += 1;
            if a.validity != Validity::Valid {
                continue;
            }
            valid_cnt[i] += 1;
            let cell = row * s + i;
            if t[cell] == MISSING || a.t_ns < t[cell] {
                t[cell] = a.t_ns;
                let di = match domains.iter().position(|x| *x == a.domain) {
                    Some(p) => p,
                    None => {
                        domains.push(a.domain);
                        domains.len() - 1
                    }
                };
                d[cell] = di as u8;
            }
        }
        let mut n_valid_sources = 0;
        let mut last_valid = 0;
        let mut any_source = false;
        for i in 0..s {
            if any_cnt[i] > 0 {
                any_source = true;
                per[i].observed_any += 1;
                per[i].arrivals_total += any_cnt[i];
                per[i].arrivals_valid += valid_cnt[i];
                per[i].duplicate_arrivals += any_cnt[i] - 1;
                if valid_cnt[i] == 0 {
                    per[i].invalid_only_keys += 1;
                }
            }
            if valid_cnt[i] > 0 {
                n_valid_sources += 1;
                last_valid = i;
                per[i].observed_valid += 1;
                obs_valid_by_type[i][(key.shred_type == ShredType::Code) as usize] += 1;
                let cell = row * s + i;
                if domains[d[cell] as usize].kind == DomainKind::KernelRealtime && in_windows(t[cell], input.suspect_windows) {
                    suspect[cell] = true;
                    *suspect_count += 1;
                }
            }
        }
        if any_source {
            any_keys += 1;
        }
        if n_valid_sources > 0 {
            universe += 1;
            match key.shred_type {
                ShredType::Data => u_data += 1,
                ShredType::Code => u_code += 1,
            }
            if n_valid_sources == 1 {
                per[last_valid].unique_only += 1;
            }
        }
    }
    let frac = |a: u64, b: u64| if b == 0 { 0.0 } else { a as f64 / b as f64 };
    for (i, p) in per.iter_mut().enumerate() {
        p.coverage = frac(p.observed_valid, universe);
        p.missing = universe - p.observed_valid;
        p.duplicate_rate = frac(p.duplicate_arrivals, p.arrivals_total);
        p.coverage_data = frac(obs_valid_by_type[i][0], u_data);
        p.coverage_code = frac(obs_valid_by_type[i][1], u_code);
    }
    // Pairwise coverage on the valid universe.
    let mut pairwise = Vec::new();
    for a in 0..s {
        for b in (a + 1)..s {
            let (mut both, mut ao, mut bo, mut neither) = (0u64, 0u64, 0u64, 0u64);
            for row in 0..n {
                let (ha, hb) = (t[row * s + a] != MISSING, t[row * s + b] != MISSING);
                let any_valid = (0..s).any(|i| t[row * s + i] != MISSING);
                if !any_valid {
                    continue;
                }
                match (ha, hb) {
                    (true, true) => both += 1,
                    (true, false) => ao += 1,
                    (false, true) => bo += 1,
                    (false, false) => neither += 1,
                }
            }
            pairwise.push(PairCoverage {
                a: input.sources[a].1.clone(),
                b: input.sources[b].1.clone(),
                both,
                a_only: ao,
                b_only: bo,
                neither,
            });
        }
    }
    *cov = Coverage {
        universe_definition: "keys (slot, index, shred_type) with >=1 valid arrival from any shred source",
        universe,
        universe_data: u_data,
        universe_code: u_code,
        keys_any_validity: any_keys,
        slots: slot_arrivals.len() as u64,
        by_source: per,
        pairwise,
    };
    Table { keys, s, t, d, suspect, domains, slot_arrivals }
}

// ─────────────────────────────────────────────────────────────────────────────
// Statistics helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Nearest-rank percentile on a sorted slice (p in [0, 1]).
fn pct(sorted: &[i64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 * p).ceil() as usize).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)] as f64
}

fn pct_f(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 * p).ceil() as usize).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

fn ln_gamma(x: f64) -> f64 {
    // Lanczos approximation (g = 7, n = 9).
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        let pi = std::f64::consts::PI;
        return (pi / (pi * x).sin()).ln() - ln_gamma(1.0 - x);
    }
    let x = x - 1.0;
    let mut a = C[0];
    let t = x + 7.5;
    for (i, c) in C.iter().enumerate().skip(1) {
        a += c / (x + i as f64);
    }
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + a.ln()
}

/// Continued fraction for the incomplete beta function (Numerical Recipes).
fn betacf(a: f64, b: f64, x: f64) -> f64 {
    let (qab, qap, qam) = (a + b, a + 1.0, a - 1.0);
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < 1e-300 {
        d = 1e-300;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..300 {
        let m = m as f64;
        let m2 = 2.0 * m;
        let aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < 1e-300 {
            d = 1e-300;
        }
        c = 1.0 + aa / c;
        if c.abs() < 1e-300 {
            c = 1e-300;
        }
        d = 1.0 / d;
        h *= d * c;
        let aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < 1e-300 {
            d = 1e-300;
        }
        c = 1.0 + aa / c;
        if c.abs() < 1e-300 {
            c = 1e-300;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < 1e-14 {
            break;
        }
    }
    h
}

/// Regularized incomplete beta I_x(a, b).
fn betai(a: f64, b: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let bt = (ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln()).exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        bt * betacf(a, b, x) / a
    } else {
        1.0 - bt * betacf(b, a, 1.0 - x) / b
    }
}

/// Student-t CDF.
fn t_cdf(t: f64, df: f64) -> f64 {
    let x = df / (df + t * t);
    let tail = 0.5 * betai(df / 2.0, 0.5, x);
    if t >= 0.0 { 1.0 - tail } else { tail }
}

/// Student-t quantile by bisection on the CDF (|error| < 1e-9).
pub fn t_quantile(p: f64, df: f64) -> f64 {
    if df > 1e7 {
        // effectively normal
        return t_quantile(p, 1e7);
    }
    let (mut lo, mut hi) = (-1e4, 1e4);
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if t_cdf(mid, df) < p {
            lo = mid;
        } else {
            hi = mid;
        }
        if hi - lo < 1e-10 {
            break;
        }
    }
    0.5 * (lo + hi)
}

struct Group {
    slot: u64,
    sum: f64,
    n: u32,
    wins: u32,
    losses: u32,
    sorted: Vec<i64>,
}

#[derive(Clone, Copy)]
struct Obs {
    slot: u64,
    ty: ShredType,
    delta: i64,
}

fn groups_of(obs: &[Obs]) -> Vec<Group> {
    let mut out: Vec<Group> = Vec::new();
    for o in obs {
        if out.last().map(|g| g.slot) != Some(o.slot) {
            out.push(Group { slot: o.slot, sum: 0.0, n: 0, wins: 0, losses: 0, sorted: Vec::new() });
        }
        let g = out.last_mut().unwrap();
        g.sum += o.delta as f64;
        g.n += 1;
        if o.delta < 0 {
            g.wins += 1;
        } else if o.delta > 0 {
            g.losses += 1;
        }
        g.sorted.push(o.delta);
    }
    for g in &mut out {
        g.sorted.sort_unstable();
    }
    out
}

/// CR1 cluster-robust SE of the mean, slots as clusters.
fn cluster_se(groups: &[Group], mean: f64, n: f64) -> Option<f64> {
    let g = groups.len() as f64;
    if groups.len() < 2 {
        return None;
    }
    let ss: f64 = groups.iter().map(|gr| (gr.sum - gr.n as f64 * mean).powi(2)).sum();
    Some(((g / (g - 1.0)) * ss).sqrt() / n)
}

fn basic(obs: &[Obs]) -> (Vec<i64>, f64, f64, f64, f64, f64) {
    let mut v: Vec<i64> = obs.iter().map(|o| o.delta).collect();
    v.sort_unstable();
    let n = v.len() as f64;
    let mean = v.iter().map(|x| *x as f64).sum::<f64>() / n.max(1.0);
    let sd = if v.len() > 1 { (v.iter().map(|x| (*x as f64 - mean).powi(2)).sum::<f64>() / (n - 1.0)).sqrt() } else { 0.0 };
    let wins = v.iter().filter(|x| **x < 0).count() as f64 / n.max(1.0);
    let losses = v.iter().filter(|x| **x > 0).count() as f64 / n.max(1.0);
    (v, n, mean, sd, wins, losses)
}

fn stratum(label: String, obs: &[Obs], ci_level: f64) -> Stratum {
    let groups = groups_of(obs);
    let (v, n, mean, _sd, wa, wb) = basic(obs);
    let ci = cluster_se(&groups, mean, n).map(|se| {
        let tq = t_quantile(0.5 + ci_level / 2.0, groups.len() as f64 - 1.0);
        [mean - tq * se, mean + tq * se]
    });
    Stratum {
        label,
        matched_count: v.len() as u64,
        slots: groups.len() as u64,
        mean_delta_ns: mean,
        median_delta_ns: pct(&v, 0.5),
        p95_delta_ns: pct(&v, 0.95),
        p99_delta_ns: pct(&v, 0.99),
        win_rate_a: wa,
        win_rate_b: wb,
        cluster_robust_ci_mean: ci,
    }
}

/// Weighted lower median over slot groups with multiplicities `m`.
fn weighted_median(groups: &[Group], active: &[(usize, u32)], values: &[i64], total: u64) -> i64 {
    let target = total.div_ceil(2);
    let count_le = |v: i64| -> u64 {
        active.iter().map(|&(g, m)| m as u64 * groups[g].sorted.partition_point(|x| *x <= v) as u64).sum()
    };
    let (mut lo, mut hi) = (0usize, values.len() - 1);
    while lo < hi {
        let mid = (lo + hi) / 2;
        if count_le(values[mid]) >= target {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    values[lo]
}

struct BootOut {
    means: Vec<f64>,
    medians: Vec<f64>,
    wins: Vec<f64>,
}

fn bootstrap(groups: &[Group], reps: u32, seed: u64, pair_tag: u64, threads: usize) -> BootOut {
    let g = groups.len();
    let mut values: Vec<i64> = groups.iter().flat_map(|gr| gr.sorted.iter().copied()).collect();
    values.sort_unstable();
    values.dedup();
    let reps = reps as usize;
    let threads = if threads == 0 { std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) } else { threads }.clamp(1, 64);
    let chunk = reps.div_ceil(threads);
    let mut out = BootOut { means: vec![0.0; reps], medians: vec![0.0; reps], wins: vec![0.0; reps] };
    std::thread::scope(|scope| {
        let mut rest_m = out.means.as_mut_slice();
        let mut rest_md = out.medians.as_mut_slice();
        let mut rest_w = out.wins.as_mut_slice();
        let mut start = 0usize;
        while start < reps {
            let len = chunk.min(reps - start);
            let (m, r1) = rest_m.split_at_mut(len);
            let (md, r2) = rest_md.split_at_mut(len);
            let (w, r3) = rest_w.split_at_mut(len);
            rest_m = r1;
            rest_md = r2;
            rest_w = r3;
            let values = &values;
            scope.spawn(move || {
                let mut mult = vec![0u32; g];
                let mut active: Vec<(usize, u32)> = Vec::with_capacity(g);
                for k in 0..len {
                    let rep = (start + k) as u64;
                    let mut rng = Rng::new(derive_seed(&[seed, pair_tag, rep]));
                    for _ in 0..g {
                        mult[rng.below(g as u64) as usize] += 1;
                    }
                    active.clear();
                    let (mut sum, mut n, mut wins) = (0.0f64, 0u64, 0u64);
                    for (gi, c) in mult.iter_mut().enumerate() {
                        if *c > 0 {
                            let gr = &groups[gi];
                            sum += *c as f64 * gr.sum;
                            n += *c as u64 * gr.n as u64;
                            wins += *c as u64 * gr.wins as u64;
                            active.push((gi, *c));
                            *c = 0;
                        }
                    }
                    m[k] = sum / n as f64;
                    w[k] = wins as f64 / n as f64;
                    md[k] = weighted_median(groups, &active, values, n) as f64;
                }
            });
            start += len;
        }
    });
    out
}

fn ci_from(mut v: Vec<f64>, level: f64) -> [f64; 2] {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let a = (1.0 - level) / 2.0;
    let lo_idx = ((v.len() as f64) * a).floor() as usize;
    let hi_idx = (((v.len() as f64) * (1.0 - a)).ceil() as usize).saturating_sub(1);
    [v[lo_idx.min(v.len() - 1)], v[hi_idx.min(v.len() - 1)]]
}

/// Slot-level sign-flip randomisation test of H0 "summed per-slot values
/// are symmetric about 0". Returns the two-sided p-value.
fn sign_flip(per_slot: &[f64], reps: u32, seed: u64, tag: u64) -> Option<f64> {
    if per_slot.len() < 2 || reps == 0 {
        return None;
    }
    let obs: f64 = per_slot.iter().sum::<f64>().abs();
    let mut rng = Rng::new(derive_seed(&[seed, tag, 0x5167]));
    let mut ge = 0u64;
    for _ in 0..reps {
        let mut s = 0.0;
        for v in per_slot {
            if rng.coin() {
                s += v;
            } else {
                s -= v;
            }
        }
        if s.abs() >= obs - 1e-9 * obs.max(1.0) {
            ge += 1;
        }
    }
    Some((1 + ge) as f64 / (1 + reps as u64) as f64)
}

// ─────────────────────────────────────────────────────────────────────────────
// Analysis
// ─────────────────────────────────────────────────────────────────────────────

fn congestion_buckets(slot_arrivals: &BTreeMap<u64, u64>) -> ([u64; 2], HashMap<u64, usize>) {
    let mut v: Vec<u64> = slot_arrivals.values().copied().collect();
    v.sort_unstable();
    if v.is_empty() {
        return ([0, 0], HashMap::new());
    }
    let c1 = v[(v.len() - 1) / 3];
    let c2 = v[(2 * (v.len() - 1)) / 3];
    let map = slot_arrivals
        .iter()
        .map(|(s, a)| (*s, if *a <= c1 { 0 } else if *a <= c2 { 1 } else { 2 }))
        .collect();
    ([c1, c2], map)
}

pub fn analyze(input: &AnalysisInput, cfg: &AnalysisCfg) -> Analysis {
    let mut coverage = Coverage {
        universe_definition: "",
        universe: 0,
        universe_data: 0,
        universe_code: 0,
        keys_any_validity: 0,
        slots: 0,
        by_source: vec![],
        pairwise: vec![],
    };
    let mut suspect_count = 0u64;
    let tab = build(input, &mut coverage, &mut suspect_count);
    let s = tab.s;
    let (cuts, bucket_of_slot) = congestion_buckets(&tab.slot_arrivals);
    let tq = |df: f64| t_quantile(0.5 + cfg.ci_level / 2.0, df);

    let mut pairwise = Vec::new();
    let mut pair_tag = 0u64;
    for a in 0..s {
        for b in (a + 1)..s {
            pair_tag += 1;
            let (mut both, mut inc, mut conv, mut susp) = (0u64, 0u64, 0u64, 0u64);
            let mut obs: Vec<Obs> = Vec::new();
            let mut clock_label: Option<String> = None;
            for (row, key) in tab.keys.iter().enumerate() {
                let (ca, cb) = (row * s + a, row * s + b);
                if tab.t[ca] == MISSING || tab.t[cb] == MISSING {
                    continue;
                }
                both += 1;
                let (da, db) = (tab.domains[tab.d[ca] as usize], tab.domains[tab.d[cb] as usize]);
                match compat(da, db) {
                    Compat::Exact => {}
                    Compat::Converted => {
                        conv += 1;
                        continue;
                    }
                    Compat::Incompatible => {
                        inc += 1;
                        continue;
                    }
                }
                if tab.suspect[ca] || tab.suspect[cb] {
                    susp += 1;
                    continue;
                }
                if clock_label.is_none() {
                    clock_label = Some(da.label());
                } else if clock_label.as_deref() != Some(da.label().as_str()) {
                    clock_label = Some("mixed (each pair same-domain)".into());
                }
                obs.push(Obs { slot: key.slot, ty: key.shred_type, delta: tab.t[ca] - tab.t[cb] });
            }
            let groups = groups_of(&obs);
            let (v, n, mean, sd, wa, wb) = basic(&obs);
            let nn = v.len();
            let naive = if nn >= 2 {
                let se = sd / n.sqrt();
                let q = tq(n - 1.0);
                Some([mean - q * se, mean + q * se])
            } else {
                None
            };
            let cr_se = cluster_se(&groups, mean, n);
            let cr_ci = cr_se.map(|se| {
                let q = tq(groups.len() as f64 - 1.0);
                [mean - q * se, mean + q * se]
            });
            let deff = match (cr_se, nn >= 2 && sd > 0.0) {
                (Some(cr), true) => Some((cr / (sd / n.sqrt())).powi(2)),
                _ => None,
            };
            let boot = if groups.len() >= 2 && cfg.bootstrap_reps > 0 {
                let bo = bootstrap(&groups, cfg.bootstrap_reps, cfg.seed, pair_tag, cfg.threads);
                Some(Bootstrap {
                    reps: cfg.bootstrap_reps,
                    seed: cfg.seed,
                    ci_mean: ci_from(bo.means, cfg.ci_level),
                    ci_median: ci_from(bo.medians, cfg.ci_level),
                    ci_win_rate_a: ci_from(bo.wins, cfg.ci_level),
                })
            } else {
                None
            };
            let slot_sums: Vec<f64> = groups.iter().map(|g| g.sum).collect();
            let slot_wl: Vec<f64> = groups.iter().map(|g| g.wins as f64 - g.losses as f64).collect();
            let p_mean = sign_flip(&slot_sums, cfg.sign_flip_reps, cfg.seed, pair_tag);
            let p_wl = sign_flip(&slot_wl, cfg.sign_flip_reps, cfg.seed, pair_tag ^ 0xffff);

            let stability = {
                let meds: Vec<i64> = groups
                    .iter()
                    .filter(|g| g.sorted.len() >= cfg.min_slot_obs)
                    .map(|g| g.sorted[(g.sorted.len() - 1) / 2])
                    .collect();
                if meds.is_empty() {
                    None
                } else {
                    let k = meds.len() as f64;
                    let mut mf: Vec<f64> = meds.iter().map(|x| *x as f64).collect();
                    mf.sort_by(|x, y| x.partial_cmp(y).unwrap());
                    Some(SlotStability {
                        slots_with_min_obs: meds.len() as u64,
                        min_obs: cfg.min_slot_obs,
                        frac_slots_a_ahead: meds.iter().filter(|x| **x < 0).count() as f64 / k,
                        frac_slots_b_ahead: meds.iter().filter(|x| **x > 0).count() as f64 / k,
                        frac_slots_tied: meds.iter().filter(|x| **x == 0).count() as f64 / k,
                        per_slot_median_p10: pct_f(&mf, 0.10),
                        per_slot_median_p50: pct_f(&mf, 0.50),
                        per_slot_median_p90: pct_f(&mf, 0.90),
                    })
                }
            };

            let strata = if nn > 0 {
                let by_type = [ShredType::Data, ShredType::Code]
                    .iter()
                    .map(|ty| {
                        let o: Vec<Obs> = obs.iter().filter(|x| x.ty == *ty).copied().collect();
                        stratum(ty.to_string(), &o, cfg.ci_level)
                    })
                    .filter(|st| st.matched_count > 0)
                    .collect();
                let by_cong = ["low", "mid", "high"]
                    .iter()
                    .enumerate()
                    .map(|(bi, lbl)| {
                        let o: Vec<Obs> = obs.iter().filter(|x| bucket_of_slot.get(&x.slot) == Some(&bi)).copied().collect();
                        stratum(lbl.to_string(), &o, cfg.ci_level)
                    })
                    .filter(|st| st.matched_count > 0)
                    .collect();
                let (by_leader, note) = match input.leader_of_slot {
                    None => (vec![], "no leader schedule available (configure rpc_url or analysis.leader_schedule)".to_string()),
                    Some(map) => {
                        let mut per: BTreeMap<String, Vec<Obs>> = BTreeMap::new();
                        for o in &obs {
                            let l = map.get(&o.slot).cloned().unwrap_or_else(|| "unknown".into());
                            per.entry(l).or_default().push(*o);
                        }
                        let mut v: Vec<Stratum> = per.into_iter().map(|(l, o)| stratum(l, &o, cfg.ci_level)).collect();
                        v.sort_by(|x, y| y.matched_count.cmp(&x.matched_count).then(x.label.cmp(&y.label)));
                        let note = format!("{} leaders; top 20 by matched count shown", v.len());
                        v.truncate(20);
                        (v, note)
                    }
                };
                Some(Strata {
                    by_shred_type: by_type,
                    by_congestion: by_cong,
                    congestion_cutpoints_arrivals_per_slot: cuts,
                    by_leader,
                    by_leader_note: note,
                })
            } else {
                None
            };

            pairwise.push(PairStats {
                a: input.sources[a].1.clone(),
                b: input.sources[b].1.clone(),
                sign_convention: SIGN_CONVENTION,
                clock: clock_label.unwrap_or_else(|| "none".into()),
                both_valid: both,
                excluded_incompatible_clock: inc,
                excluded_converted_clock: conv,
                excluded_clock_suspect: susp,
                matched_count: nn as u64,
                slots: groups.len() as u64,
                mean_delta_ns: mean,
                sd_delta_ns: sd,
                median_delta_ns: pct(&v, 0.5),
                p1_delta_ns: pct(&v, 0.01),
                p5_delta_ns: pct(&v, 0.05),
                p10_delta_ns: pct(&v, 0.10),
                p25_delta_ns: pct(&v, 0.25),
                p75_delta_ns: pct(&v, 0.75),
                p90_delta_ns: pct(&v, 0.90),
                p95_delta_ns: pct(&v, 0.95),
                p99_delta_ns: pct(&v, 0.99),
                min_delta_ns: v.first().copied().unwrap_or(0) as f64,
                max_delta_ns: v.last().copied().unwrap_or(0) as f64,
                win_rate_a: wa,
                win_rate_b: wb,
                tie_rate: if nn > 0 { v.iter().filter(|x| **x == 0).count() as f64 / nn as f64 } else { 0.0 },
                ci_level: cfg.ci_level,
                naive_iid_ci_mean: naive,
                cluster_robust_se_ns: cr_se,
                cluster_robust_ci_mean: cr_ci,
                design_effect: deff,
                bootstrap: boot,
                sign_flip_p_mean: p_mean,
                sign_flip_p_winloss: p_wl,
                slot_stability: stability,
                strata,
            });
        }
    }

    // Per-source lag behind the earliest valid arrival among sources in the
    // same clock domain (tail behaviour).
    let mut lag_vs_first_valid = Vec::new();
    for i in 0..s {
        let mut lags: Vec<i64> = Vec::new();
        for row in 0..tab.keys.len() {
            let ci = row * s + i;
            if tab.t[ci] == MISSING || tab.suspect[ci] {
                continue;
            }
            let di = tab.d[ci];
            let best = (0..s)
                .filter(|j| tab.t[row * s + j] != MISSING && tab.d[row * s + j] == di && !tab.suspect[row * s + j])
                .map(|j| tab.t[row * s + j])
                .min()
                .unwrap();
            lags.push(tab.t[ci] - best);
        }
        lags.sort_unstable();
        lag_vs_first_valid.push(SourceLag {
            source: input.sources[i].1.clone(),
            definition: "this source's earliest valid arrival minus the earliest valid arrival of any source in the same clock domain",
            count: lags.len() as u64,
            p50_ns: pct(&lags, 0.5),
            p90_ns: pct(&lags, 0.9),
            p99_ns: pct(&lags, 0.99),
            p999_ns: pct(&lags, 0.999),
            max_ns: lags.last().copied().unwrap_or(0) as f64,
        });
    }

    // Slot-level pairing for entry sources (Yellowstone, Jito entries).
    let mut slot_level = Vec::new();
    if !input.entry_sources.is_empty() {
        // first valid shred per (slot, source) with its domain
        let mut first_in_slot: BTreeMap<(u64, usize), (i64, ClockDomain)> = BTreeMap::new();
        for (row, key) in tab.keys.iter().enumerate() {
            for i in 0..s {
                let c = row * s + i;
                if tab.t[c] == MISSING {
                    continue;
                }
                let e = first_in_slot.entry((key.slot, i)).or_insert((tab.t[c], tab.domains[tab.d[c] as usize]));
                if tab.t[c] < e.0 {
                    *e = (tab.t[c], tab.domains[tab.d[c] as usize]);
                }
            }
        }
        for (eid, ename) in input.entry_sources {
            for (si, (_, sname)) in input.sources.iter().enumerate() {
                let mut obs: Vec<Obs> = Vec::new();
                let mut clocks: Vec<String> = Vec::new();
                for r in input.registry.slots.iter() {
                    let slot = *r.key();
                    let Some(&(_, te, de)) = r.entry_arrivals.iter().find(|(s, _, _)| s == eid) else { continue };
                    let Some(&(ts, ds)) = first_in_slot.get(&(slot, si)) else { continue };
                    if compat(de, ds) == Compat::Incompatible {
                        continue;
                    }
                    let lbl = format!("{} vs {}", de.label(), ds.label());
                    if !clocks.contains(&lbl) {
                        clocks.push(lbl);
                    }
                    obs.push(Obs { slot, ty: ShredType::Data, delta: te - ts });
                }
                if obs.is_empty() {
                    continue;
                }
                obs.sort_by_key(|o| o.slot);
                let groups = groups_of(&obs);
                let (v, _n, mean, _, _, _) = basic(&obs);
                let ci = if groups.len() >= 2 && cfg.bootstrap_reps > 0 {
                    let bo = bootstrap(&groups, cfg.bootstrap_reps.min(2_000), cfg.seed, 0x51_07 ^ (eid.0 as u64) << 8 ^ si as u64, cfg.threads);
                    Some(ci_from(bo.medians, cfg.ci_level))
                } else {
                    None
                };
                clocks.sort();
                slot_level.push(SlotLevelPair {
                    entry_source: ename.clone(),
                    shred_source: sname.clone(),
                    definition: "per slot: entry-source event time minus this shred source's first valid shred of the slot; positive => the shred source saw the slot first. Kernel vs userspace stamps: biased by kernel->user wakeup latency",
                    clock: clocks.join(", "),
                    slots: v.len() as u64,
                    mean_delta_ns: mean,
                    median_delta_ns: pct(&v, 0.5),
                    p90_delta_ns: pct(&v, 0.9),
                    p99_delta_ns: pct(&v, 0.99),
                    bootstrap_ci_median: ci,
                });
            }
        }
    }

    Analysis {
        config: cfg.clone(),
        coverage,
        pairwise,
        lag_vs_first_valid,
        slot_level,
        arrivals_in_clock_suspect_windows: suspect_count,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::ShredEvent;

    fn key(slot: u64, index: u32) -> ShredKey {
        ShredKey { slot, index, shred_type: if index % 2 == 0 { ShredType::Data } else { ShredType::Code } }
    }

    fn rec(reg: &Registry, src: u32, k: ShredKey, t: i64, v: Validity, d: ClockDomain) {
        reg.record_shred(ShredEvent { source: SourceId(src), key: k, t_ns: t, domain: d, user_t_ns: i64::MIN, validity: v });
    }

    fn srcs(n: u32) -> Vec<(SourceId, String)> {
        (0..n).map(|i| (SourceId(i), format!("S{i}"))).collect()
    }

    fn small_cfg() -> AnalysisCfg {
        AnalysisCfg { bootstrap_reps: 500, sign_flip_reps: 500, threads: 2, ..Default::default() }
    }

    fn run(reg: &Registry, n: u32, windows: &[(i64, i64)]) -> Analysis {
        let s = srcs(n);
        analyze(&AnalysisInput { registry: reg, sources: &s, entry_sources: &[], suspect_windows: windows, leader_of_slot: None }, &small_cfg())
    }

    #[test]
    fn t_quantiles_match_tables() {
        // Reference values (two-sided 95%): df=1 12.706, 2 4.303, 5 2.571, 30 2.042, ∞ 1.960
        for (df, want) in [(1.0, 12.706), (2.0, 4.303), (5.0, 2.571), (30.0, 2.042), (1e6, 1.960)] {
            let got = t_quantile(0.975, df);
            assert!((got - want).abs() < 2e-3, "df={df} got={got} want={want}");
        }
    }

    #[test]
    fn paired_delta_sign_and_win_rate() {
        let reg = Registry::new();
        // 20 slots × 10 shreds; S0 always 50 ns earlier than S1.
        for slot in 0..20u64 {
            for i in 0..10u32 {
                let base = (slot as i64) * 1_000_000 + i as i64 * 1_000;
                rec(&reg, 0, key(slot, i), base, Validity::Valid, ClockDomain::KERNEL);
                rec(&reg, 1, key(slot, i), base + 50, Validity::Valid, ClockDomain::KERNEL);
            }
        }
        let a = run(&reg, 2, &[]);
        let p = &a.pairwise[0];
        assert_eq!(p.matched_count, 200);
        assert_eq!(p.slots, 20);
        assert_eq!(p.mean_delta_ns, -50.0);
        assert_eq!(p.median_delta_ns, -50.0);
        assert_eq!(p.win_rate_a, 1.0);
        assert_eq!(p.tie_rate, 0.0);
        assert!(p.sign_flip_p_mean.unwrap() < 0.01);
        let st = p.slot_stability.as_ref().unwrap();
        assert_eq!(st.frac_slots_a_ahead, 1.0);
    }

    #[test]
    fn coverage_is_on_the_union_not_the_matched_set() {
        let reg = Registry::new();
        // 100 keys; S0 sees all, S1 sees 70 (+ 5 invalid-only), S2 sees 10 unique keys.
        for i in 0..100u32 {
            rec(&reg, 0, key(1, i), i as i64, Validity::Valid, ClockDomain::KERNEL);
            if i < 70 {
                rec(&reg, 1, key(1, i), i as i64 + 5, Validity::Valid, ClockDomain::KERNEL);
            } else if i < 75 {
                rec(&reg, 1, key(1, i), i as i64 + 5, Validity::BadSignature, ClockDomain::KERNEL);
            }
        }
        for i in 100..110u32 {
            rec(&reg, 2, key(1, i), i as i64, Validity::Valid, ClockDomain::KERNEL);
        }
        rec(&reg, 0, key(1, 0), 99, Validity::Valid, ClockDomain::KERNEL); // a duplicate
        let a = run(&reg, 3, &[]);
        let c = &a.coverage;
        assert_eq!(c.universe, 110);
        assert_eq!(c.by_source[0].observed_valid, 100);
        assert_eq!(c.by_source[1].observed_valid, 70);
        assert_eq!(c.by_source[1].invalid_only_keys, 5);
        assert_eq!(c.by_source[2].unique_only, 10);
        assert_eq!(c.by_source[0].unique_only, 30); // keys 70..100 only S0 has validly
        assert_eq!(c.by_source[0].duplicate_arrivals, 1);
        assert!((c.by_source[1].coverage - 70.0 / 110.0).abs() < 1e-12);
        let p01 = c.pairwise.iter().find(|p| p.a == "S0" && p.b == "S1").unwrap();
        assert_eq!((p01.both, p01.a_only, p01.b_only, p01.neither), (70, 30, 0, 10));
        // Latency uses only the 70 matched keys.
        assert_eq!(a.pairwise[0].matched_count, 70);
    }

    #[test]
    fn mixed_clock_domains_are_excluded_and_counted() {
        let reg = Registry::new();
        for i in 0..10u32 {
            rec(&reg, 0, key(1, i), 100, Validity::Valid, ClockDomain::KERNEL);
            let d = if i < 4 { ClockDomain::USER } else { ClockDomain::KERNEL };
            rec(&reg, 1, key(1, i), 200, Validity::Valid, d);
        }
        let a = run(&reg, 2, &[]);
        let p = &a.pairwise[0];
        assert_eq!(p.both_valid, 10);
        assert_eq!(p.excluded_converted_clock, 4);
        assert_eq!(p.matched_count, 6);
    }

    #[test]
    fn arrivals_in_a_clock_step_window_are_excluded() {
        let reg = Registry::new();
        for i in 0..10u32 {
            let t = i as i64 * 1_000;
            rec(&reg, 0, key(1, i), t, Validity::Valid, ClockDomain::KERNEL);
            rec(&reg, 1, key(1, i), t + 10, Validity::Valid, ClockDomain::KERNEL);
        }
        let a = run(&reg, 2, &[(2_500, 4_500)]); // keys 3 and 4 (t=3000,4000) inside
        let p = &a.pairwise[0];
        assert_eq!(p.excluded_clock_suspect, 2);
        assert_eq!(p.matched_count, 8);
        assert_eq!(a.arrivals_in_clock_suspect_windows, 4);
    }

    #[test]
    fn ties_are_neither_wins_nor_losses() {
        let reg = Registry::new();
        for i in 0..10u32 {
            rec(&reg, 0, key(1, i), 100, Validity::Valid, ClockDomain::KERNEL);
            rec(&reg, 1, key(1, i), if i < 5 { 100 } else { 150 }, Validity::Valid, ClockDomain::KERNEL);
        }
        let p = &run(&reg, 2, &[]).pairwise[0];
        assert_eq!(p.tie_rate, 0.5);
        assert_eq!(p.win_rate_a, 0.5);
        assert_eq!(p.win_rate_b, 0.0);
    }

    #[test]
    fn clustered_ci_is_wider_than_naive_when_slots_shift_together() {
        // Each slot has a common random shift (shared path state): shreds in
        // a slot are strongly correlated. The cluster-robust and bootstrap
        // CIs must be much wider than the iid CI.
        let reg = Registry::new();
        let mut rng = Rng::new(3);
        for slot in 0..40u64 {
            let shift = (rng.normal() * 2_000.0) as i64;
            for i in 0..200u32 {
                let base = slot as i64 * 10_000_000 + i as i64 * 1_000;
                let noise = (rng.normal() * 50.0) as i64;
                rec(&reg, 0, key(slot, i), base, Validity::Valid, ClockDomain::KERNEL);
                rec(&reg, 1, key(slot, i), base + 100 + shift + noise, Validity::Valid, ClockDomain::KERNEL);
            }
        }
        let p = &run(&reg, 2, &[]).pairwise[0];
        let w = |c: [f64; 2]| c[1] - c[0];
        let naive = w(p.naive_iid_ci_mean.unwrap());
        let cr = w(p.cluster_robust_ci_mean.unwrap());
        let boot = w(p.bootstrap.as_ref().unwrap().ci_mean);
        assert!(cr > 5.0 * naive, "naive={naive} cr={cr}");
        assert!(boot > 5.0 * naive, "naive={naive} boot={boot}");
        assert!(p.design_effect.unwrap() > 25.0);
        // the two clustered routes agree to within a factor ~1.5
        assert!(cr / boot < 1.6 && boot / cr < 1.6, "cr={cr} boot={boot}");
    }

    #[test]
    fn bootstrap_is_deterministic_and_thread_count_independent() {
        let reg = Registry::new();
        let mut rng = Rng::new(9);
        for slot in 0..30u64 {
            for i in 0..50u32 {
                let base = slot as i64 * 1_000_000 + i as i64 * 100;
                rec(&reg, 0, key(slot, i), base, Validity::Valid, ClockDomain::KERNEL);
                rec(&reg, 1, key(slot, i), base + (rng.normal() * 300.0) as i64, Validity::Valid, ClockDomain::KERNEL);
            }
        }
        let s = srcs(2);
        let inp = AnalysisInput { registry: &reg, sources: &s, entry_sources: &[], suspect_windows: &[], leader_of_slot: None };
        let mut c1 = small_cfg();
        c1.threads = 1;
        let mut c4 = small_cfg();
        c4.threads = 4;
        let a1 = analyze(&inp, &c1);
        let a4 = analyze(&inp, &c4);
        assert_eq!(a1.pairwise, a4.pairwise);
    }

    #[test]
    fn weighted_median_matches_brute_force() {
        let mut rng = Rng::new(11);
        let obs: Vec<Obs> = (0..300)
            .map(|i| Obs { slot: (i / 17) as u64, ty: ShredType::Data, delta: (rng.normal() * 1000.0) as i64 })
            .collect();
        let groups = groups_of(&obs);
        let mut values: Vec<i64> = obs.iter().map(|o| o.delta).collect();
        values.sort_unstable();
        values.dedup();
        for _ in 0..50 {
            let active: Vec<(usize, u32)> = (0..groups.len()).filter_map(|g| {
                let m = rng.below(3) as u32;
                if m > 0 { Some((g, m)) } else { None }
            }).collect();
            if active.is_empty() {
                continue;
            }
            let mut all: Vec<i64> = Vec::new();
            for &(g, m) in &active {
                for _ in 0..m {
                    all.extend_from_slice(&groups[g].sorted);
                }
            }
            all.sort_unstable();
            let brute = all[(all.len() - 1) / 2];
            let total = all.len() as u64;
            assert_eq!(weighted_median(&groups, &active, &values, total), brute);
        }
    }

    #[test]
    fn sign_flip_does_not_reject_symmetric_noise() {
        let mut rng = Rng::new(5);
        let per_slot: Vec<f64> = (0..200).map(|_| rng.normal()).collect();
        let p = sign_flip(&per_slot, 2_000, 1, 1).unwrap();
        assert!(p > 0.01, "p={p}");
    }
}
