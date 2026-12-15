//! Synthetic shred captures with known ground truth (Phases 3–5).
//!
//! Generates one pcap per simulated delivery path. Every shred of every slot
//! is "emitted" by a fake leader; each source receives it after
//!
//! ```text
//! delay + leader_extra[leader] + (busy slot ? congestion_extra : 0)   (deterministic)
//!       + slot_shift  (one normal draw per slot and source: within-slot correlation)
//!       + jitter      (one normal draw per shred)
//! ```
//!
//! with independent loss, duplicates, record reordering, malformed packets
//! and timestamp quantization (which creates exact ties). `truth.json`
//! carries the expected paired mean Δ for every source pair overall, per
//! leader and per busy/quiet slot, so the statistics can be checked against a
//! known answer.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufWriter;
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::pcapfile::{build_udp_frame, PcapWriter};
use crate::rng::Rng;
use crate::shred::ShredType;

fn d_first_slot() -> u64 {
    300_000_000
}
fn d_slots() -> u64 {
    200
}
fn d_per_slot() -> u32 {
    64
}
fn d_slot_ms() -> u64 {
    400
}
fn d_spacing() -> f64 {
    100.0
}
fn d_start() -> i64 {
    1_765_800_000_000_000_000
}
fn d_leaders() -> Vec<String> {
    vec!["LeaderA".into(), "LeaderB".into(), "LeaderC".into(), "LeaderD".into()]
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SynthSource {
    pub name: String,
    pub port: u16,
    #[serde(default)]
    pub src_ip: String,
    #[serde(default)]
    pub delay_us: f64,
    #[serde(default)]
    pub jitter_us: f64,
    #[serde(default)]
    pub slot_shift_sd_us: f64,
    #[serde(default)]
    pub loss: f64,
    #[serde(default)]
    pub dup: f64,
    #[serde(default)]
    pub reorder: f64,
    #[serde(default)]
    pub malformed: f64,
    /// Round timestamps down to this many ns (1000 = µs pcap). 0 = none.
    #[serde(default)]
    pub quantize_ns: i64,
    #[serde(default)]
    pub leader_extra_us: BTreeMap<String, f64>,
    #[serde(default)]
    pub congestion_extra_us: f64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SynthConfig {
    #[serde(default)]
    pub seed: u64,
    #[serde(default = "d_first_slot")]
    pub first_slot: u64,
    #[serde(default = "d_slots")]
    pub slots: u64,
    #[serde(default = "d_per_slot")]
    pub data_per_slot: u32,
    #[serde(default = "d_per_slot")]
    pub code_per_slot: u32,
    #[serde(default = "d_slot_ms")]
    pub slot_ms: u64,
    #[serde(default = "d_spacing")]
    pub shred_spacing_us: f64,
    #[serde(default = "d_start")]
    pub start_ts_ns: i64,
    #[serde(default = "d_leaders")]
    pub leaders: Vec<String>,
    pub source: Vec<SynthSource>,
}

#[derive(Debug, Clone, Copy)]
pub enum Payload {
    Shred { slot: u64, index: u32, ty: ShredType },
    Garbage { len: usize },
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PairTruth {
    pub a: String,
    pub b: String,
    pub expected_mean_delta_ns: f64,
    pub by_leader: BTreeMap<String, f64>,
    pub busy_slots: f64,
    pub quiet_slots: f64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Truth {
    pub seed: u64,
    pub sign_convention: &'static str,
    pub shreds_emitted: u64,
    pub per_source_records: BTreeMap<String, u64>,
    pub per_source_malformed: BTreeMap<String, u64>,
    pub per_source_lost: BTreeMap<String, u64>,
    pub per_source_dups: BTreeMap<String, u64>,
    pub busy_slot_threshold_shreds: u32,
    pub pairs: Vec<PairTruth>,
}

pub struct SynthOutput {
    /// Per source: records (timestamp ns, payload) in file order.
    pub records: Vec<Vec<(i64, Payload)>>,
    pub leaders: BTreeMap<u64, String>,
    pub truth: Truth,
}

pub fn shred_payload(slot: u64, index: u32, ty: ShredType) -> Vec<u8> {
    let (len, variant) = match ty {
        ShredType::Data => (1203usize, 0x96u8),
        ShredType::Code => (1228usize, 0x66u8),
    };
    let mut b = vec![0u8; len];
    // pseudo-signature so payloads differ
    let mut x = slot.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ index as u64;
    for chunk in b[..64].chunks_mut(8) {
        x = x.rotate_left(13).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    b[64] = variant;
    b[65..73].copy_from_slice(&slot.to_le_bytes());
    b[73..77].copy_from_slice(&index.to_le_bytes());
    b
}

pub fn generate(cfg: &SynthConfig) -> SynthOutput {
    let mut rng = Rng::new(cfg.seed);
    let ns = cfg.source.len();
    let us = |x: f64| (x * 1_000.0) as i64;

    // Pass 1: shred counts per slot (varies 0.5×–1.5×) → busy threshold.
    let counts: Vec<(u32, u32)> = (0..cfg.slots)
        .map(|_| {
            let f = 0.5 + rng.f64();
            (((cfg.data_per_slot as f64) * f).round().max(1.0) as u32, ((cfg.code_per_slot as f64) * f).round().max(1.0) as u32)
        })
        .collect();
    let mut totals: Vec<u32> = counts.iter().map(|(d, c)| d + c).collect();
    totals.sort_unstable();
    let busy_thr = totals[(2 * (totals.len() - 1)) / 3];

    let mut records: Vec<Vec<(i64, Payload)>> = vec![Vec::new(); ns];
    let mut leaders = BTreeMap::new();
    let mut lost = vec![0u64; ns];
    let mut dups = vec![0u64; ns];
    let mut malformed = vec![0u64; ns];
    // expected deterministic delay sums for truth: per pair overall / leader / busy
    let mut det_sum: Vec<f64> = vec![0.0; ns];
    let mut det_by_leader: Vec<BTreeMap<String, (f64, u64)>> = vec![BTreeMap::new(); ns];
    let mut det_busy: Vec<[(f64, u64); 2]> = vec![[(0.0, 0); 2]; ns];
    let mut emitted = 0u64;

    for (k, &(nd, nc)) in counts.iter().enumerate() {
        let slot = cfg.first_slot + k as u64;
        let leader = cfg.leaders[(k / 4) % cfg.leaders.len()].clone();
        leaders.insert(slot, leader.clone());
        let busy = nd + nc > busy_thr;
        let slot_start = cfg.start_ts_ns + k as i64 * cfg.slot_ms as i64 * 1_000_000;
        let shifts: Vec<f64> = cfg.source.iter().map(|s| rng.normal() * s.slot_shift_sd_us).collect();
        let n_total = nd + nc;
        for j in 0..n_total {
            // alternate data / code while both remain
            let (ty, index) = if j < 2 * nd.min(nc) {
                if j % 2 == 0 { (ShredType::Data, j / 2) } else { (ShredType::Code, j / 2) }
            } else if nd > nc {
                (ShredType::Data, j - nc)
            } else {
                (ShredType::Code, j - nd)
            };
            emitted += 1;
            let emit = slot_start + us(j as f64 * cfg.shred_spacing_us + rng.f64() * cfg.shred_spacing_us / 2.0);
            for (si, s) in cfg.source.iter().enumerate() {
                let det = s.delay_us + s.leader_extra_us.get(&leader).copied().unwrap_or(0.0) + if busy { s.congestion_extra_us } else { 0.0 };
                det_sum[si] += det;
                let e = det_by_leader[si].entry(leader.clone()).or_insert((0.0, 0));
                e.0 += det;
                e.1 += 1;
                det_busy[si][busy as usize].0 += det;
                det_busy[si][busy as usize].1 += 1;
                let jitter = rng.normal() * s.jitter_us;
                let loss_draw = rng.f64();
                let dup_draw = rng.f64();
                let mal_draw = rng.f64();
                if loss_draw < s.loss {
                    lost[si] += 1;
                    continue;
                }
                let mut t = emit + us(det + shifts[si] + jitter);
                if s.quantize_ns > 0 {
                    t -= t.rem_euclid(s.quantize_ns);
                }
                records[si].push((t, Payload::Shred { slot, index, ty }));
                if dup_draw < s.dup {
                    dups[si] += 1;
                    records[si].push((t + 30_000, Payload::Shred { slot, index, ty }));
                }
                if mal_draw < s.malformed {
                    malformed[si] += 1;
                    records[si].push((t + 1, Payload::Garbage { len: 200 }));
                }
            }
        }
    }

    // File order: sorted by time, then optional adjacent swaps (reordering).
    for (si, s) in cfg.source.iter().enumerate() {
        let r = &mut records[si];
        r.sort_by_key(|(t, _)| *t);
        if s.reorder > 0.0 {
            let mut i = 0;
            while i + 1 < r.len() {
                if rng.f64() < s.reorder {
                    r.swap(i, i + 1);
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
    }

    let mut pairs = Vec::new();
    for a in 0..ns {
        for b in (a + 1)..ns {
            let mut by_leader = BTreeMap::new();
            for (l, (sa, na)) in &det_by_leader[a] {
                let (sb, _) = det_by_leader[b][l];
                by_leader.insert(l.clone(), (sa - sb) / *na as f64 * 1_000.0);
            }
            let m = |x: &[(f64, u64); 2], y: &[(f64, u64); 2], i: usize| if x[i].1 == 0 { 0.0 } else { (x[i].0 - y[i].0) / x[i].1 as f64 * 1_000.0 };
            pairs.push(PairTruth {
                a: cfg.source[a].name.clone(),
                b: cfg.source[b].name.clone(),
                expected_mean_delta_ns: (det_sum[a] - det_sum[b]) / emitted as f64 * 1_000.0,
                by_leader,
                busy_slots: m(&det_busy[a], &det_busy[b], 1),
                quiet_slots: m(&det_busy[a], &det_busy[b], 0),
            });
        }
    }
    let by = |v: &Vec<u64>| cfg.source.iter().zip(v.iter()).map(|(s, x)| (s.name.clone(), *x)).collect::<BTreeMap<_, _>>();
    let truth = Truth {
        seed: cfg.seed,
        sign_convention: crate::paired::SIGN_CONVENTION,
        shreds_emitted: emitted,
        per_source_records: cfg.source.iter().zip(records.iter()).map(|(s, r)| (s.name.clone(), r.len() as u64)).collect(),
        per_source_malformed: by(&malformed),
        per_source_lost: by(&lost),
        per_source_dups: by(&dups),
        busy_slot_threshold_shreds: busy_thr,
        pairs,
    };
    SynthOutput { records, leaders, truth }
}

/// Write `<name>.pcap` per source, `truth.json`, `leaders.json` and a
/// `replay.toml` that replays them, into `out_dir`.
pub fn write(cfg: &SynthConfig, out: &SynthOutput, out_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(out_dir)?;
    let dst = Ipv4Addr::new(10, 255, 0, 1);
    let mut replay = String::from("# Generated by `orbshred synth` — replays the synthetic captures.\n[replay]\nmode = \"fast\"\norder = \"timestamp\"\n\n[analysis]\nleader_schedule = \"leaders.json\"\n\n");
    for (si, s) in cfg.source.iter().enumerate() {
        let path = out_dir.join(format!("{}.pcap", s.name));
        let mut w = PcapWriter::new(BufWriter::new(File::create(&path).with_context(|| format!("create {}", path.display()))?))?;
        let src_ip: Ipv4Addr = if s.src_ip.is_empty() { Ipv4Addr::new(10, 0, 0, (si + 1) as u8) } else { s.src_ip.parse()? };
        for (t, p) in &out.records[si] {
            let payload = match p {
                Payload::Shred { slot, index, ty } => shred_payload(*slot, *index, *ty),
                Payload::Garbage { len } => vec![0u8; *len],
            };
            w.write(*t, &build_udp_frame(src_ip, dst, 40_000, s.port, &payload))?;
        }
        replay.push_str(&format!(
            "[[replay.inputs]]\npath = \"{}.pcap\"\nclock_group = \"synthetic\"\n[[replay.inputs.sources]]\nname = \"{}\"\ndst_port = {}\n\n",
            s.name, s.name, s.port
        ));
    }
    std::fs::write(out_dir.join("truth.json"), serde_json::to_string_pretty(&out.truth)?)?;
    let leaders: BTreeMap<String, String> = out.leaders.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    std::fs::write(out_dir.join("leaders.json"), serde_json::to_string_pretty(&leaders)?)?;
    std::fs::write(out_dir.join("replay.toml"), replay)?;
    Ok(())
}
