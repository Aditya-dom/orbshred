//! End-to-end tests: synthetic captures with known truth → pcap files →
//! replay → registry → paired statistics → report.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::clock::ClockDomain;
use crate::paired::{analyze, AnalysisCfg, AnalysisInput};
use crate::pipeline::PipelineCfg;
use crate::registry::{Registry, ShredEvent, SourceId};
use crate::replay::{self, ReplayOrder, ReplaySection};
use crate::report;
use crate::shred::{ShredKey, Validity};
use crate::synth::{self, Payload, SynthConfig};
use crate::validate::Classifier;

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("orbshred-test-{}-{}-{}", std::process::id(), tag, DIR_SEQ.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn synth_cfg(seed: u64) -> SynthConfig {
    toml::from_str(&format!(
        r#"
seed = {seed}
slots = 60
data_per_slot = 32
code_per_slot = 32

[[source]]
name = "fast"
port = 8001
jitter_us = 3.0
slot_shift_sd_us = 15.0

[[source]]
name = "slow"
port = 8002
delay_us = 40.0
jitter_us = 6.0
slot_shift_sd_us = 15.0
leader_extra_us = {{ LeaderC = 50.0 }}
congestion_extra_us = 20.0

[[source]]
name = "lossy"
port = 8003
delay_us = 10.0
jitter_us = 4.0
slot_shift_sd_us = 15.0
loss = 0.05
dup = 0.02
reorder = 0.01
malformed = 0.005
quantize_ns = 1000
"#
    ))
    .unwrap()
}

fn replay_section(order: ReplayOrder) -> ReplaySection {
    let mut s: ReplaySection = toml::from_str(
        r#"
inputs = [
  { path = "fast.pcap",  clock_group = "synthetic", sources = [{ name = "fast",  dst_port = 8001 }] },
  { path = "slow.pcap",  clock_group = "synthetic", sources = [{ name = "slow",  dst_port = 8002 }] },
  { path = "lossy.pcap", clock_group = "synthetic", sources = [{ name = "lossy", dst_port = 8003 }] },
]
"#,
    )
    .unwrap();
    s.order = order;
    s
}

fn small() -> AnalysisCfg {
    AnalysisCfg { bootstrap_reps: 400, sign_flip_reps: 400, threads: 2, ..Default::default() }
}

fn replay_report(dir: &std::path::Path, order: ReplayOrder) -> (report::Report, u64) {
    let out = replay::run(&replay_section(order), dir, Classifier::new(None).unwrap(), PipelineCfg { depth_sample_us: 0, ..Default::default() }).unwrap();
    let leaders = replay::load_leader_map(&dir.join("leaders.json")).unwrap();
    let a = analyze(
        &AnalysisInput { registry: &out.registry, sources: &out.sources, entry_sources: &[], suspect_windows: &[], leader_of_slot: Some(&leaders) },
        &small(),
    );
    let reorders = out.registry.reorders.load(Ordering::Relaxed);
    let r = report::build(report::ReportInputs {
        experiment_id: "test".into(),
        mode: "replay",
        input_hash: "x".into(),
        configuration_hash: "y".into(),
        registry: &out.registry,
        sources: &out.sources,
        counters: &out.counters,
        analysis: a,
        replay_inputs: Some(out.inputs.clone()),
        metrics: &out.metrics,
        clock: None,
        started_utc: String::new(),
        wall_secs: 0.0,
    });
    (r, reorders)
}

#[test]
fn replay_is_deterministic_across_runs_and_processing_orders() {
    let dir = tmpdir("det");
    let cfg = synth_cfg(7);
    let out = synth::generate(&cfg);
    synth::write(&cfg, &out, &dir).unwrap();

    let (r1, reo_ts) = replay_report(&dir, ReplayOrder::Timestamp);
    let (r2, _) = replay_report(&dir, ReplayOrder::Timestamp);
    let (r3, reo_file) = replay_report(&dir, ReplayOrder::File);
    let (r4, _) = replay_report(&dir, ReplayOrder::RoundRobin);
    assert_eq!(r1.results_hash, r2.results_hash, "same input + config must give identical results");
    if r1.results != r3.results {
        let a = serde_json::to_value(&r1.results).unwrap();
        let b = serde_json::to_value(&r3.results).unwrap();
        for (k, v) in a.as_object().unwrap() {
            if b[k] != *v {
                eprintln!("DIFF in {k}: {}\n vs {}", serde_json::to_string(v).unwrap().chars().take(400).collect::<String>(), serde_json::to_string(&b[k]).unwrap().chars().take(400).collect::<String>());
            }
        }
    }
    assert_eq!(r1.results, r3.results, "file-sequential processing must not change results");
    assert_eq!(r1.results_hash, r3.results_hash);
    assert_eq!(r1.results_hash, r4.results_hash);
    // The file order really did deliver events out of timestamp order.
    assert!(reo_file > 1_000, "file order reorders = {reo_file}");
    assert!(reo_file > 10 * reo_ts.max(1), "ts order reorders = {reo_ts}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn paired_stats_recover_the_injected_delays() {
    let dir = tmpdir("truth");
    let cfg = synth_cfg(11);
    let out = synth::generate(&cfg);
    synth::write(&cfg, &out, &dir).unwrap();
    let (r, _) = replay_report(&dir, ReplayOrder::Timestamp);
    for t in &out.truth.pairs {
        let p = &r.results.pairwise_latency[&format!("{}_vs_{}", t.a, t.b)];
        let [lo, hi] = p.bootstrap.as_ref().unwrap().ci_mean;
        let [clo, chi] = p.cluster_robust_ci_mean.unwrap();
        // Quantization of `lossy` to whole µs shifts its stamps down by 0.5 µs
        // on average; allow that in the comparison.
        let slack = if t.a == "lossy" || t.b == "lossy" { 600.0 } else { 0.0 };
        let want = t.expected_mean_delta_ns;
        assert!(lo - slack <= want && want <= hi + slack, "{} vs {}: truth {want} not in bootstrap CI [{lo}, {hi}]", t.a, t.b);
        assert!(clo - slack <= want && want <= chi + slack, "{} vs {}: truth {want} not in CR CI [{clo}, {chi}]", t.a, t.b);
    }
    // fast is first against everyone.
    let q2 = &r.results.answers["q2_matched_latency_winner"][0];
    assert!(q2.starts_with("fast wins"), "{q2}");
    // Leader stratification: slow lags fast by ~50 µs more in LeaderC's slots.
    let p = &r.results.pairwise_latency["fast_vs_slow"];
    let st = p.strata.as_ref().unwrap();
    let c = st.by_leader.iter().find(|s| s.label == "LeaderC").unwrap();
    let a = st.by_leader.iter().find(|s| s.label == "LeaderA").unwrap();
    let diff = c.mean_delta_ns - a.mean_delta_ns;
    assert!((-70_000.0..-30_000.0).contains(&diff), "LeaderC − LeaderA mean Δ = {diff}");
    // Coverage: fast and slow see everything, lossy ≈ 95 %.
    let cov: HashMap<_, _> = r.results.coverage.by_source.iter().map(|c| (c.source.clone(), c.coverage)).collect();
    assert_eq!(cov["fast"], 1.0);
    assert!((0.93..0.97).contains(&cov["lossy"]), "lossy coverage {}", cov["lossy"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn malformed_and_duplicate_packets_are_counted_exactly() {
    let dir = tmpdir("mal");
    let cfg = synth_cfg(13);
    let out = synth::generate(&cfg);
    synth::write(&cfg, &out, &dir).unwrap();
    let (r, _) = replay_report(&dir, ReplayOrder::Timestamp);
    let d = &r.results.packet_drops["lossy"];
    assert_eq!(d.broken, out.truth.per_source_malformed["lossy"]);
    assert!(d.broken > 0);
    let c = r.results.coverage.by_source.iter().find(|c| c.source == "lossy").unwrap();
    assert_eq!(c.duplicate_arrivals, out.truth.per_source_dups["lossy"]);
    let inp = r.results.replay_inputs.as_ref().unwrap().iter().find(|i| i.path == "lossy.pcap").unwrap();
    assert!(inp.ts_backwards > 0, "reordered records must be visible");
    assert_eq!(inp.records, out.truth.per_source_records["lossy"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unsupported_frames_and_truncated_files_are_reported() {
    use crate::pcapfile::{build_udp_frame, PcapWriter};
    use std::net::Ipv4Addr;
    let dir = tmpdir("unsup");
    let mut w = PcapWriter::new(Vec::new()).unwrap();
    let shred = synth::shred_payload(5, 0, crate::shred::ShredType::Data);
    w.write(1_000, &build_udp_frame(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2), 1, 9000, &shred)).unwrap();
    let mut tcp = build_udp_frame(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2), 1, 9000, b"xx");
    tcp[14 + 9] = 6;
    w.write(2_000, &tcp).unwrap();
    w.write(3_000, &build_udp_frame(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2), 1, 7777, &shred)).unwrap(); // wrong port
    w.write(4_000, &build_udp_frame(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2), 1, 9000, &shred)).unwrap();
    let mut bytes = w.into_inner();
    bytes.truncate(bytes.len() - 100);
    std::fs::write(dir.join("a.pcap"), bytes).unwrap();
    let sec: ReplaySection = toml::from_str(r#"inputs = [{ path = "a.pcap", sources = [{ name = "s", dst_port = 9000 }] }]"#).unwrap();
    let out = replay::run(&sec, &dir, Classifier::new(None).unwrap(), PipelineCfg { depth_sample_us: 0, ..Default::default() }).unwrap();
    let i = &out.inputs[0];
    assert_eq!(i.unsupported.get("not_udp"), Some(&1));
    assert_eq!(i.no_route, 1);
    assert!(i.truncated_file);
    assert_eq!(i.records, 3, "the truncated 4th record is not counted as read");
    assert_eq!(out.registry.recorded.load(Ordering::Relaxed), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multiple_inputs_without_clock_groups_are_refused() {
    let sec: ReplaySection = toml::from_str(r#"inputs = [{ path = "a.pcap" }, { path = "b.pcap" }]"#).unwrap();
    let e = replay::run(&sec, std::path::Path::new("."), Classifier::new(None).unwrap(), PipelineCfg::default()).err().unwrap();
    assert!(e.to_string().contains("clock_group"), "{e}");
}

/// The pre-fix registry assigned first_source to whichever arrival was
/// *processed* first. Replaying the same captures file-by-file shows how
/// wrong that is, and that the fixed registry gives the timestamp answer.
#[test]
fn legacy_first_seen_logic_misattributes_under_file_order() {
    let cfg = synth_cfg(17);
    let out = synth::generate(&cfg);
    // events in "file order": all of source 0, then 1, then 2
    let mut events = Vec::new();
    for (si, recs) in out.records.iter().enumerate() {
        for (t, p) in recs {
            if let Payload::Shred { slot, index, ty } = p {
                events.push(ShredEvent {
                    source: SourceId(si as u32),
                    key: ShredKey { slot: *slot, index: *index, shred_type: *ty },
                    t_ns: *t,
                    domain: ClockDomain::pcap(0),
                    user_t_ns: i64::MIN,
                    validity: Validity::Valid,
                });
            }
        }
    }
    // legacy: first processed wins
    let mut legacy: HashMap<ShredKey, SourceId> = HashMap::new();
    for e in &events {
        legacy.entry(e.key).or_insert(e.source);
    }
    let fixed = Registry::new();
    for e in events.iter().rev() {
        fixed.record_shred(*e); // reverse order on purpose
    }
    let mut truth: HashMap<ShredKey, (i64, SourceId)> = HashMap::new();
    for e in &events {
        let v = truth.entry(e.key).or_insert((e.t_ns, e.source));
        if (e.t_ns, e.source) < *v {
            *v = (e.t_ns, e.source);
        }
    }
    let mut legacy_wrong = 0;
    for (k, (_, s)) in &truth {
        let rec = fixed.shreds.get(k).unwrap();
        assert_eq!(rec.first_source, *s, "fixed registry must match timestamp truth");
        if legacy[k] != *s {
            legacy_wrong += 1;
        }
    }
    // Source 0 ("fast") genuinely wins most shreds here, so the legacy rule
    // is wrong exactly where "lossy" missed fast's copy or jitter flipped it.
    // Feed the legacy rule the reverse order to make it visibly wrong.
    let mut legacy_rev: HashMap<ShredKey, SourceId> = HashMap::new();
    for e in events.iter().rev() {
        legacy_rev.entry(e.key).or_insert(e.source);
    }
    let wrong_rev = truth.iter().filter(|(k, (_, s))| legacy_rev[*k] != *s).count();
    // Measured on this input: legacy wrong on 1214/3834 (file order) and
    // 2654/3834 (reverse order); the fixed registry is right on every key.
    let n = truth.len() as f64;
    eprintln!("legacy wrong: file order {legacy_wrong}/{n}, reverse order {wrong_rev}/{n}");
    assert!(legacy_wrong as f64 > 0.25 * n, "legacy (file order) wrong on {legacy_wrong}/{n}");
    assert!(wrong_rev as f64 > 0.5 * n, "legacy (reverse order) wrong on {wrong_rev}/{n}");
}

#[test]
fn equal_timestamps_are_ties_not_wins() {
    let cfg: SynthConfig = toml::from_str(
        r#"
seed = 1
slots = 10
data_per_slot = 8
code_per_slot = 8
[[source]]
name = "a"
port = 1
quantize_ns = 1000
[[source]]
name = "b"
port = 2
quantize_ns = 1000
"#,
    )
    .unwrap();
    let out = synth::generate(&cfg);
    let reg = Registry::new();
    for (si, recs) in out.records.iter().enumerate().rev() {
        for (t, p) in recs {
            if let Payload::Shred { slot, index, ty } = p {
                reg.record_shred(ShredEvent {
                    source: SourceId(si as u32),
                    key: ShredKey { slot: *slot, index: *index, shred_type: *ty },
                    t_ns: *t,
                    domain: ClockDomain::pcap(0),
                    user_t_ns: i64::MIN,
                    validity: Validity::Valid,
                });
            }
        }
    }
    let s = vec![(SourceId(0), "a".to_string()), (SourceId(1), "b".to_string())];
    let a = analyze(&AnalysisInput { registry: &reg, sources: &s, entry_sources: &[], suspect_windows: &[], leader_of_slot: None }, &small());
    assert_eq!(a.pairwise[0].tie_rate, 1.0);
    let st = crate::stats::compute_stats(&reg, &s, &[], &crate::registry::SourceCounters::new(), 1.0);
    assert_eq!(st.sources[0].wins + st.sources[1].wins, 0);
    assert_eq!(st.sources[0].ties, st.sources[0].received);
    for r in reg.shreds.iter() {
        assert_eq!(r.first_source, SourceId(0), "tie-break is the lower source id");
    }
}

/// Calibration: over many synthetic experiments with a known mean Δ and
/// slot-level random effects, the slot-clustered 95 % intervals should cover
/// the truth ~95 % of the time; the naive iid interval should not.
#[test]
fn clustered_intervals_are_calibrated_and_naive_is_not() {
    let (mut naive, mut cr, mut boot) = (0, 0, 0);
    let runs: u64 = std::env::var("CAL_RUNS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    for seed in 0..runs {
        let cfg: SynthConfig = toml::from_str(&format!(
            r#"
seed = {seed}
slots = 40
data_per_slot = 10
code_per_slot = 10
[[source]]
name = "a"
port = 1
jitter_us = 5.0
slot_shift_sd_us = 30.0
[[source]]
name = "b"
port = 2
delay_us = 10.0
jitter_us = 5.0
slot_shift_sd_us = 30.0
"#
        ))
        .unwrap();
        let out = synth::generate(&cfg);
        let reg = Registry::new();
        for (si, recs) in out.records.iter().enumerate() {
            for (t, p) in recs {
                if let Payload::Shred { slot, index, ty } = p {
                    reg.record_shred(ShredEvent {
                        source: SourceId(si as u32),
                        key: ShredKey { slot: *slot, index: *index, shred_type: *ty },
                        t_ns: *t,
                        domain: ClockDomain::pcap(0),
                        user_t_ns: i64::MIN,
                        validity: Validity::Valid,
                    });
                }
            }
        }
        let s = vec![(SourceId(0), "a".to_string()), (SourceId(1), "b".to_string())];
        let a = analyze(&AnalysisInput { registry: &reg, sources: &s, entry_sources: &[], suspect_windows: &[], leader_of_slot: None }, &small());
        let p = &a.pairwise[0];
        let truth = -10_000.0; // a − b
        let inside = |c: [f64; 2]| c[0] <= truth && truth <= c[1];
        naive += inside(p.naive_iid_ci_mean.unwrap()) as u32;
        cr += inside(p.cluster_robust_ci_mean.unwrap()) as u32;
        boot += inside(p.bootstrap.as_ref().unwrap().ci_mean) as u32;
    }
    let f = |x: u32| x as f64 / runs as f64;
    eprintln!("coverage of the true mean over {runs} runs: naive {:.2}, cluster-robust {:.2}, slot bootstrap {:.2}", f(naive), f(cr), f(boot));
    // Measured over 1000 seeds: naive 0.35, cluster-robust 0.94, bootstrap 0.93.
    assert!(f(cr) >= 0.90, "cluster-robust coverage {}", f(cr));
    assert!(f(boot) >= 0.88, "bootstrap coverage {}", f(boot));
    assert!(f(naive) <= 0.60, "naive coverage {}", f(naive));
}
