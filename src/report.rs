//! Benchmark report: machine-readable JSON + human-readable Markdown (Phase 6).
//!
//! `results` is everything derived from the input data and configuration; it
//! is deterministic for a given input and config, and `results_hash` is the
//! SHA-256 of its canonical JSON. Anything that depends on the machine or the
//! moment (wall time, CPU, RSS, host, clock monitor samples) lives in `run`
//! and is excluded from the hash.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::clock::ClockReport;
use crate::hist::HistSummary;
use crate::paired::{Analysis, PairStats, SIGN_CONVENTION};
use crate::pipeline::PipelineMetrics;
use crate::registry::{Registry, SourceCounterSnapshot, SourceCounters, SourceId, ThreadUsage};
use crate::replay::{sha256_hex, InputStats};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RegistrySummary {
    pub unique_shreds: u64,
    pub slots: u64,
    pub arrivals_recorded: u64,
    pub arrivals_in_clock_suspect_windows: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DropRow {
    pub rx_packets: u64,
    pub broken: u64,
    pub channel_drops: u64,
    pub socket_drops: u64,
    pub ts_kernel: u64,
    pub ts_user: u64,
    pub ts_missing_cmsg: u64,
    pub kernel_to_user_negative: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Results {
    pub sign_convention: &'static str,
    pub registry: RegistrySummary,
    pub coverage: crate::paired::Coverage,
    pub pairwise_latency: BTreeMap<String, PairStats>,
    pub lag_vs_first_valid: Vec<crate::paired::SourceLag>,
    pub slot_level: Vec<crate::paired::SlotLevelPair>,
    pub packet_drops: BTreeMap<String, DropRow>,
    pub replay_inputs: Option<Vec<InputStats>>,
    pub answers: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourcePerf {
    pub source: String,
    pub cpu: Option<ThreadUsage>,
    pub cpu_ns_per_packet: Option<f64>,
    pub kernel_to_user_ns: HistSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct Performance {
    pub aggregator_cpu: Option<ThreadUsage>,
    pub aggregator_busy_secs: f64,
    pub processing_latency_ns: HistSummary,
    pub kernel_to_registry_ns: HistSummary,
    pub queue_depth: HistSummary,
    pub queue_depth_max: u64,
    pub sources: Vec<SourcePerf>,
    pub process_cpu_user_us: u64,
    pub process_cpu_sys_us: u64,
    pub process_peak_rss_mb: f64,
    pub answer_cpu_memory: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunInfo {
    /// Arrivals the aggregator processed after a later-stamped copy of the
    /// same shred: how often processing order disagreed with receive order
    /// (the case the old first-seen logic got wrong). Depends on scheduling,
    /// so it is not part of the results hash.
    pub processing_order_reorders: u64,
    pub started_utc: String,
    pub wall_secs: f64,
    pub host: BTreeMap<String, String>,
    pub clock: Option<ClockReport>,
    pub performance: Performance,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub experiment_id: String,
    pub mode: String,
    pub input_hash: String,
    pub configuration_hash: String,
    pub results_hash: String,
    pub timestamp_mode: BTreeMap<String, String>,
    pub sources: Vec<String>,
    pub results: Results,
    pub run: RunInfo,
}

/// SHA-256 of a TOML config, canonicalised (parsed, keys sorted, re-encoded).
pub fn config_hash(toml_text: &str) -> String {
    match toml::from_str::<toml::Value>(toml_text) {
        Ok(v) => sha256_hex(serde_json::to_string(&v).unwrap_or_default().as_bytes()),
        Err(_) => sha256_hex(toml_text.as_bytes()),
    }
}

fn fmt_ns(v: f64) -> String {
    let a = v.abs();
    if a < 1_000.0 {
        format!("{:.0} ns", v)
    } else if a < 1_000_000.0 {
        format!("{:.1} µs", v / 1_000.0)
    } else {
        format!("{:.2} ms", v / 1_000_000.0)
    }
}

fn ci(c: Option<[f64; 2]>) -> String {
    match c {
        Some([a, b]) => format!("[{}, {}]", fmt_ns(a), fmt_ns(b)),
        None => "n/a".into(),
    }
}

fn pct(x: f64) -> String {
    format!("{:.1}%", x * 100.0)
}

/// Answers to the questions every benchmark must answer, from `results` only
/// (deterministic). CPU / memory is answered in `run.performance`.
fn answers(a: &Analysis, drops: &BTreeMap<String, DropRow>, inputs: Option<&Vec<InputStats>>) -> BTreeMap<String, Vec<String>> {
    let mut m = BTreeMap::new();
    let cov = &a.coverage;

    // Q1 coverage
    let mut q1 = Vec::new();
    if let Some(best) = cov.by_source.iter().max_by(|x, y| x.coverage.partial_cmp(&y.coverage).unwrap().then(y.source.cmp(&x.source))) {
        q1.push(format!("{} has the highest coverage: {} of {} shreds in the universe ({}).", best.source, best.observed_valid, cov.universe, pct(best.coverage)));
    }
    for s in &cov.by_source {
        q1.push(format!("{}: {} ({} missing, {} only it saw, duplicate rate {})", s.source, pct(s.coverage), s.missing, s.unique_only, pct(s.duplicate_rate)));
    }
    m.insert("q1_highest_coverage".into(), q1);

    // Q2/Q3: decisive pairs (bootstrap CI of the median excludes 0)
    let mut beats: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut q3 = Vec::new();
    let mut q2_lines = Vec::new();
    for p in &a.pairwise {
        let Some(b) = &p.bootstrap else {
            q2_lines.push(format!("{} vs {}: too few slots for an interval (matched {}, slots {})", p.a, p.b, p.matched_count, p.slots));
            continue;
        };
        let [lo, hi] = b.ci_median;
        let verdict = if hi < 0.0 {
            beats.entry(p.a.clone()).or_default().push(p.b.clone());
            format!("{} first", p.a)
        } else if lo > 0.0 {
            beats.entry(p.b.clone()).or_default().push(p.a.clone());
            format!("{} first", p.b)
        } else {
            "no decisive difference (median CI includes 0)".into()
        };
        q2_lines.push(format!(
            "{} vs {}: {} — median Δ {} (95% slot-bootstrap CI {}), A wins {} / B wins {} / ties {}, {} matched shreds in {} slots",
            p.a, p.b, verdict, fmt_ns(p.median_delta_ns), ci(Some(b.ci_median)), pct(p.win_rate_a), pct(p.win_rate_b), pct(p.tie_rate), p.matched_count, p.slots
        ));
        q3.push(format!("{} − {}: median {} {}, mean {} (cluster-robust CI {})", p.a, p.b, fmt_ns(p.median_delta_ns), ci(Some(b.ci_median)), fmt_ns(p.mean_delta_ns), ci(p.cluster_robust_ci_mean)));
    }
    let n_src = cov.by_source.len();
    let mut q2 = Vec::new();
    match beats.iter().find(|(_, v)| v.len() + 1 == n_src) {
        Some((w, _)) if n_src > 1 => q2.push(format!("{} wins on matched-shred latency against every other source (median CI excludes 0 in each pair).", w)),
        _ if n_src > 1 => q2.push("No single source is decisively first against every other source.".into()),
        _ => q2.push("Only one source: no paired comparison.".into()),
    }
    q2.extend(q2_lines);
    m.insert("q2_matched_latency_winner".into(), q2);
    m.insert("q3_median_advantage".into(), q3);

    // Q4 stability across slots
    let mut q4 = Vec::new();
    for p in &a.pairwise {
        if let Some(s) = &p.slot_stability {
            q4.push(format!(
                "{} vs {}: {} ahead in {} of {} slots, {} ahead in {}; per-slot median Δ p10/p50/p90 = {} / {} / {}; design effect {}",
                p.a, p.b, p.a, pct(s.frac_slots_a_ahead), s.slots_with_min_obs, p.b, pct(s.frac_slots_b_ahead),
                fmt_ns(s.per_slot_median_p10), fmt_ns(s.per_slot_median_p50), fmt_ns(s.per_slot_median_p90),
                p.design_effect.map(|d| format!("{:.1}", d)).unwrap_or_else(|| "n/a".into())
            ));
        }
    }
    m.insert("q4_stability_across_slots".into(), q4);

    // Q5 congestion
    let mut q5 = Vec::new();
    for p in &a.pairwise {
        let Some(st) = &p.strata else { continue };
        let lo = st.by_congestion.iter().find(|s| s.label == "low");
        let hi = st.by_congestion.iter().find(|s| s.label == "high");
        if let (Some(l), Some(h)) = (lo, hi) {
            let overlap = match (l.cluster_robust_ci_mean, h.cluster_robust_ci_mean) {
                (Some([a0, a1]), Some([b0, b1])) => a0 <= b1 && b0 <= a1,
                _ => true,
            };
            q5.push(format!(
                "{} vs {}: quiet-third slots median {} (mean CI {}), busy-third median {} (mean CI {}) — {}",
                p.a, p.b, fmt_ns(l.median_delta_ns), ci(l.cluster_robust_ci_mean), fmt_ns(h.median_delta_ns), ci(h.cluster_robust_ci_mean),
                if overlap { "intervals overlap: no clear change under load" } else { "intervals do not overlap: the gap changes under load" }
            ));
        }
        q5.push(format!("  (busy = slots with more than {} arrivals; quiet = at most {})", st.congestion_cutpoints_arrivals_per_slot[1], st.congestion_cutpoints_arrivals_per_slot[0]));
    }
    m.insert("q5_congestion".into(), q5);

    // Q6 worst tail
    let mut q6 = Vec::new();
    if let Some(w) = a.lag_vs_first_valid.iter().filter(|l| l.count > 0).max_by(|x, y| x.p99_ns.partial_cmp(&y.p99_ns).unwrap().then(y.source.cmp(&x.source))) {
        q6.push(format!("{} has the worst tail: p99 lag behind the first valid copy {} (p99.9 {}, max {}).", w.source, fmt_ns(w.p99_ns), fmt_ns(w.p999_ns), fmt_ns(w.max_ns)));
    }
    for l in &a.lag_vs_first_valid {
        q6.push(format!("{}: p50 {} p90 {} p99 {} p99.9 {}", l.source, fmt_ns(l.p50_ns), fmt_ns(l.p90_ns), fmt_ns(l.p99_ns), fmt_ns(l.p999_ns)));
    }
    m.insert("q6_worst_tail".into(), q6);

    // Q7 where loss occurs
    let mut q7 = Vec::new();
    let (mut sock, mut chan, mut broken) = (0u64, 0u64, 0u64);
    for (name, d) in drops {
        sock += d.socket_drops;
        chan += d.channel_drops;
        broken += d.broken;
        q7.push(format!("{}: socket {}, channel {}, unparseable {}, missing kernel stamp {}", name, d.socket_drops, d.channel_drops, d.broken, d.ts_missing_cmsg));
    }
    let mut stages = vec![("kernel socket buffer", sock), ("aggregator channel", chan), ("unparseable packets", broken)];
    if let Some(inp) = inputs {
        let unsup: u64 = inp.iter().map(|i| i.unsupported.values().sum::<u64>()).sum();
        let noroute: u64 = inp.iter().map(|i| i.no_route).sum();
        stages.push(("pcap: unsupported frames", unsup));
        stages.push(("pcap: no source route", noroute));
        for i in inp {
            if i.truncated_file {
                q7.push(format!("{}: file truncated mid-record", i.path));
            }
        }
    }
    stages.push(("clock-suspect exclusions", a.arrivals_in_clock_suspect_windows));
    q7.push("Shreds a source never received at all are coverage gaps (question 1), not a loss stage this tool can see.".into());
    stages.sort_by(|x, y| y.1.cmp(&x.1));
    let total: u64 = stages.iter().map(|s| s.1).sum();
    q7.insert(
        0,
        if total == 0 {
            "No loss at any measured stage.".into()
        } else {
            format!("Most loss at: {} ({} of {} counted losses).", stages[0].0, stages[0].1, total)
        },
    );
    m.insert("q7_where_loss_occurs".into(), q7);
    m
}

pub struct ReportInputs<'a> {
    pub experiment_id: String,
    pub mode: &'static str,
    pub input_hash: String,
    pub configuration_hash: String,
    pub registry: &'a Registry,
    pub sources: &'a [(SourceId, String)],
    pub counters: &'a SourceCounters,
    pub analysis: Analysis,
    pub replay_inputs: Option<Vec<InputStats>>,
    pub metrics: &'a PipelineMetrics,
    pub clock: Option<ClockReport>,
    pub started_utc: String,
    pub wall_secs: f64,
}

#[cfg(unix)]
fn process_usage() -> (u64, u64, f64) {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let us = |t: libc::timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
    // ru_maxrss: KiB on Linux, bytes on macOS
    let rss_mb = if cfg!(target_os = "macos") { ru.ru_maxrss as f64 / 1_048_576.0 } else { ru.ru_maxrss as f64 / 1024.0 };
    (us(ru.ru_utime), us(ru.ru_stime), rss_mb)
}

pub fn build(inp: ReportInputs) -> Report {
    use std::sync::atomic::Ordering;
    let snaps: Vec<(String, SourceCounterSnapshot)> = inp.sources.iter().map(|(id, n)| (n.clone(), inp.counters.snapshot(*id))).collect();
    let drops: BTreeMap<String, DropRow> = snaps
        .iter()
        .map(|(n, s)| {
            (
                n.clone(),
                DropRow {
                    rx_packets: s.rx_packets,
                    broken: s.broken,
                    channel_drops: s.channel_drops,
                    socket_drops: s.socket_drops,
                    ts_kernel: s.ts_kernel,
                    ts_user: s.ts_user,
                    ts_missing_cmsg: s.ts_missing_cmsg,
                    kernel_to_user_negative: s.k2u_negative,
                },
            )
        })
        .collect();
    let answers = answers(&inp.analysis, &drops, inp.replay_inputs.as_ref());
    let results = Results {
        sign_convention: SIGN_CONVENTION,
        registry: RegistrySummary {
            unique_shreds: inp.registry.shreds.len() as u64,
            slots: inp.registry.slots.len() as u64,
            arrivals_recorded: inp.registry.recorded.load(Ordering::Relaxed),
            arrivals_in_clock_suspect_windows: inp.analysis.arrivals_in_clock_suspect_windows,
        },
        coverage: inp.analysis.coverage.clone(),
        pairwise_latency: inp.analysis.pairwise.iter().map(|p| (format!("{}_vs_{}", p.a, p.b), p.clone())).collect(),
        lag_vs_first_valid: inp.analysis.lag_vs_first_valid.clone(),
        slot_level: inp.analysis.slot_level.clone(),
        packet_drops: drops,
        replay_inputs: inp.replay_inputs,
        answers,
    };
    let results_hash = sha256_hex(serde_json::to_string(&results).unwrap_or_default().as_bytes());

    let (pu, ps, rss) = process_usage();
    let srcperf: Vec<SourcePerf> = snaps
        .iter()
        .zip(inp.sources.iter())
        .map(|((n, s), (id, _))| SourcePerf {
            source: n.clone(),
            cpu: s.cpu,
            cpu_ns_per_packet: s.cpu.filter(|_| s.rx_packets > 0).map(|c| (c.user_us + c.sys_us) as f64 * 1000.0 / s.rx_packets as f64),
            kernel_to_user_ns: inp.counters.k2u(*id).summary(),
        })
        .collect();
    let agg_cpu = *inp.metrics.cpu.lock().unwrap();
    let mut cpu_ans = Vec::new();
    for sp in &srcperf {
        match (sp.cpu, sp.cpu_ns_per_packet) {
            (Some(c), Some(per)) => cpu_ans.push(format!("{}: receive thread {:.3} s CPU ({:.0} ns/packet), {} involuntary context switches", sp.source, (c.user_us + c.sys_us) as f64 / 1e6, per, c.involuntary_ctx_switches)),
            _ => cpu_ans.push(format!("{}: per-thread CPU not available on this platform/path", sp.source)),
        }
    }
    if let Some(c) = agg_cpu {
        cpu_ans.push(format!("aggregator (shared by all paths): {:.3} s CPU", (c.user_us + c.sys_us) as f64 / 1e6));
    }
    cpu_ans.push(format!("process: {:.3} s user + {:.3} s sys, peak RSS {:.0} MB (memory is shared by all paths in one process and is not split per path)", pu as f64 / 1e6, ps as f64 / 1e6, rss));

    let timestamp_mode = snaps.iter().map(|(n, s)| (n.clone(), s.ts_mode.clone())).collect();
    Report {
        schema_version: SCHEMA_VERSION,
        experiment_id: inp.experiment_id,
        mode: inp.mode.into(),
        input_hash: inp.input_hash,
        configuration_hash: inp.configuration_hash,
        results_hash,
        timestamp_mode,
        sources: inp.sources.iter().map(|(_, n)| n.clone()).collect(),
        results,
        run: RunInfo {
            processing_order_reorders: inp.registry.reorders.load(Ordering::Relaxed),
            started_utc: inp.started_utc,
            wall_secs: inp.wall_secs,
            host: crate::bench::environment(),
            clock: inp.clock,
            performance: Performance {
                aggregator_cpu: agg_cpu,
                aggregator_busy_secs: inp.metrics.busy_ns.load(Ordering::Relaxed) as f64 / 1e9,
                processing_latency_ns: inp.metrics.proc_latency.lock().unwrap().summary(),
                kernel_to_registry_ns: inp.metrics.e2e_latency.lock().unwrap().summary(),
                queue_depth: inp.metrics.queue_depth.lock().unwrap().summary(),
                queue_depth_max: inp.metrics.queue_depth_max.load(Ordering::Relaxed),
                sources: srcperf,
                process_cpu_user_us: pu,
                process_cpu_sys_us: ps,
                process_peak_rss_mb: rss,
                answer_cpu_memory: cpu_ans,
            },
        },
    }
}

pub fn markdown(r: &Report) -> String {
    let mut s = String::new();
    let res = &r.results;
    s.push_str(&format!("# orbshred report — {}\n\n", r.experiment_id));
    s.push_str(&format!("- mode: {}\n- input hash: `{}`\n- configuration hash: `{}`\n- results hash: `{}`\n- started: {} ({:.1} s)\n", r.mode, r.input_hash, r.configuration_hash, r.results_hash, r.run.started_utc, r.run.wall_secs));
    s.push_str(&format!("- sign convention: {}\n", res.sign_convention));
    if let Some(c) = &r.run.clock {
        s.push_str(&format!(
            "- clock: {} (discontinuities: {}, offset drift {} ns, conversion bound {} ns, NTP freq {} ppm)\n",
            if c.ok { "OK" } else { "DISCONTINUITY" },
            c.events.len(),
            c.offset_drift_ns,
            c.conversion_error_bound_ns,
            c.ntp_freq_adjust_ppm.map(|p| format!("{:.3}", p)).unwrap_or_else(|| "n/a".into())
        ));
    }
    s.push_str("\n## Timestamp mode per source\n\n");
    for (k, v) in &r.timestamp_mode {
        s.push_str(&format!("- {k}: {v}\n"));
    }
    s.push_str(&format!(
        "\n## Coverage (universe: {} shreds in {} slots — {})\n\n| source | coverage | data | code | observed | missing | only this source | dup rate | invalid-only |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|\n",
        res.coverage.universe, res.coverage.slots, res.coverage.universe_definition
    ));
    for c in &res.coverage.by_source {
        s.push_str(&format!("| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n", c.source, pct(c.coverage), pct(c.coverage_data), pct(c.coverage_code), c.observed_valid, c.missing, c.unique_only, pct(c.duplicate_rate), c.invalid_only_keys));
    }
    s.push_str("\n## Paired latency (matched shreds only; Δ = A − B, negative ⇒ A first)\n\n| A | B | matched | slots | median Δ [boot CI] | mean Δ | mean CI naive / cluster / boot | A wins | B wins | ties | p95 | p99 | sign-flip p | design effect |\n|---|---|---:|---:|---|---:|---|---:|---:|---:|---:|---:|---:|---:|\n");
    for p in res.pairwise_latency.values() {
        let b = p.bootstrap.as_ref();
        s.push_str(&format!(
            "| {} | {} | {} | {} | {} {} | {} | {} / {} / {} | {} | {} | {} | {} | {} | {} | {} |\n",
            p.a, p.b, p.matched_count, p.slots,
            fmt_ns(p.median_delta_ns), b.map(|b| ci(Some(b.ci_median))).unwrap_or_default(),
            fmt_ns(p.mean_delta_ns),
            ci(p.naive_iid_ci_mean), ci(p.cluster_robust_ci_mean), b.map(|b| ci(Some(b.ci_mean))).unwrap_or_else(|| "n/a".into()),
            pct(p.win_rate_a), pct(p.win_rate_b), pct(p.tie_rate),
            fmt_ns(p.p95_delta_ns), fmt_ns(p.p99_delta_ns),
            p.sign_flip_p_mean.map(|x| format!("{:.4}", x)).unwrap_or_else(|| "n/a".into()),
            p.design_effect.map(|x| format!("{:.1}", x)).unwrap_or_else(|| "n/a".into()),
        ));
        if p.excluded_converted_clock + p.excluded_incompatible_clock + p.excluded_clock_suspect > 0 {
            s.push_str(&format!(
                "| | ↳ excluded: {} mixed kernel/user stamps, {} incompatible clocks, {} in clock-step windows | | | | | | | | | | | | |\n",
                p.excluded_converted_clock, p.excluded_incompatible_clock, p.excluded_clock_suspect
            ));
        }
    }
    s.push_str("\nThe naive interval treats shreds as independent and is shown only for comparison; use the cluster-robust or slot-bootstrap interval.\n");
    if !res.slot_level.is_empty() {
        s.push_str("\n## Slot-level (entry sources)\n\n| entry source | shred source | slots | median | p90 | p99 | median CI | clocks |\n|---|---|---:|---:|---:|---:|---|---|\n");
        for x in &res.slot_level {
            s.push_str(&format!("| {} | {} | {} | {} | {} | {} | {} | {} |\n", x.entry_source, x.shred_source, x.slots, fmt_ns(x.median_delta_ns), fmt_ns(x.p90_delta_ns), fmt_ns(x.p99_delta_ns), ci(x.bootstrap_ci_median), x.clock));
        }
    }
    s.push_str("\n## Packet accounting\n\n| source | rx packets | unparseable | channel drops | socket drops | kernel stamps | user stamps | missing stamp | k→u negative |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
    for (n, d) in &res.packet_drops {
        s.push_str(&format!("| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n", n, d.rx_packets, d.broken, d.channel_drops, d.socket_drops, d.ts_kernel, d.ts_user, d.ts_missing_cmsg, d.kernel_to_user_negative));
    }
    s.push_str(&format!(
        "\nRegistry: {} shreds, {} slots, {} arrivals; {} arrivals were processed after a later-stamped copy (the case the old first-seen logic got wrong); {} arrivals fell in clock-step windows.\n",
        res.registry.unique_shreds, res.registry.slots, res.registry.arrivals_recorded, r.run.processing_order_reorders, res.registry.arrivals_in_clock_suspect_windows
    ));
    if let Some(inputs) = &res.replay_inputs {
        s.push_str("\n## Replay inputs\n\n| file | sha256 | clock group | records | unsupported | no route | backwards ts | gaps | truncated |\n|---|---|---|---:|---|---:|---:|---:|---|\n");
        for i in inputs {
            s.push_str(&format!(
                "| {} | `{}…` | {} | {} | {:?} | {} | {} | {} | {} |\n",
                i.path, &i.sha256[..12.min(i.sha256.len())], i.clock_group, i.records, i.unsupported, i.no_route, i.ts_backwards, i.gaps_over_threshold, i.truncated_file
            ));
        }
    }
    s.push_str("\n## Answers\n\n");
    let titles = [
        ("q1_highest_coverage", "1. Which source has the highest coverage?"),
        ("q2_matched_latency_winner", "2. Which source wins on matched shred latency?"),
        ("q3_median_advantage", "3. What is the median latency advantage?"),
        ("q4_stability_across_slots", "4. How stable is that advantage across slots?"),
        ("q5_congestion", "5. Does the result change under congestion?"),
        ("q6_worst_tail", "6. Which source has the worst tail behaviour?"),
        ("q7_where_loss_occurs", "7. Where does packet loss occur?"),
    ];
    for (k, t) in titles {
        s.push_str(&format!("**{}**\n\n", t));
        for line in res.answers.get(k).cloned().unwrap_or_default() {
            s.push_str(&format!("- {}\n", line));
        }
        s.push('\n');
    }
    s.push_str("**8. What is the CPU and memory cost of each ingestion path?** (machine-dependent, not part of the results hash)\n\n");
    for line in &r.run.performance.answer_cpu_memory {
        s.push_str(&format!("- {}\n", line));
    }
    let p = &r.run.performance;
    s.push_str(&format!(
        "- aggregator processing latency p50/p99 {} / {}; kernel stamp → registry p99 {}; queue depth max {}\n",
        fmt_ns(p.processing_latency_ns.p50 as f64), fmt_ns(p.processing_latency_ns.p99 as f64), fmt_ns(p.kernel_to_registry_ns.p99 as f64), p.queue_depth_max
    ));
    s
}
