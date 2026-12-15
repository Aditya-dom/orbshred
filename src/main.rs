use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::Utc;
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

mod bench;
mod clock;
mod clockcheck;
mod config;
mod hist;
mod leader;
mod output;
mod paired;
mod pcapfile;
mod pipeline;
mod registry;
mod replay;
mod report;
mod rng;
mod shred;
mod sources;
mod stats;
mod synth;
mod validate;
#[cfg(test)]
mod e2e_tests;

use clock::ClockSync;
use config::Config;
use output::logfile::write_log;
use output::table::print_results;
use registry::{Registry, SourceCounters, SourceId};
use stats::compute_stats;

#[derive(Parser, Debug)]
#[command(name = "orbshred", version, about = "Solana shred source latency benchmark", args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    live: LiveArgs,
}

#[derive(Args, Debug, Clone)]
struct LiveArgs {
    /// Path to TOML config file
    #[arg(short, long, default_value = "config.toml")]
    config: String,
    /// Benchmark duration in seconds (overrides config)
    #[arg(short, long)]
    duration: Option<u64>,
    /// Log file path (overrides config)
    #[arg(short, long)]
    log_file: Option<String>,
    /// Disable log file output
    #[arg(long)]
    no_log: bool,
    /// Report path prefix: writes <prefix>.json and <prefix>.md (overrides config)
    #[arg(long)]
    report: Option<String>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Live capture (the default when no subcommand is given).
    Run(LiveArgs),
    /// Replay pcap captures deterministically through the same pipeline.
    Replay {
        #[arg(short, long)]
        config: String,
        /// Report path prefix (writes .json and .md)
        #[arg(long)]
        report: Option<String>,
        #[arg(long, value_enum)]
        order: Option<replay::ReplayOrder>,
        #[arg(long, value_enum)]
        mode: Option<replay::ReplayMode>,
        #[arg(long)]
        speed: Option<f64>,
        #[arg(long)]
        burst_size: Option<usize>,
        /// Per-shred JSON-lines log
        #[arg(long)]
        log_file: Option<String>,
    },
    /// Write synthetic captures with known per-source delays (+ truth.json, replay.toml).
    Synth {
        #[arg(short, long)]
        config: String,
        #[arg(short, long)]
        out_dir: String,
    },
    /// Loopback burst benchmark of the receive pipeline.
    Bench {
        #[arg(short, long)]
        config: String,
        #[arg(short, long)]
        out_dir: String,
        /// Comma-separated scenario names to run (default: all)
        #[arg(long)]
        only: Option<String>,
    },
    /// Validate kernel timestamps and clock conversion on this host.
    Clockcheck {
        #[arg(long, default_value_t = 10)]
        secs: u64,
        #[arg(long, default_value_t = 10)]
        interval_ms: u64,
        #[arg(long, default_value_t = 20_000)]
        packets: u64,
        #[arg(long)]
        json: Option<String>,
    },
}

fn source_name(configured: &str, type_default: &str, idx: usize, total_enabled: usize) -> String {
    if !configured.is_empty() {
        configured.to_string()
    } else if total_enabled <= 1 {
        type_default.to_string()
    } else {
        format!("{} {}", type_default, idx + 1)
    }
}

fn write_report(prefix: &str, r: &report::Report) -> Result<()> {
    let json = format!("{prefix}.json");
    let md = format!("{prefix}.md");
    std::fs::write(&json, serde_json::to_string_pretty(r)?).with_context(|| format!("write {json}"))?;
    std::fs::write(&md, report::markdown(r)).with_context(|| format!("write {md}"))?;
    println!("  Report written to: {json} and {md}");
    println!("  results_hash: {}", r.results_hash);
    Ok(())
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env().add_directive("orbshred=info".parse()?))
        .init();
    let cli = Cli::parse();
    match cli.cmd {
        None => live_main(cli.live),
        Some(Cmd::Run(a)) => live_main(a),
        Some(Cmd::Replay { config, report, order, mode, speed, burst_size, log_file }) => replay_main(&config, report, order, mode, speed, burst_size, log_file),
        Some(Cmd::Synth { config, out_dir }) => synth_main(&config, &out_dir),
        Some(Cmd::Bench { config, out_dir, only }) => bench_main(&config, &out_dir, only),
        Some(Cmd::Clockcheck { secs, interval_ms, packets, json }) => {
            let r = clockcheck::run(secs, interval_ms, packets);
            for v in &r.verdict {
                println!("{v}");
            }
            if let Some(p) = json {
                std::fs::write(&p, serde_json::to_string_pretty(&r)?)?;
                println!("written: {p}");
            }
            Ok(())
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Live
// ─────────────────────────────────────────────────────────────────────────────

fn live_main(args: LiveArgs) -> Result<()> {
    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(live(args))
}

async fn live(args: LiveArgs) -> Result<()> {
    let cfg_text = std::fs::read_to_string(&args.config).with_context(|| format!("Failed to read config: {}", args.config))?;
    let mut config: Config = toml::from_str(&cfg_text).with_context(|| "Failed to parse config TOML")?;
    if let Some(d) = args.duration {
        config.duration_secs = d;
    }
    let any_source = config.sources.raw_udp.iter().any(|c| c.enabled)
        || config.sources.jito.iter().any(|c| c.enabled)
        || config.sources.doublezero.iter().any(|c| c.enabled)
        || config.sources.yellowstone.iter().any(|c| c.enabled)
        || config.sources.pcap.iter().any(|c| c.enabled);
    if !any_source {
        anyhow::bail!(
            "No sources enabled in config. Define at least one source block: \
             [[sources.raw_udp]], [[sources.jito]], [[sources.doublezero]], \
             [[sources.yellowstone]], or [[sources.pcap]]."
        );
    }
    let log_path = if args.no_log { None } else { args.log_file.clone().or_else(|| (!config.output.log_file.is_empty()).then(|| config.output.log_file.clone())) };
    let report_prefix = args.report.clone().or_else(|| (!config.output.report.is_empty()).then(|| config.output.report.clone()));

    let slot_range_mode = config.start_slot.is_some() || config.end_slot.is_some();
    let filters_base = pipeline::Filters {
        start_slot: config.start_slot.unwrap_or(0),
        end_slot: config.end_slot.unwrap_or(u64::MAX),
        slot_range_mode,
        start_slot_configured: config.start_slot.is_some(),
        leader_slots: None,
    };
    if slot_range_mode {
        info!(
            "Slot-range mode: slots {}..{} (silence timeout: {}s)",
            filters_base.start_slot,
            if filters_base.end_slot == u64::MAX { "∞".to_string() } else { filters_base.end_slot.to_string() },
            config.silence_timeout_secs
        );
    } else {
        info!("Benchmark duration: {}s (silence timeout: {}s)", config.duration_secs.max(1), config.silence_timeout_secs);
    }

    let leader_slots: Option<HashSet<u64>> = if !config.leader_pubkey.is_empty() {
        if config.rpc_url.is_empty() {
            anyhow::bail!("leader_pubkey is set but rpc_url is missing — need an RPC endpoint to fetch the leader schedule");
        }
        Some(leader::fetch_leader_slots(&config.rpc_url, &config.leader_pubkey).await?)
    } else {
        None
    };
    let leader_map: Option<HashMap<u64, String>> = if !config.analysis.leader_schedule.is_empty() {
        Some(replay::load_leader_map(Path::new(&config.analysis.leader_schedule))?)
    } else if !config.rpc_url.is_empty() {
        match leader::fetch_leader_map(&config.rpc_url).await {
            Ok(m) => Some(m),
            Err(e) => {
                warn!("could not fetch the full leader schedule ({e:#}); by-leader split disabled");
                None
            }
        }
    } else {
        None
    };

    // Clock: anchor + discontinuity monitor.
    let clock = ClockSync::with_reader(Box::new(clock::SystemClock), config.clock.step_threshold_ns.unwrap_or(clock::DEFAULT_STEP_THRESHOLD_NS));
    let clock_stop = Arc::new(AtomicBool::new(false));
    let clock_mon = clock.start_monitor(Duration::from_millis(config.clock.monitor_interval_ms.unwrap_or(100)), clock_stop.clone());

    let registry = Arc::new(Registry::new());
    let cancel = CancellationToken::new();
    let start_wall = Utc::now();
    let started = Instant::now();
    let activity = Arc::new(AtomicBool::new(true));

    let classifier = validate::Classifier::new(if config.leader_pubkey.is_empty() { None } else { Some(config.leader_pubkey.as_str()) })?;
    if classifier.verify_enabled() {
        info!("Shred signature verification ENABLED against leader {}", config.leader_pubkey);
    } else {
        info!("Shred validity: structural only (signature verification off)");
    }

    let mut filters = filters_base;
    filters.leader_slots = leader_slots.map(Arc::new);
    let pipe = pipeline::Pipeline::start(registry.clone(), clock.clone(), config.pipeline.to_cfg(), filters, cancel.clone(), activity.clone());
    let counters = SourceCounters::new();

    let mut next_id: u32 = 0;
    let mut alloc_id = || {
        let id = SourceId(next_id);
        next_id += 1;
        id
    };
    let mut active_shred_sources: Vec<(SourceId, String)> = Vec::new();
    let mut active_entry_sources: Vec<(SourceId, String)> = Vec::new();
    let mut source_names: HashMap<SourceId, String> = HashMap::new();

    let total_raw_udp = config.sources.raw_udp.iter().filter(|c| c.enabled).count();
    for (i, cfg) in config.sources.raw_udp.iter().filter(|c| c.enabled).enumerate() {
        let name = source_name(&cfg.name, "Raw UDP", i, total_raw_udp);
        let id = alloc_id();
        info!("Starting {} on {}", name, cfg.bind_addr);
        let mut c = cfg.clone();
        c.name = name.clone();
        sources::raw_udp::run(c, id, clock.clone(), classifier.clone(), pipe.shred_tx.clone(), counters.clone(), cancel.clone()).await?;
        source_names.insert(id, name.clone());
        active_shred_sources.push((id, name));
    }

    let total_jito = config.sources.jito.iter().filter(|c| c.enabled).count();
    for (i, cfg) in config.sources.jito.iter().filter(|c| c.enabled).enumerate() {
        let has_udp = !cfg.block_engine_url.is_empty() || !cfg.proxy_udp_addr.is_empty();
        let has_grpc = !cfg.proxy_grpc_addr.is_empty();
        let shred_name = source_name(&cfg.name, "Jito ShredStream", i, total_jito);
        let entry_name = if cfg.name.is_empty() { source_name("", "Jito Entries", i, total_jito) } else { format!("{} (entries)", cfg.name) };
        let shred_id = alloc_id();
        let entry_id = alloc_id();
        if has_udp {
            info!("Starting {} (UDP shreds)", shred_name);
            source_names.insert(shred_id, shred_name.clone());
            active_shred_sources.push((shred_id, shred_name));
        }
        if has_grpc {
            info!("Starting {} on {}", entry_name, cfg.proxy_grpc_addr);
            source_names.insert(entry_id, entry_name.clone());
            active_entry_sources.push((entry_id, entry_name));
        }
        sources::jito::run(cfg.clone(), shred_id, entry_id, clock.clone(), classifier.clone(), pipe.shred_tx.clone(), pipe.slot_tx.clone(), counters.clone(), cancel.clone()).await?;
    }

    let total_dz = config.sources.doublezero.iter().filter(|c| c.enabled).count();
    for (i, cfg) in config.sources.doublezero.iter().filter(|c| c.enabled).enumerate() {
        let name = source_name(&cfg.name, "DoubleZero", i, total_dz);
        let id = alloc_id();
        info!("Starting {} ({}:{})", name, cfg.multicast_group, cfg.port);
        sources::doublezero::run(cfg.clone(), id, clock.clone(), classifier.clone(), pipe.shred_tx.clone(), counters.clone(), cancel.clone()).await?;
        source_names.insert(id, name.clone());
        active_shred_sources.push((id, name));
    }

    let total_ys = config.sources.yellowstone.iter().filter(|c| c.enabled).count();
    for (i, cfg) in config.sources.yellowstone.iter().filter(|c| c.enabled).enumerate() {
        let name = source_name(&cfg.name, "Yellowstone", i, total_ys);
        let id = alloc_id();
        info!("Starting {} on {}", name, cfg.endpoint);
        let account_source_id = if !cfg.account_pubkey.is_empty() {
            let acct_name = if cfg.account_name.is_empty() { format!("{} (account)", name) } else { cfg.account_name.clone() };
            let acct_id = alloc_id();
            info!("  → account subscription: {} ({})", acct_name, cfg.account_pubkey);
            source_names.insert(acct_id, acct_name.clone());
            active_entry_sources.push((acct_id, acct_name));
            Some(acct_id)
        } else {
            None
        };
        sources::yellowstone::run(cfg.clone(), id, account_source_id, pipe.slot_tx.clone(), pipe.grpc_tx.clone(), counters.clone(), cancel.clone(), clock.clone()).await?;
        source_names.insert(id, name.clone());
        active_entry_sources.push((id, name));
    }

    {
        use std::collections::BTreeMap;
        use std::net::Ipv4Addr;
        type Member = (String, SourceId, HashSet<Ipv4Addr>, HashSet<Ipv4Addr>, usize, Option<usize>);
        let total_pcap = config.sources.pcap.iter().filter(|c| c.enabled).count();
        let mut groups: BTreeMap<(u16, String), Vec<Member>> = BTreeMap::new();
        for (i, cfg) in config.sources.pcap.iter().filter(|c| c.enabled).enumerate() {
            let name = source_name(&cfg.name, "Raw Capture", i, total_pcap);
            let id = alloc_id();
            let include: HashSet<Ipv4Addr> = cfg.source_ips.iter().filter_map(|s| s.parse().ok()).collect();
            let exclude: HashSet<Ipv4Addr> = cfg.exclude_ips.iter().filter_map(|s| s.parse().ok()).collect();
            groups.entry((cfg.port, cfg.interface.clone())).or_default().push((name.clone(), id, include, exclude, cfg.recv_buf_size, cfg.pin_cpu));
            source_names.insert(id, name.clone());
            active_shred_sources.push((id, name));
        }
        for ((port, interface), members) in groups {
            let iface_display = if interface.is_empty() { "all".to_string() } else { interface.clone() };
            let member_names: Vec<&str> = members.iter().map(|m| m.0.as_str()).collect();
            info!("Starting pcap socket (port={}, iface={}) for: {:?}", port, iface_display, member_names);
            let recv_buf = members.iter().map(|m| m.4).max().unwrap_or(0);
            let pin_cpu = members.iter().find_map(|m| m.5);
            let routes: Vec<sources::pcap::PcapRoute> = members
                .into_iter()
                .map(|(_, id, include, exclude, _, _)| sources::pcap::PcapRoute { source_id: id, include_ips: include, exclude_ips: exclude })
                .collect();
            sources::pcap::run(port, interface, recv_buf, routes, clock.clone(), classifier.clone(), pin_cpu, pipe.shred_tx.clone(), counters.clone(), cancel.clone()).await?;
        }
    }

    // Silence-timeout monitor.
    {
        let activity = Arc::clone(&activity);
        let cancel_silence = cancel.clone();
        let timeout_secs = config.silence_timeout_secs;
        tokio::spawn(async move {
            let mut silent_secs = 0u64;
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if cancel_silence.is_cancelled() {
                    break;
                }
                if !activity.swap(false, Ordering::Relaxed) {
                    silent_secs += 1;
                    if silent_secs >= timeout_secs {
                        warn!("No shreds received for {}s — stopping run", timeout_secs);
                        cancel_silence.cancel();
                        break;
                    }
                } else {
                    silent_secs = 0;
                }
            }
        });
    }

    info!("Benchmark running... press Ctrl+C to stop early");
    if config.duration_secs > 0 && !slot_range_mode {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(config.duration_secs)) => { info!("Duration elapsed, stopping..."); }
            _ = cancel.cancelled() => { info!("Stopped early"); }
            _ = tokio::signal::ctrl_c() => { info!("Ctrl+C received, stopping..."); }
        }
    } else {
        tokio::select! {
            _ = cancel.cancelled() => { info!("Run complete (slot range or silence timeout)"); }
            _ = tokio::signal::ctrl_c() => { info!("Ctrl+C received, stopping..."); }
        }
    }

    cancel.cancel();
    // Receive threads poll cancellation every 100 ms; give them time to exit
    // and flush counters, then drain the aggregator.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let metrics = pipe.metrics.clone();
    let drained = tokio::task::spawn_blocking(move || pipe.finish(Duration::from_secs(5))).await?;
    if !drained {
        warn!("aggregator did not drain in time; some queued events may be missing from the results");
    }
    clock_stop.store(true, Ordering::Relaxed);
    let _ = clock_mon.join();
    let clock_report = clock.report();
    if !clock_report.ok {
        warn!("{} clock discontinuities during the run — see the report's clock section", clock_report.events.len());
    }

    let actual_duration = started.elapsed().as_secs_f64();
    info!("Collected {} unique shreds across {} slots", registry.shreds.len(), registry.slots.len());

    let bench_stats = compute_stats(&registry, &active_shred_sources, &active_entry_sources, &counters, actual_duration);
    let leader_pub = if config.leader_pubkey.is_empty() { None } else { Some(config.leader_pubkey.as_str()) };
    print_results(&bench_stats, start_wall, leader_pub);

    let acfg = config.analysis.to_cfg();
    let windows = clock.suspect_windows();
    let analysis = paired::analyze(
        &paired::AnalysisInput {
            registry: &registry,
            sources: &active_shred_sources,
            entry_sources: &active_entry_sources,
            suspect_windows: &windows,
            leader_of_slot: leader_map.as_ref(),
        },
        &acfg,
    );
    let rep = report::build(report::ReportInputs {
        experiment_id: if config.output.experiment_id.is_empty() { format!("live-{}", start_wall.format("%Y%m%dT%H%M%SZ")) } else { config.output.experiment_id.clone() },
        mode: "live",
        input_hash: "n/a (live capture)".into(),
        configuration_hash: report::config_hash(&cfg_text),
        registry: &registry,
        sources: &active_shred_sources,
        counters: &counters,
        analysis,
        replay_inputs: None,
        metrics: &metrics,
        clock: Some(clock_report),
        started_utc: start_wall.to_rfc3339(),
        wall_secs: actual_duration,
    });
    println!("{}", report::markdown(&rep));
    if let Some(prefix) = report_prefix {
        write_report(&prefix, &rep)?;
    }
    if let Some(path) = log_path {
        info!("Writing log to {}", path);
        write_log(&registry, &path, &source_names).with_context(|| format!("Failed to write log: {}", path))?;
        println!("  Log written to: {}", path);
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Replay
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct ReplayFile {
    replay: replay::ReplaySection,
    #[serde(default)]
    analysis: config::AnalysisSection,
    #[serde(default)]
    pipeline: config::PipelineSection,
    #[serde(default)]
    output: config::OutputConfig,
}

#[allow(clippy::too_many_arguments)]
fn replay_main(
    path: &str,
    report_prefix: Option<String>,
    order: Option<replay::ReplayOrder>,
    mode: Option<replay::ReplayMode>,
    speed: Option<f64>,
    burst_size: Option<usize>,
    log_file: Option<String>,
) -> Result<()> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    let mut rf: ReplayFile = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    if let Some(o) = order {
        rf.replay.order = o;
    }
    if let Some(m) = mode {
        rf.replay.mode = m;
    }
    if let Some(s) = speed {
        rf.replay.speed = s;
    }
    if let Some(b) = burst_size {
        rf.replay.burst_size = b;
    }
    let base: PathBuf = Path::new(path).parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let acfg = rf.analysis.to_cfg();
    let pcfg = rf.pipeline.to_cfg();
    let started = Utc::now();
    let out = replay::run(&rf.replay, &base, validate::Classifier::new(None)?, pcfg.clone())?;

    let leader_map = if rf.analysis.leader_schedule.is_empty() { None } else { Some(replay::load_leader_map(&replay::resolve(&base, &rf.analysis.leader_schedule))?) };
    let analysis = paired::analyze(
        &paired::AnalysisInput { registry: &out.registry, sources: &out.sources, entry_sources: &[], suspect_windows: &[], leader_of_slot: leader_map.as_ref() },
        &acfg,
    );
    let input_hash = replay::sha256_hex(out.inputs.iter().map(|i| i.sha256.clone()).collect::<Vec<_>>().join("\n").as_bytes());
    let effective = serde_json::json!({
        "replay": &rf.replay,
        "analysis": &acfg,
        "pipeline": format!("{:?}", pcfg),
        "leader_schedule_sha256": if rf.analysis.leader_schedule.is_empty() { String::new() } else { replay::sha256_file(&replay::resolve(&base, &rf.analysis.leader_schedule))? },
    });
    let rep = report::build(report::ReportInputs {
        experiment_id: if rf.output.experiment_id.is_empty() { format!("replay-{}", &input_hash[..12]) } else { rf.output.experiment_id.clone() },
        mode: "replay",
        input_hash,
        configuration_hash: replay::sha256_hex(effective.to_string().as_bytes()),
        registry: &out.registry,
        sources: &out.sources,
        counters: &out.counters,
        analysis,
        replay_inputs: Some(out.inputs.clone()),
        metrics: &out.metrics,
        clock: None,
        started_utc: started.to_rfc3339(),
        wall_secs: out.wall_secs,
    });
    println!("{}", report::markdown(&rep));
    let prefix = report_prefix.or_else(|| (!rf.output.report.is_empty()).then(|| replay::resolve(&base, &rf.output.report).to_string_lossy().to_string()));
    if let Some(p) = prefix {
        write_report(&p, &rep)?;
    } else {
        println!("  results_hash: {}", rep.results_hash);
    }
    if let Some(lf) = log_file {
        let names: HashMap<SourceId, String> = out.sources.iter().cloned().collect();
        write_log(&out.registry, &lf, &names)?;
        println!("  Log written to: {lf}");
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Synth / bench
// ─────────────────────────────────────────────────────────────────────────────

fn synth_main(path: &str, out_dir: &str) -> Result<()> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    let cfg: synth::SynthConfig = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    let out = synth::generate(&cfg);
    synth::write(&cfg, &out, Path::new(out_dir))?;
    println!("synthetic captures written to {out_dir} ({} shreds emitted per source before loss)", out.truth.shreds_emitted);
    for p in &out.truth.pairs {
        println!("  truth {} − {}: mean Δ {:.1} ns (busy {:.1}, quiet {:.1})", p.a, p.b, p.expected_mean_delta_ns, p.busy_slots, p.quiet_slots);
    }
    Ok(())
}

fn bench_main(path: &str, out_dir: &str, only: Option<String>) -> Result<()> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    let cfg: bench::BenchConfig = toml::from_str(&text).with_context(|| format!("parse {path}"))?;
    std::fs::create_dir_all(out_dir)?;
    let want: Option<Vec<String>> = only.map(|s| s.split(',').map(|x| x.trim().to_string()).collect());
    let env = bench::environment();
    let mut results = Vec::new();
    for sc in &cfg.scenario {
        if let Some(w) = &want {
            if !w.contains(&sc.name) {
                continue;
            }
        }
        let r = bench::run_scenario(&cfg.bench, sc)?;
        let t = &r.totals;
        println!(
            "{:<28} target {:>7} pps  achieved {:>9.0}  sent {:>9}  sock_drop {:>7}  chan_drop {:>7}  unexplained {:>3}  proc p99 {:>8} ns  CPU {:>5.0} ns/pkt{}",
            r.name,
            r.target_pps,
            r.achieved_pps,
            t.get("sent").copied().unwrap_or(0),
            t.get("socket_drops").copied().unwrap_or(0),
            t.get("channel_drops").copied().unwrap_or(0),
            t.get("unexplained_kernel_stage").copied().unwrap_or(0) + t.get("unexplained_app_stage").copied().unwrap_or(0),
            r.aggregator.processing_latency_ns.p99,
            r.process.cpu_ns_per_received_packet,
            r.aborted.as_ref().map(|a| format!("  ABORTED: {a}")).unwrap_or_default()
        );
        results.push(r);
        // Write after every scenario so partial results survive an abort.
        let doc = serde_json::json!({ "config_sha256": report::config_hash(&text), "environment": &env, "scenarios": &results });
        std::fs::write(Path::new(out_dir).join("bench.json"), serde_json::to_string_pretty(&doc)?)?;
    }
    std::fs::write(Path::new(out_dir).join("bench.md"), bench::summary_md(&env, &results))?;
    println!("bench results: {}/bench.json and bench.md", out_dir);
    Ok(())
}
