//! Deterministic PCAP replay (Phase 4).
//!
//! ```text
//! pcap files → reader → UDP extract → shred classify → ShredEvent (pcap_file clock)
//!            → bounded channel → aggregator → registry → paired stats → report
//! ```
//!
//! Measurement timestamps come from the pcap records, never from the replay's
//! wall clock, so replay speed changes the *load* on the pipeline but not the
//! measured deltas. With `lossless = true` (default in fast mode) the channel
//! applies backpressure instead of dropping, and the same inputs + config give
//! byte-identical `results` (hashed in the report). `order` lets the same
//! inputs be processed in scrambled orders to check that the registry does
//! not depend on processing order.

use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::cmp::Reverse;
use std::fs::File;
use std::io::BufReader;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::clock::{ClockDomain, ClockSync};
use crate::pcapfile::{extract_udp, PcapReader, RecordError};
use crate::pipeline::{Filters, Pipeline, PipelineCfg, PipelineMetrics};
use crate::registry::{Registry, ShredEvent, SourceCounters, SourceId};
use crate::validate::{Classifier, Outcome};

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Default, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum ReplayMode {
    /// As fast as possible, no sleeps.
    #[default]
    Fast,
    /// Preserve recorded inter-arrival intervals.
    Realtime,
    /// Preserve intervals divided by `speed`.
    Scaled,
    /// Send `burst_size` packets back to back at each burst's recorded start.
    Burst,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Default, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum ReplayOrder {
    /// k-way merge by (timestamp, input index, record index).
    #[default]
    Timestamp,
    /// Input 0 entirely, then input 1, … (worst case for the old registry).
    File,
    /// One record from each input in turn.
    RoundRobin,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReplaySourceCfg {
    pub name: String,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub src_ips: Vec<String>,
    #[serde(default)]
    pub exclude_ips: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReplayInput {
    pub path: String,
    /// Inputs captured on the same host clock share a group. Required when
    /// there is more than one input.
    #[serde(default)]
    pub clock_group: String,
    /// Logical sources carved out of this file. Empty = one source, named
    /// after the file, taking every UDP packet.
    #[serde(default)]
    pub sources: Vec<ReplaySourceCfg>,
}

fn default_speed() -> f64 {
    1.0
}
fn default_burst() -> usize {
    1000
}
fn default_gap_ms() -> u64 {
    1000
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReplaySection {
    #[serde(default)]
    pub mode: ReplayMode,
    #[serde(default = "default_speed")]
    pub speed: f64,
    #[serde(default = "default_burst")]
    pub burst_size: usize,
    #[serde(default)]
    pub order: ReplayOrder,
    /// Block on a full channel instead of dropping. Default: true in fast
    /// mode, false in timed modes (which are load tests).
    #[serde(default)]
    pub lossless: Option<bool>,
    /// Report a gap when consecutive records of one file are further apart.
    #[serde(default = "default_gap_ms")]
    pub gap_warn_ms: u64,
    pub inputs: Vec<ReplayInput>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct InputStats {
    pub path: String,
    pub sha256: String,
    pub clock_group: String,
    pub linktype: u32,
    pub records: u64,
    pub bytes: u64,
    pub unsupported: BTreeMap<String, u64>,
    pub no_route: u64,
    pub truncated_file: bool,
    pub first_ts_ns: i64,
    pub last_ts_ns: i64,
    pub ts_backwards: u64,
    pub max_backwards_ns: i64,
    pub gaps_over_threshold: u64,
    pub max_gap_ns: i64,
}

pub struct ReplayOutcome {
    pub registry: Arc<Registry>,
    pub sources: Vec<(SourceId, String)>,
    pub counters: SourceCounters,
    pub inputs: Vec<InputStats>,
    pub metrics: Arc<PipelineMetrics>,
    pub wall_secs: f64,
    #[allow(dead_code)]
    pub lossless: bool,
    #[allow(dead_code)]
    pub epoch_ns: i64,
}

struct Route {
    id: SourceId,
    dst_port: Option<u16>,
    include: HashSet<Ipv4Addr>,
    exclude: HashSet<Ipv4Addr>,
}

impl Route {
    fn matches(&self, port: u16, ip: Ipv4Addr) -> bool {
        if let Some(p) = self.dst_port {
            if p != port {
                return false;
            }
        }
        if !self.include.is_empty() && !self.include.contains(&ip) {
            return false;
        }
        !self.exclude.contains(&ip)
    }
}

struct Stream {
    reader: PcapReader<BufReader<File>>,
    buf: Vec<u8>,
    head: Option<(i64, u64)>, // (ts, record index) of the record in buf
    done: bool,
}

impl Stream {
    fn advance(&mut self, stats: &mut InputStats) -> Result<()> {
        match self.reader.next_record(&mut self.buf)? {
            Ok(Some((ts, _))) => {
                let idx = stats.records;
                if idx > 0 {
                    let d = ts - stats.last_ts_ns;
                    if d < 0 {
                        stats.ts_backwards += 1;
                        stats.max_backwards_ns = stats.max_backwards_ns.max(-d);
                    }
                    stats.max_gap_ns = stats.max_gap_ns.max(d);
                } else {
                    stats.first_ts_ns = ts;
                }
                stats.records += 1;
                stats.bytes += self.buf.len() as u64;
                stats.last_ts_ns = ts;
                self.head = Some((ts, idx));
            }
            Ok(None) => {
                self.head = None;
                self.done = true;
            }
            Err(RecordError::TruncatedFile) => {
                stats.truncated_file = true;
                self.head = None;
                self.done = true;
            }
        }
        Ok(())
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sha256_file(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(bytes))
}

/// Resolve input paths relative to the config file's directory.
pub fn resolve(base: &Path, p: &str) -> std::path::PathBuf {
    let pb = Path::new(p);
    if pb.is_absolute() { pb.to_path_buf() } else { base.join(pb) }
}

pub fn run(
    cfg: &ReplaySection,
    base_dir: &Path,
    classifier: Classifier,
    pipeline_cfg: PipelineCfg,
) -> Result<ReplayOutcome> {
    if cfg.inputs.is_empty() {
        bail!("replay: no [[replay.inputs]] configured");
    }
    if cfg.inputs.len() > 1 && cfg.inputs.iter().any(|i| i.clock_group.is_empty()) {
        bail!(
            "replay: with more than one input every input needs clock_group = \"…\" \
             (inputs captured on the same host share a group; different hosts' clocks are never compared)"
        );
    }
    if matches!(cfg.mode, ReplayMode::Scaled | ReplayMode::Realtime | ReplayMode::Burst) && cfg.speed <= 0.0 {
        bail!("replay: speed must be > 0");
    }
    let lossless = cfg.lossless.unwrap_or(cfg.mode == ReplayMode::Fast);

    // Sources and clock groups, in config order.
    let mut group_ids: Vec<String> = Vec::new();
    let mut sources: Vec<(SourceId, String)> = Vec::new();
    let mut routes: Vec<Vec<Route>> = Vec::new();
    let mut streams: Vec<Stream> = Vec::new();
    let mut stats: Vec<InputStats> = Vec::new();
    let mut domains: Vec<ClockDomain> = Vec::new();
    let mut names = HashSet::new();
    for inp in &cfg.inputs {
        let path = resolve(base_dir, &inp.path);
        let grp = if inp.clock_group.is_empty() { "default".to_string() } else { inp.clock_group.clone() };
        let gid = match group_ids.iter().position(|g| *g == grp) {
            Some(p) => p,
            None => {
                group_ids.push(grp.clone());
                group_ids.len() - 1
            }
        };
        domains.push(ClockDomain::pcap(gid as u16));
        let sha = sha256_file(&path)?;
        let reader = PcapReader::new(BufReader::with_capacity(1 << 20, File::open(&path).with_context(|| format!("open {}", path.display()))?))
            .with_context(|| format!("{}", path.display()))?;
        let mut st = InputStats { path: inp.path.clone(), sha256: sha, clock_group: grp, linktype: reader.linktype, ..Default::default() };
        let srcs: Vec<ReplaySourceCfg> = if inp.sources.is_empty() {
            let stem = path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| inp.path.clone());
            vec![ReplaySourceCfg { name: stem, dst_port: None, src_ips: vec![], exclude_ips: vec![] }]
        } else {
            inp.sources.clone()
        };
        let mut rs = Vec::new();
        for s in srcs {
            if !names.insert(s.name.clone()) {
                bail!("replay: duplicate source name {:?}", s.name);
            }
            let id = SourceId(sources.len() as u32);
            let parse = |v: &Vec<String>| -> Result<HashSet<Ipv4Addr>> {
                v.iter().map(|x| x.parse::<Ipv4Addr>().with_context(|| format!("bad IP {x:?}"))).collect()
            };
            rs.push(Route { id, dst_port: s.dst_port, include: parse(&s.src_ips)?, exclude: parse(&s.exclude_ips)? });
            sources.push((id, s.name));
        }
        routes.push(rs);
        let mut stream = Stream { reader, buf: Vec::with_capacity(2048), head: None, done: false };
        stream.advance(&mut st)?;
        streams.push(stream);
        stats.push(st);
    }
    let epoch = streams.iter().filter_map(|s| s.head.map(|h| h.0)).min().unwrap_or(0);

    let registry = Arc::new(Registry::new());
    let counters = SourceCounters::new();
    for (id, _) in &sources {
        counters.get(*id).set_mode("pcap_file (record header timestamp)");
    }
    let cancel = CancellationToken::new();
    let pipeline = Pipeline::start(
        registry.clone(),
        ClockSync::new(),
        pipeline_cfg,
        Filters::default(),
        cancel.clone(),
        Arc::new(AtomicBool::new(false)),
    );
    let tx = pipeline.shred_tx.clone();
    let per: Vec<_> = sources.iter().map(|(id, _)| counters.get(*id)).collect();
    let gap_ns = cfg.gap_warn_ms as i64 * 1_000_000;

    let started = Instant::now();
    let wait_until = |rel_ns: i64| {
        let target = Duration::from_nanos((rel_ns.max(0) as f64 / cfg.speed) as u64);
        loop {
            let el = started.elapsed();
            if el >= target {
                break;
            }
            let left = target - el;
            if left > Duration::from_micros(200) {
                std::thread::sleep(left - Duration::from_micros(100));
            } else {
                std::hint::spin_loop();
            }
        }
    };

    let mut heap: BinaryHeap<Reverse<(i64, usize, u64)>> = BinaryHeap::new();
    if cfg.order == ReplayOrder::Timestamp {
        for (i, s) in streams.iter().enumerate() {
            if let Some((ts, idx)) = s.head {
                heap.push(Reverse((ts, i, idx)));
            }
        }
    }
    let mut rr_next = 0usize;
    let mut file_cur = 0usize;
    let mut sent_in_burst = 0usize;

    loop {
        // Pick the next input to emit from.
        let i = match cfg.order {
            ReplayOrder::Timestamp => match heap.pop() {
                Some(Reverse((_, i, _))) => i,
                None => break,
            },
            ReplayOrder::File => {
                while file_cur < streams.len() && streams[file_cur].done {
                    file_cur += 1;
                }
                if file_cur >= streams.len() {
                    break;
                }
                file_cur
            }
            ReplayOrder::RoundRobin => {
                let n = streams.len();
                let mut found = None;
                for k in 0..n {
                    let j = (rr_next + k) % n;
                    if !streams[j].done {
                        found = Some(j);
                        break;
                    }
                }
                match found {
                    Some(j) => {
                        rr_next = j + 1;
                        j
                    }
                    None => break,
                }
            }
        };
        let (ts, _) = streams[i].head.expect("selected stream has a head");
        let rel = ts - epoch;

        match cfg.mode {
            ReplayMode::Fast => {}
            ReplayMode::Realtime | ReplayMode::Scaled => wait_until(rel),
            ReplayMode::Burst => {
                if sent_in_burst == 0 {
                    wait_until(rel);
                }
                sent_in_burst = (sent_in_burst + 1) % cfg.burst_size.max(1);
            }
        }

        let linktype = streams[i].reader.linktype;
        match extract_udp(linktype, &streams[i].buf) {
            Err(why) => *stats[i].unsupported.entry(why.as_str().to_string()).or_default() += 1,
            Ok(udp) => {
                let mut matched = false;
                for r in &routes[i] {
                    if !r.matches(udp.dst_port, udp.src_ip) {
                        continue;
                    }
                    matched = true;
                    let c = &per[r.id.0 as usize];
                    c.rx_packets.fetch_add(1, Ordering::Relaxed);
                    match classifier.classify(udp.payload) {
                        Outcome::Broken => {
                            c.broken.fetch_add(1, Ordering::Relaxed);
                        }
                        Outcome::Shred { key, validity } => {
                            let ev = ShredEvent { source: r.id, key, t_ns: rel, domain: domains[i], user_t_ns: i64::MIN, validity };
                            if lossless {
                                if tx.blocking_send(ev).is_err() {
                                    bail!("replay: pipeline closed unexpectedly");
                                }
                            } else if tx.try_send(ev).is_err() {
                                c.channel_drops.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                if !matched {
                    stats[i].no_route += 1;
                }
            }
        }

        // Advance the stream we consumed from.
        let before = stats[i].records;
        streams[i].advance(&mut stats[i])?;
        if stats[i].records > before && stats[i].records > 1 {
            let d = stats[i].last_ts_ns - ts;
            if d > gap_ns {
                stats[i].gaps_over_threshold += 1;
            }
        }
        if cfg.order == ReplayOrder::Timestamp {
            if let Some((nts, nidx)) = streams[i].head {
                heap.push(Reverse((nts, i, nidx)));
            }
        }
    }
    drop(tx);
    let metrics = pipeline.metrics.clone();
    if !pipeline.finish(Duration::from_secs(600)) {
        bail!("replay: aggregator did not drain");
    }
    for c in &per {
        c.finished.store(true, Ordering::Release);
    }
    let wall_secs = started.elapsed().as_secs_f64();
    info!(
        "replay done: {} records from {} inputs in {:.2}s ({} shred arrivals recorded)",
        stats.iter().map(|s| s.records).sum::<u64>(),
        stats.len(),
        wall_secs,
        registry.recorded.load(Ordering::Relaxed)
    );
    Ok(ReplayOutcome { registry, sources, counters, inputs: stats, metrics, wall_secs, lossless, epoch_ns: epoch })
}

/// Map from slot to leader name for replay/synthetic inputs, from a JSON file
/// `{ "<slot>": "<leader>", ... }`.
pub fn load_leader_map(path: &Path) -> Result<HashMap<u64, String>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let raw: BTreeMap<String, String> = serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    raw.into_iter()
        .map(|(k, v)| Ok((k.parse::<u64>().with_context(|| format!("bad slot {k:?}"))?, v)))
        .collect()
}
