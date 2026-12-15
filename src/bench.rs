//! Controlled packet-burst benchmark over loopback (Phase 5).
//!
//! Each scenario starts N real UDP receive sources (the same code as live
//! Raw UDP: kernel timestamps, recvmmsg, SO_RXQ_OVFL) on 127.0.0.1 and the real
//! aggregator pipeline, then a paced generator thread sends shred-shaped
//! packets: every shred goes to source 0, 1, …, N−1 in that order, in bursts
//! of `burst` packets started every `burst / pps` seconds.
//!
//! Loss accounting per source, after the generator stops and the sockets
//! drain:
//!
//! ```text
//! sent        = rx_packets + socket_drops + unexplained          (kernel stage)
//! rx_packets  = broken + channel_drops + enqueued                (application stage)
//! Σ enqueued  = registry.recorded                                (aggregator)
//! ```
//!
//! `socket_drops` is read two ways (SO_RXQ_OVFL cmsg, /proc/net/udp `drops`).
//!
//! This measures *processing* capacity and the measurement path's overhead
//! on this host. It says nothing about network arrival latency of real
//! Solana paths; loopback has no NIC, no wire and no remote sender.

use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::clock::ClockSync;
use crate::config::RawUdpConfig;
use crate::hist::HistSummary;
use crate::paired::{analyze, AnalysisCfg, AnalysisInput};
use crate::pipeline::{Filters, Pipeline, PipelineCfg};
use crate::registry::{Registry, SourceCounters, SourceId, ThreadUsage};
use crate::shred::ShredType;
use crate::validate::Classifier;

fn d_sources() -> usize {
    3
}
fn d_port() -> u16 {
    39_100
}
fn d_rcvbuf() -> usize {
    8 << 20
}
fn d_sps() -> u32 {
    1_000
}
fn d_retain() -> u64 {
    64
}
fn d_rss() -> u64 {
    3_000
}
fn d_settle() -> u64 {
    500
}
fn d_reps() -> u32 {
    500
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BenchGlobal {
    #[serde(default = "d_sources")]
    pub sources: usize,
    #[serde(default = "d_port")]
    pub base_port: u16,
    #[serde(default = "d_rcvbuf")]
    pub recv_buf_size: usize,
    #[serde(default = "d_sps")]
    pub shreds_per_slot: u32,
    #[serde(default = "d_retain")]
    pub retain_slots: u64,
    /// Abort a scenario if the process RSS exceeds this (MB).
    #[serde(default = "d_rss")]
    pub max_rss_mb: u64,
    /// CPUs for the receive threads when a scenario has `pin = true`.
    #[serde(default)]
    pub rx_cpus: Vec<usize>,
    #[serde(default)]
    pub agg_cpu: Option<usize>,
    #[serde(default)]
    pub gen_cpu: Option<usize>,
    #[serde(default = "d_settle")]
    pub settle_ms: u64,
    /// Bootstrap reps for the per-scenario paired sanity check.
    #[serde(default = "d_reps")]
    pub bootstrap_reps: u32,
}

impl Default for BenchGlobal {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Scenario {
    pub name: String,
    /// Total packets per second across all sources.
    pub pps: u64,
    /// Packets per burst (total across sources).
    pub burst: u64,
    pub duration_secs: u64,
    #[serde(default)]
    pub pin: bool,
    #[serde(default)]
    pub channel_capacity: Option<usize>,
    #[serde(default)]
    pub consumer_delay_ns: u64,
    #[serde(default)]
    pub malformed_rate: f64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BenchConfig {
    #[serde(default)]
    pub bench: BenchGlobal,
    pub scenario: Vec<Scenario>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SourceBench {
    pub name: String,
    pub sent: u64,
    pub rx_packets: u64,
    pub socket_drops_rxq_ovfl: u64,
    pub socket_drops_proc_net_udp: Option<u64>,
    pub unexplained_kernel_stage: i64,
    pub broken: u64,
    pub channel_drops: u64,
    pub enqueued: u64,
    pub ts_kernel: u64,
    pub ts_user: u64,
    pub ts_missing_cmsg: u64,
    pub ts_mode: String,
    pub kernel_to_user_ns: HistSummary,
    pub cpu: Option<ThreadUsage>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct AggBench {
    pub cpu: Option<ThreadUsage>,
    pub busy_secs: f64,
    pub recorded: u64,
    pub events_per_busy_sec: f64,
    pub processing_latency_ns: HistSummary,
    pub kernel_to_registry_ns: HistSummary,
    pub queue_depth: HistSummary,
    pub queue_depth_max: u64,
    pub channel_capacity: usize,
    pub reorders: u64,
    pub evicted_keys: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ProcBench {
    pub cpu_user_us: u64,
    pub cpu_sys_us: u64,
    pub voluntary_ctx_switches: u64,
    pub involuntary_ctx_switches: u64,
    pub peak_rss_mb: f64,
    pub cache_misses_user: Option<u64>,
    pub instructions_user: Option<u64>,
    pub perf_note: String,
    pub cpu_ns_per_received_packet: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct PairSanity {
    pub a: String,
    pub b: String,
    pub matched: u64,
    pub median_delta_ns: f64,
    pub p99_delta_ns: f64,
    pub win_rate_a: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ScenarioResult {
    pub name: String,
    pub scenario: Option<Scenario>,
    pub target_pps: u64,
    pub achieved_pps: f64,
    pub generator_seconds: f64,
    pub generator_max_lateness_us: f64,
    pub generator_send_errors: u64,
    pub generator_cpu: Option<ThreadUsage>,
    pub malformed_sent: u64,
    pub sources: Vec<SourceBench>,
    pub totals: BTreeMap<String, i64>,
    pub aggregator: AggBench,
    pub process: ProcBench,
    pub paired_sanity: Vec<PairSanity>,
    pub aborted: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Host introspection
// ─────────────────────────────────────────────────────────────────────────────

fn read_trim(p: &str) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

pub fn environment() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let put = |m: &mut BTreeMap<String, String>, k: &str, v: Option<String>| {
        m.insert(k.to_string(), v.unwrap_or_else(|| "n/a".into()));
    };
    put(&mut m, "kernel", read_trim("/proc/sys/kernel/osrelease"));
    put(&mut m, "clocksource", read_trim("/sys/devices/system/clocksource/clocksource0/current_clocksource"));
    put(&mut m, "rmem_max", read_trim("/proc/sys/net/core/rmem_max"));
    put(&mut m, "rmem_default", read_trim("/proc/sys/net/core/rmem_default"));
    put(&mut m, "perf_event_paranoid", read_trim("/proc/sys/kernel/perf_event_paranoid"));
    put(&mut m, "loadavg", read_trim("/proc/loadavg"));
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    put(&mut m, "cpu_model", cpuinfo.lines().find(|l| l.starts_with("model name")).and_then(|l| l.split(':').nth(1)).map(|s| s.trim().to_string()));
    let flags = cpuinfo.lines().find(|l| l.starts_with("flags")).unwrap_or("");
    put(&mut m, "tsc_flags", Some(["constant_tsc", "nonstop_tsc", "tsc_reliable"].iter().filter(|f| flags.split_whitespace().any(|x| x == **f)).cloned().collect::<Vec<_>>().join(",")));
    put(&mut m, "cpus", std::thread::available_parallelism().ok().map(|n| n.to_string()));
    m.insert("os".into(), std::env::consts::OS.into());
    m
}

fn rss_mb() -> Option<f64> {
    let s = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: f64 = s.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096.0 / 1_048_576.0)
}

#[cfg(unix)]
fn rusage_self() -> libc::rusage {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    ru
}

fn tv_us(t: libc::timeval) -> u64 {
    t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64
}

/// `drops` column of /proc/net/udp for a local port (sockets bound on 127.0.0.1 or 0.0.0.0).
fn proc_udp_drops(port: u16) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/net/udp").ok()?;
    let want = format!(":{:04X}", port);
    let mut total = None;
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 13 {
            continue;
        }
        if cols[1].ends_with(&want) {
            let d: u64 = cols[cols.len() - 1].parse().ok()?;
            total = Some(total.unwrap_or(0) + d);
        }
    }
    total
}

// ─────────────────────────────────────────────────────────────────────────────
// perf counters (Linux)
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
mod perf {
    #[repr(C)]
    #[derive(Default)]
    struct Attr {
        type_: u32,
        size: u32,
        config: u64,
        sample_period: u64,
        sample_type: u64,
        read_format: u64,
        flags: u64,
        wakeup_events: u32,
        bp_type: u32,
        config1: u64,
    }
    const PERF_TYPE_HARDWARE: u32 = 0;
    pub const CACHE_MISSES: u64 = 3;
    pub const INSTRUCTIONS: u64 = 1;
    #[cfg(target_arch = "x86_64")]
    const SYS_PERF: libc::c_long = 298;
    #[cfg(target_arch = "aarch64")]
    const SYS_PERF: libc::c_long = 241;

    pub struct Counter(libc::c_int);

    impl Counter {
        /// Count user-space events of this process and every thread it
        /// creates afterwards (inherit).
        pub fn open(config: u64) -> Result<Counter, String> {
            let attr = Attr {
                type_: PERF_TYPE_HARDWARE,
                size: std::mem::size_of::<Attr>() as u32,
                config,
                // inherit (bit 1) | exclude_kernel (bit 5) | exclude_hv (bit 6)
                flags: (1 << 1) | (1 << 5) | (1 << 6),
                ..Default::default()
            };
            let fd = unsafe { libc::syscall(SYS_PERF, &attr as *const Attr, 0 as libc::pid_t, -1 as libc::c_int, -1 as libc::c_int, 0 as libc::c_ulong) };
            if fd < 0 {
                Err(format!("perf_event_open failed: {}", std::io::Error::last_os_error()))
            } else {
                Ok(Counter(fd as libc::c_int))
            }
        }
        pub fn read(&self) -> Option<u64> {
            let mut v = 0u64;
            let n = unsafe { libc::read(self.0, &mut v as *mut u64 as *mut libc::c_void, 8) };
            if n == 8 { Some(v) } else { None }
        }
    }
    impl Drop for Counter {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Generator
// ─────────────────────────────────────────────────────────────────────────────

struct GenResult {
    sent: Vec<u64>,
    errors: u64,
    malformed: u64,
    secs: f64,
    max_late_ns: i64,
    cpu: Option<ThreadUsage>,
}

fn fill_shred(buf: &mut [u8], slot: u64, index: u32, ty: ShredType, garbage: bool) -> usize {
    let len = match ty {
        ShredType::Data => 1203,
        ShredType::Code => 1228,
    };
    buf[64] = if garbage {
        0x00
    } else {
        match ty {
            ShredType::Data => 0x96,
            ShredType::Code => 0x66,
        }
    };
    buf[65..73].copy_from_slice(&slot.to_le_bytes());
    buf[73..77].copy_from_slice(&index.to_le_bytes());
    len
}

#[allow(clippy::too_many_arguments)]
fn generator(
    targets: Vec<SocketAddr>,
    pps: u64,
    burst: u64,
    duration: Duration,
    shreds_per_slot: u32,
    malformed_rate: f64,
    pin: Option<usize>,
    stop: Arc<AtomicBool>,
) -> GenResult {
    if let Some(c) = pin {
        let _ = crate::sources::affinity::pin_current_thread(c);
    }
    let sock = UdpSocket::bind("127.0.0.1:0").expect("generator socket");
    let _ = socket2::SockRef::from(&sock).set_send_buffer_size(8 << 20);
    let n = targets.len();
    let shreds_per_burst = (burst / n as u64).max(1);
    let burst_pkts = shreds_per_burst * n as u64;
    let interval_ns = (burst_pkts as f64 * 1e9 / pps as f64) as i64;
    let mut sent = vec![0u64; n];
    let mut errors = 0u64;
    let mut malformed = 0u64;
    let mut rng = crate::rng::Rng::new(0xbe_9c4);
    let mut shred_no: u64 = 0;
    let first_slot = 400_000_000u64;
    let start = Instant::now();
    let mut max_late = 0i64;
    let mut k: i64 = 0;

    #[cfg(target_os = "linux")]
    let mut batch = linux_send::Batch::new(64, &targets);

    let dur_ns = duration.as_nanos() as i64;
    while k * interval_ns < dur_ns && !stop.load(Ordering::Relaxed) {
        // Wait for this burst's start.
        let due = k * interval_ns;
        loop {
            let el = start.elapsed().as_nanos() as i64;
            if el >= due {
                max_late = max_late.max(el - due);
                break;
            }
            let left = due - el;
            if left > 200_000 {
                std::thread::sleep(Duration::from_nanos((left - 100_000) as u64));
            } else {
                std::hint::spin_loop();
            }
        }
        for _ in 0..shreds_per_burst {
            let slot = first_slot + shred_no / shreds_per_slot as u64;
            let index = (shred_no % shreds_per_slot as u64) as u32;
            let ty = if index % 2 == 0 { ShredType::Data } else { ShredType::Code };
            let garbage = malformed_rate > 0.0 && rng.f64() < malformed_rate;
            shred_no += 1;
            #[cfg(target_os = "linux")]
            {
                for t in 0..n {
                    if batch.push(t, slot, index, ty, garbage) {
                        let (ok, err) = batch.flush(&sock, &mut sent);
                        let _ = ok;
                        errors += err;
                    }
                    if garbage {
                        malformed += 1;
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let mut buf = vec![0u8; 1228];
                for (t, addr) in targets.iter().enumerate() {
                    let len = fill_shred(&mut buf, slot, index, ty, garbage);
                    match sock.send_to(&buf[..len], addr) {
                        Ok(_) => sent[t] += 1,
                        Err(_) => errors += 1,
                    }
                    if garbage {
                        malformed += 1;
                    }
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            let (_, err) = batch.flush(&sock, &mut sent);
            errors += err;
        }
        k += 1;
    }
    GenResult {
        sent,
        errors,
        malformed,
        secs: start.elapsed().as_secs_f64(),
        max_late_ns: max_late,
        cpu: crate::sources::kernel_ts::thread_usage(),
    }
}

#[cfg(target_os = "linux")]
mod linux_send {
    use super::fill_shred;
    use crate::shred::ShredType;
    use std::net::{SocketAddr, UdpSocket};
    use std::os::unix::io::AsRawFd;

    pub struct Batch {
        bufs: Vec<Vec<u8>>,
        lens: Vec<usize>,
        dest: Vec<usize>,
        addrs: Vec<libc::sockaddr_in>,
        n: usize,
    }

    impl Batch {
        pub fn new(cap: usize, targets: &[SocketAddr]) -> Self {
            let addrs = targets
                .iter()
                .map(|t| match t {
                    SocketAddr::V4(v4) => libc::sockaddr_in {
                        sin_family: libc::AF_INET as libc::sa_family_t,
                        sin_port: v4.port().to_be(),
                        sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(v4.ip().octets()) },
                        sin_zero: [0; 8],
                    },
                    _ => panic!("IPv4 targets only"),
                })
                .collect();
            Batch { bufs: (0..cap).map(|_| vec![0u8; 1228]).collect(), lens: vec![0; cap], dest: vec![0; cap], addrs, n: 0 }
        }

        /// Queue one packet; returns true when the batch is full.
        pub fn push(&mut self, target: usize, slot: u64, index: u32, ty: ShredType, garbage: bool) -> bool {
            let i = self.n;
            self.lens[i] = fill_shred(&mut self.bufs[i], slot, index, ty, garbage);
            self.dest[i] = target;
            self.n += 1;
            self.n == self.bufs.len()
        }

        /// sendmmsg the queued packets. Returns (sent, errors) and adds to per-target counts.
        pub fn flush(&mut self, sock: &UdpSocket, sent: &mut [u64]) -> (u64, u64) {
            if self.n == 0 {
                return (0, 0);
            }
            let mut iov: Vec<libc::iovec> = (0..self.n)
                .map(|i| libc::iovec { iov_base: self.bufs[i].as_mut_ptr() as *mut libc::c_void, iov_len: self.lens[i] })
                .collect();
            let mut msgs: Vec<libc::mmsghdr> = (0..self.n)
                .map(|i| {
                    let mut h: libc::msghdr = unsafe { std::mem::zeroed() };
                    h.msg_name = &self.addrs[self.dest[i]] as *const libc::sockaddr_in as *mut libc::c_void;
                    h.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                    h.msg_iov = &mut iov[i];
                    h.msg_iovlen = 1;
                    libc::mmsghdr { msg_hdr: h, msg_len: 0 }
                })
                .collect();
            let mut off = 0usize;
            let mut errors = 0u64;
            while off < self.n {
                let r = unsafe { libc::sendmmsg(sock.as_raw_fd(), msgs[off..].as_mut_ptr(), (self.n - off) as libc::c_uint, 0) };
                if r < 0 {
                    // Count the packet that failed and move on (no retry: pacing stays honest).
                    errors += 1;
                    off += 1;
                    continue;
                }
                for i in off..off + r as usize {
                    sent[self.dest[i]] += 1;
                }
                off += r as usize;
            }
            let ok = self.n as u64 - errors;
            self.n = 0;
            (ok, errors)
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Scenario runner
// ─────────────────────────────────────────────────────────────────────────────

pub fn run_scenario(g: &BenchGlobal, sc: &Scenario) -> Result<ScenarioResult> {
    if sc.pps == 0 || sc.burst == 0 || sc.duration_secs == 0 {
        bail!("scenario {}: pps, burst and duration_secs must be > 0", sc.name);
    }
    info!("── scenario {}: {} pps, burst {}, {} s, pin={}, cap={:?}, consumer_delay={} ns", sc.name, sc.pps, sc.burst, sc.duration_secs, sc.pin, sc.channel_capacity, sc.consumer_delay_ns);

    #[cfg(target_os = "linux")]
    let perf_c = (perf::Counter::open(perf::CACHE_MISSES), perf::Counter::open(perf::INSTRUCTIONS));

    let ru0 = rusage_self();
    let clock = ClockSync::new();
    let registry = Arc::new(Registry::new());
    let counters = SourceCounters::new();
    let cancel = CancellationToken::new();
    let cap = sc.channel_capacity.unwrap_or(65_536);
    let pcfg = PipelineCfg {
        shred_capacity: cap,
        consumer_delay_ns: sc.consumer_delay_ns,
        pin_cpu: if sc.pin { g.agg_cpu } else { None },
        retain_slots: Some(g.retain_slots),
        depth_sample_us: 500,
        ..Default::default()
    };
    let pipeline = Pipeline::start(registry.clone(), clock.clone(), pcfg, Filters::default(), cancel.clone(), Arc::new(AtomicBool::new(false)));

    let classifier = Classifier::new(None)?;
    let mut sources = Vec::new();
    let mut handles = Vec::new();
    let mut targets = Vec::new();
    for k in 0..g.sources {
        let port = g.base_port + k as u16;
        let id = SourceId(k as u32);
        let name = format!("rx{k}:{port}");
        let cfg = RawUdpConfig {
            name: name.clone(),
            enabled: true,
            bind_addr: format!("127.0.0.1:{port}"),
            recv_buf_size: g.recv_buf_size,
            pin_cpu: if sc.pin { g.rx_cpus.get(k).copied() } else { None },
        };
        handles.push(crate::sources::raw_udp::start(cfg, id, clock.clone(), classifier.clone(), pipeline.shred_tx.clone(), counters.clone(), cancel.clone())?);
        sources.push((id, name));
        targets.push(format!("127.0.0.1:{port}").parse::<SocketAddr>()?);
    }
    std::thread::sleep(Duration::from_millis(100));

    // Memory guard.
    let stop = Arc::new(AtomicBool::new(false));
    let aborted: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let peak = Arc::new(AtomicU64::new(0));
    let guard = {
        let stop = stop.clone();
        let aborted = aborted.clone();
        let peak = peak.clone();
        let limit = g.max_rss_mb as f64;
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Some(r) = rss_mb() {
                    peak.fetch_max((r * 1000.0) as u64, Ordering::Relaxed);
                    if r > limit {
                        *aborted.lock().unwrap() = Some(format!("RSS {:.0} MB > max_rss_mb {}", r, limit));
                        stop.store(true, Ordering::Relaxed);
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })
    };

    let gen = {
        let stop = stop.clone();
        let (pps, burst, dur, sps, mal, pin) = (sc.pps, sc.burst, Duration::from_secs(sc.duration_secs), g.shreds_per_slot, sc.malformed_rate, if sc.pin { g.gen_cpu } else { None });
        let t = targets.clone();
        std::thread::Builder::new().name("orbshred-gen".into()).spawn(move || generator(t, pps, burst, dur, sps, mal, pin, stop))?
    };
    let gr = gen.join().map_err(|_| anyhow::anyhow!("generator panicked"))?;

    // Let the sockets drain, read kernel counters while sockets are open.
    std::thread::sleep(Duration::from_millis(g.settle_ms));
    let proc_drops: Vec<Option<u64>> = (0..g.sources).map(|k| proc_udp_drops(g.base_port + k as u16)).collect();
    cancel.cancel();
    for h in handles {
        let _ = h.join();
    }
    let metrics = pipeline.metrics.clone();
    if !pipeline.finish(Duration::from_secs(30)) {
        warn!("scenario {}: aggregator did not drain in 30 s", sc.name);
    }
    stop.store(true, Ordering::Relaxed);
    let _ = guard.join();
    let ru1 = rusage_self();

    let mut res = ScenarioResult {
        name: sc.name.clone(),
        scenario: Some(sc.clone()),
        target_pps: sc.pps,
        // Denominator: the scheduled window (the generator returns right after
        // its last burst, slightly before the window closes).
        achieved_pps: gr.sent.iter().sum::<u64>() as f64 / gr.secs.max(sc.duration_secs as f64),
        generator_seconds: gr.secs,
        generator_max_lateness_us: gr.max_late_ns as f64 / 1_000.0,
        generator_send_errors: gr.errors,
        generator_cpu: gr.cpu,
        malformed_sent: gr.malformed,
        aborted: aborted.lock().unwrap().clone(),
        ..Default::default()
    };

    let mut tot: BTreeMap<String, i64> = BTreeMap::new();
    for (k, (id, name)) in sources.iter().enumerate() {
        let s = counters.snapshot(*id);
        let enq = s.rx_packets as i64 - s.broken as i64 - s.channel_drops as i64;
        let sb = SourceBench {
            name: name.clone(),
            sent: gr.sent[k],
            rx_packets: s.rx_packets,
            socket_drops_rxq_ovfl: s.socket_drops,
            socket_drops_proc_net_udp: proc_drops[k],
            unexplained_kernel_stage: gr.sent[k] as i64 - s.rx_packets as i64 - s.socket_drops as i64,
            broken: s.broken,
            channel_drops: s.channel_drops,
            enqueued: enq.max(0) as u64,
            ts_kernel: s.ts_kernel,
            ts_user: s.ts_user,
            ts_missing_cmsg: s.ts_missing_cmsg,
            ts_mode: s.ts_mode.clone(),
            kernel_to_user_ns: counters.k2u(*id).summary(),
            cpu: s.cpu,
        };
        for (key, v) in [
            ("sent", sb.sent as i64),
            ("rx_packets", sb.rx_packets as i64),
            ("socket_drops", sb.socket_drops_rxq_ovfl as i64),
            ("unexplained_kernel_stage", sb.unexplained_kernel_stage),
            ("broken", sb.broken as i64),
            ("channel_drops", sb.channel_drops as i64),
            ("enqueued", enq),
        ] {
            *tot.entry(key.into()).or_default() += v;
        }
        res.sources.push(sb);
    }
    let recorded = registry.recorded.load(Ordering::Relaxed);
    tot.insert("registry_recorded".into(), recorded as i64);
    tot.insert("unexplained_app_stage".into(), tot["enqueued"] - recorded as i64);
    res.totals = tot;

    let busy = metrics.busy_ns.load(Ordering::Relaxed) as f64 / 1e9;
    res.aggregator = AggBench {
        cpu: *metrics.cpu.lock().unwrap(),
        busy_secs: busy,
        recorded,
        events_per_busy_sec: if busy > 0.0 { recorded as f64 / busy } else { 0.0 },
        processing_latency_ns: metrics.proc_latency.lock().unwrap().summary(),
        kernel_to_registry_ns: metrics.e2e_latency.lock().unwrap().summary(),
        queue_depth: metrics.queue_depth.lock().unwrap().summary(),
        queue_depth_max: metrics.queue_depth_max.load(Ordering::Relaxed),
        channel_capacity: cap,
        reorders: registry.reorders.load(Ordering::Relaxed),
        evicted_keys: registry.evicted_keys.load(Ordering::Relaxed),
    };

    let cpu_us = (tv_us(ru1.ru_utime) - tv_us(ru0.ru_utime)) + (tv_us(ru1.ru_stime) - tv_us(ru0.ru_stime));
    let rx_total: u64 = res.sources.iter().map(|s| s.rx_packets).sum();
    #[cfg(target_os = "linux")]
    let (cm, ins, note) = {
        let (c, i) = perf_c;
        match (c, i) {
            (Ok(c), Ok(i)) => (c.read(), i.read(), "user-space only, process + threads".to_string()),
            (Err(e), _) | (_, Err(e)) => (None, None, e),
        }
    };
    #[cfg(not(target_os = "linux"))]
    let (cm, ins, note) = (None, None, "perf counters: Linux only".to_string());
    res.process = ProcBench {
        cpu_user_us: tv_us(ru1.ru_utime) - tv_us(ru0.ru_utime),
        cpu_sys_us: tv_us(ru1.ru_stime) - tv_us(ru0.ru_stime),
        voluntary_ctx_switches: (ru1.ru_nvcsw - ru0.ru_nvcsw) as u64,
        involuntary_ctx_switches: (ru1.ru_nivcsw - ru0.ru_nivcsw) as u64,
        peak_rss_mb: peak.load(Ordering::Relaxed) as f64 / 1000.0,
        cache_misses_user: cm,
        instructions_user: ins,
        perf_note: note,
        cpu_ns_per_received_packet: if rx_total > 0 { cpu_us as f64 * 1000.0 / rx_total as f64 } else { 0.0 },
    };

    // Paired sanity on the retained window: source k is always sent before
    // k+1, so kernel stamps must order them (win_rate_a ≈ 1).
    let acfg = AnalysisCfg { bootstrap_reps: g.bootstrap_reps, sign_flip_reps: 0, ..Default::default() };
    let a = analyze(&AnalysisInput { registry: &registry, sources: &sources, entry_sources: &[], suspect_windows: &clock.suspect_windows(), leader_of_slot: None }, &acfg);
    res.paired_sanity = a
        .pairwise
        .iter()
        .map(|p| PairSanity { a: p.a.clone(), b: p.b.clone(), matched: p.matched_count, median_delta_ns: p.median_delta_ns, p99_delta_ns: p.p99_delta_ns, win_rate_a: p.win_rate_a })
        .collect();
    Ok(res)
}

pub fn summary_md(env: &BTreeMap<String, String>, results: &[ScenarioResult]) -> String {
    let mut s = String::new();
    s.push_str("# orbshred burst bench (loopback)\n\n");
    s.push_str("Processing capacity of the receive path on this host. Loopback only: no NIC, no wire, not Solana network latency.\n\n");
    s.push_str("## Host\n\n");
    for (k, v) in env {
        s.push_str(&format!("- {k}: {v}\n"));
    }
    s.push_str("\n## Scenarios\n\n");
    s.push_str("| scenario | target pps | achieved pps | sent | socket drops | channel drops | broken | unexplained | agg p50 / p99 proc latency | kernel→registry p99 | queue max / cap | CPU ns/pkt | peak RSS MB | rx0 wins vs rx1 |\n");
    s.push_str("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n");
    for r in results {
        let t = &r.totals;
        let g = |k: &str| t.get(k).copied().unwrap_or(0);
        let win = r.paired_sanity.first().map(|p| format!("{:.4}", p.win_rate_a)).unwrap_or_else(|| "-".into());
        s.push_str(&format!(
            "| {}{} | {} | {:.0} | {} | {} | {} | {} | {} | {} / {} ns | {} ns | {} / {} | {:.0} | {:.0} | {} |\n",
            r.name,
            if r.aborted.is_some() { " (ABORTED)" } else { "" },
            r.target_pps,
            r.achieved_pps,
            g("sent"),
            g("socket_drops"),
            g("channel_drops"),
            g("broken"),
            g("unexplained_kernel_stage") + g("unexplained_app_stage"),
            r.aggregator.processing_latency_ns.p50,
            r.aggregator.processing_latency_ns.p99,
            r.aggregator.kernel_to_registry_ns.p99,
            r.aggregator.queue_depth_max,
            r.aggregator.channel_capacity,
            r.process.cpu_ns_per_received_packet,
            r.process.peak_rss_mb,
            win
        ));
    }
    s.push_str("\nUnexplained = sent − received − socket drops (kernel stage) + enqueued − recorded (application stage); it must be 0.\n");
    s
}
