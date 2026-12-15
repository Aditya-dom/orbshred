//! Source → bounded channel → aggregator → registry.
//!
//! Shared by live runs, pcap replay and the burst bench, so all three
//! exercise the same code path. The aggregator runs on its own OS thread
//! (optionally pinned) with a current-thread tokio runtime, which lets us
//! read its CPU usage with `RUSAGE_THREAD`.
//!
//! Measured here (Phase 5):
//! - `proc_latency`: aggregator insert time − userspace recv-return time
//!   (the application's own processing/queueing latency).
//! - `e2e_latency`: aggregator insert time − kernel stamp (kernel-stamped
//!   events only): network-stack wakeup + application.
//! - `queue_depth`: occupancy of the shred channel, sampled periodically.
//! These are processing measurements; they never feed the latency
//! comparison between sources, which uses only the receive stamps.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::clock::{ClockSync, DomainKind};
use crate::hist::Hist;
use crate::registry::{GrpcLatencyEvent, Registry, ShredEvent, SlotEvent, ThreadUsage};

#[derive(Clone)]
pub struct Filters {
    pub start_slot: u64,
    pub end_slot: u64,
    pub slot_range_mode: bool,
    pub start_slot_configured: bool,
    pub leader_slots: Option<Arc<HashSet<u64>>>,
}

impl Default for Filters {
    fn default() -> Self {
        Filters { start_slot: 0, end_slot: u64::MAX, slot_range_mode: false, start_slot_configured: false, leader_slots: None }
    }
}

#[derive(Clone, Debug)]
pub struct PipelineCfg {
    pub shred_capacity: usize,
    pub slot_capacity: usize,
    pub grpc_capacity: usize,
    /// Busy-wait this long after every shred event (deliberately throttled
    /// consumer, bench only). 0 = off.
    pub consumer_delay_ns: u64,
    pub pin_cpu: Option<usize>,
    /// Keep only the newest N slots in the registry (bounded memory for
    /// soak benches). None = keep everything (live default).
    pub retain_slots: Option<u64>,
    /// Queue-depth sampling period in µs. 0 = off.
    pub depth_sample_us: u64,
}

impl Default for PipelineCfg {
    fn default() -> Self {
        PipelineCfg {
            shred_capacity: 65_536,
            slot_capacity: 4_096,
            grpc_capacity: 4_096,
            consumer_delay_ns: 0,
            pin_cpu: None,
            retain_slots: None,
            depth_sample_us: 1_000,
        }
    }
}

#[derive(Default)]
pub struct PipelineMetrics {
    pub processed_shreds: AtomicU64,
    pub processed_slots: AtomicU64,
    /// Shred events discarded by the slot-range / leader filter.
    pub filtered: AtomicU64,
    pub proc_latency: Mutex<Hist>,
    pub e2e_latency: Mutex<Hist>,
    pub queue_depth: Mutex<Hist>,
    pub queue_depth_max: AtomicU64,
    pub cpu: Mutex<Option<ThreadUsage>>,
    pub busy_ns: AtomicU64,
}

pub struct Pipeline {
    pub shred_tx: mpsc::Sender<ShredEvent>,
    pub slot_tx: mpsc::Sender<SlotEvent>,
    pub grpc_tx: mpsc::Sender<GrpcLatencyEvent>,
    pub metrics: Arc<PipelineMetrics>,
    agg: JoinHandle<()>,
    sampler: Option<JoinHandle<()>>,
    sampler_stop: Arc<AtomicBool>,
}

impl Pipeline {
    pub fn start(
        registry: Arc<Registry>,
        clock: ClockSync,
        cfg: PipelineCfg,
        filters: Filters,
        cancel: CancellationToken,
        activity: Arc<AtomicBool>,
    ) -> Pipeline {
        let (shred_tx, shred_rx) = mpsc::channel::<ShredEvent>(cfg.shred_capacity);
        let (slot_tx, slot_rx) = mpsc::channel::<SlotEvent>(cfg.slot_capacity);
        let (grpc_tx, grpc_rx) = mpsc::channel::<GrpcLatencyEvent>(cfg.grpc_capacity);
        let metrics = Arc::new(PipelineMetrics::default());

        let m = metrics.clone();
        let cfg_a = cfg.clone();
        let agg = std::thread::Builder::new()
            .name("orbshred-agg".into())
            .spawn(move || {
                if let Some(cpu) = cfg_a.pin_cpu {
                    if let Err(e) = crate::sources::affinity::pin_current_thread(cpu) {
                        warn!("aggregator: failed to pin to CPU {}: {}", cpu, e);
                    }
                }
                let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().expect("aggregator runtime");
                rt.block_on(aggregate(registry, clock, cfg_a, filters, cancel, activity, shred_rx, slot_rx, grpc_rx, m.clone()));
                *m.cpu.lock().unwrap() = crate::sources::kernel_ts::thread_usage();
            })
            .expect("spawn aggregator");

        let sampler_stop = Arc::new(AtomicBool::new(false));
        let sampler = if cfg.depth_sample_us > 0 {
            let tx = shred_tx.clone();
            let stop = sampler_stop.clone();
            let m = metrics.clone();
            let period = Duration::from_micros(cfg.depth_sample_us);
            Some(
                std::thread::Builder::new()
                    .name("orbshred-depth".into())
                    .spawn(move || {
                        let mut h = Hist::new();
                        let mut max = 0u64;
                        while !stop.load(Ordering::Relaxed) {
                            let depth = (tx.max_capacity() - tx.capacity()) as u64;
                            h.record(depth as i64);
                            max = max.max(depth);
                            std::thread::sleep(period);
                        }
                        drop(tx);
                        m.queue_depth.lock().unwrap().merge(&h);
                        m.queue_depth_max.fetch_max(max, Ordering::Relaxed);
                    })
                    .expect("spawn depth sampler"),
            )
        } else {
            None
        };

        Pipeline { shred_tx, slot_tx, grpc_tx, metrics, agg, sampler, sampler_stop }
    }

    /// Stop sampling, drop the pipeline's own senders and wait (up to
    /// `timeout`) for the aggregator to drain everything already queued.
    /// Sources must have dropped their sender clones (exited) for the
    /// aggregator to see the channel close. Returns true if it finished.
    pub fn finish(self, timeout: Duration) -> bool {
        self.sampler_stop.store(true, Ordering::Relaxed);
        if let Some(s) = self.sampler {
            let _ = s.join();
        }
        drop(self.shred_tx);
        drop(self.slot_tx);
        drop(self.grpc_tx);
        let deadline = Instant::now() + timeout;
        while !self.agg.is_finished() {
            if Instant::now() > deadline {
                warn!("aggregator did not drain within {:?}", timeout);
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = self.agg.join();
        true
    }
}

#[allow(clippy::too_many_arguments)]
async fn aggregate(
    registry: Arc<Registry>,
    clock: ClockSync,
    cfg: PipelineCfg,
    filters: Filters,
    cancel: CancellationToken,
    activity: Arc<AtomicBool>,
    mut shred_rx: mpsc::Receiver<ShredEvent>,
    mut slot_rx: mpsc::Receiver<SlotEvent>,
    mut grpc_rx: mpsc::Receiver<GrpcLatencyEvent>,
    m: Arc<PipelineMetrics>,
) {
    let mut proc = Hist::new();
    let mut e2e = Hist::new();
    let mut range_end_triggered = false;
    let mut start_slot_checked = false;
    let mut max_slot = 0u64;
    let mut last_cutoff = 0u64;
    let mut n_shreds = 0u64;
    let mut busy_ns = 0i64;
    let (mut shred_open, mut slot_open, mut grpc_open) = (true, true, true);

    let trigger_end = |cancel: &CancellationToken| {
        let c = cancel.clone();
        tokio::spawn(async move {
            // Grace period: keep receiving in-range stragglers.
            tokio::time::sleep(Duration::from_secs(2)).await;
            c.cancel();
        });
    };

    loop {
        tokio::select! {
            msg = grpc_rx.recv(), if grpc_open => match msg {
                Some(ev) => registry.record_grpc_latency(ev),
                None => grpc_open = false,
            },
            msg = shred_rx.recv(), if shred_open => match msg {
                Some(ev) => {
                    let t0 = clock.now_t();
                    activity.store(true, Ordering::Relaxed);
                    let slot = ev.key.slot;
                    if slot < filters.start_slot {
                        m.filtered.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if !start_slot_checked && filters.start_slot_configured && slot > filters.start_slot {
                        start_slot_checked = true;
                        warn!(
                            "start_slot {} is already in the past — first shred received is for slot {}. \
                             Please set a future start_slot and try again.",
                            filters.start_slot, slot
                        );
                        cancel.cancel();
                        m.filtered.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    start_slot_checked = true;
                    if slot > filters.end_slot {
                        if filters.slot_range_mode && !range_end_triggered {
                            range_end_triggered = true;
                            trigger_end(&cancel);
                        }
                        m.filtered.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if let Some(ref slots) = filters.leader_slots {
                        if !slots.contains(&slot) {
                            m.filtered.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                    let (t, user_t, kernel) = (ev.t_ns, ev.user_t_ns, ev.domain.kind == DomainKind::KernelRealtime);
                    registry.record_shred(ev);
                    n_shreds += 1;
                    if user_t != i64::MIN {
                        let now = clock.now_t();
                        proc.record(now - user_t);
                        if kernel {
                            e2e.record(now - t);
                        }
                    }
                    if let Some(retain) = cfg.retain_slots {
                        max_slot = max_slot.max(slot);
                        let cutoff = max_slot.saturating_sub(retain);
                        if cutoff > last_cutoff + retain / 2 {
                            registry.evict_below_slot(cutoff);
                            last_cutoff = cutoff;
                        }
                    }
                    if cfg.consumer_delay_ns > 0 {
                        let until = clock.now_t() + cfg.consumer_delay_ns as i64;
                        while clock.now_t() < until {
                            std::hint::spin_loop();
                        }
                    }
                    busy_ns += clock.now_t() - t0;
                    if n_shreds % 4096 == 0 {
                        m.processed_shreds.store(n_shreds, Ordering::Relaxed);
                    }
                }
                None => shred_open = false,
            },
            msg = slot_rx.recv(), if slot_open => match msg {
                Some(ev) => {
                    activity.store(true, Ordering::Relaxed);
                    let slot = ev.slot;
                    if slot < filters.start_slot {
                        continue;
                    }
                    if slot > filters.end_slot {
                        if filters.slot_range_mode && !range_end_triggered {
                            range_end_triggered = true;
                            trigger_end(&cancel);
                        }
                        continue;
                    }
                    if let Some(ref slots) = filters.leader_slots {
                        if !slots.contains(&slot) {
                            continue;
                        }
                    }
                    registry.record_slot_event(ev);
                    m.processed_slots.fetch_add(1, Ordering::Relaxed);
                }
                None => slot_open = false,
            },
            else => break,
        }
    }
    m.processed_shreds.store(n_shreds, Ordering::Relaxed);
    m.busy_ns.store(busy_ns.max(0) as u64, Ordering::Relaxed);
    m.proc_latency.lock().unwrap().merge(&proc);
    m.e2e_latency.lock().unwrap().merge(&e2e);
    info!("aggregator drained ({} shred events recorded)", n_shreds);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ClockDomain;
    use crate::registry::SourceId;
    use crate::shred::{ShredKey, ShredType, Validity};

    fn ev(src: u32, slot: u64, idx: u32, t: i64) -> ShredEvent {
        ShredEvent {
            source: SourceId(src),
            key: ShredKey { slot, index: idx, shred_type: ShredType::Data },
            t_ns: t,
            domain: ClockDomain::KERNEL,
            user_t_ns: i64::MIN,
            validity: Validity::Valid,
        }
    }

    #[test]
    fn pipeline_drains_everything_and_closes_on_all_senders_dropped() {
        let reg = Arc::new(Registry::new());
        let p = Pipeline::start(
            reg.clone(),
            ClockSync::new(),
            PipelineCfg { depth_sample_us: 0, ..Default::default() },
            Filters::default(),
            CancellationToken::new(),
            Arc::new(AtomicBool::new(false)),
        );
        let tx = p.shred_tx.clone();
        let h = std::thread::spawn(move || {
            for i in 0..10_000u32 {
                tx.blocking_send(ev(i % 3, 10 + (i / 1000) as u64, i, i as i64)).unwrap();
            }
        });
        h.join().unwrap();
        // grpc / slot channels close first: the old aggregator would have
        // stopped here and lost queued shred events.
        assert!(p.finish(Duration::from_secs(5)));
        assert_eq!(reg.recorded.load(Ordering::Relaxed), 10_000);
    }

    #[test]
    fn filters_drop_out_of_range_and_non_leader_slots() {
        let reg = Arc::new(Registry::new());
        let leaders: HashSet<u64> = [11u64].into_iter().collect();
        let p = Pipeline::start(
            reg.clone(),
            ClockSync::new(),
            PipelineCfg { depth_sample_us: 0, ..Default::default() },
            Filters { start_slot: 10, end_slot: 20, leader_slots: Some(Arc::new(leaders)), ..Default::default() },
            CancellationToken::new(),
            Arc::new(AtomicBool::new(false)),
        );
        for (slot, t) in [(9u64, 1i64), (10, 2), (11, 3), (21, 4)] {
            p.shred_tx.blocking_send(ev(0, slot, 0, t)).unwrap();
        }
        let m = p.metrics.clone();
        assert!(p.finish(Duration::from_secs(5)));
        assert_eq!(reg.recorded.load(Ordering::Relaxed), 1);
        assert_eq!(m.filtered.load(Ordering::Relaxed), 3);
    }
}
