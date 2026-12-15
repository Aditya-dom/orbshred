//! Arrival registry: one record per shred key, holding every arrival.
//!
//! Ordering rule (the fix for the first-arrival bug): the *receive timestamp*
//! is authoritative, never the order in which the aggregator happens to
//! process events. Sources run on separate threads and feed one channel, so a
//! packet stamped earlier can be processed later. On every arrival:
//!
//! ```text
//! if (t, source) < (first_t, first_source) { first_t = t; first_source = source }
//! arrivals.push(arrival)
//! ```
//!
//! Equal timestamps are broken by the lower `SourceId`, so `first_source` is a
//! pure function of the set of arrivals, independent of processing order.
//! Statistics treat equal timestamps as ties, not wins (see `stats`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;

use crate::clock::ClockDomain;
use crate::hist::Hist;
use crate::shred::{ShredKey, Validity};

/// Dynamic source identifier — assigned sequentially at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct SourceId(pub u32);

// ─────────────────────────────────────────────────────────────────────────────
// Per-source counters (off the keyed registry, written by source threads)
// ─────────────────────────────────────────────────────────────────────────────

/// CPU usage of one thread, read with `getrusage(RUSAGE_THREAD)` at exit.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct ThreadUsage {
    pub user_us: u64,
    pub sys_us: u64,
    pub voluntary_ctx_switches: u64,
    pub involuntary_ctx_switches: u64,
}

/// Counters for one source. Fetch once per thread with
/// [`SourceCounters::get`]; every field is a plain atomic so the hot path is
/// one relaxed add.
#[derive(Default)]
pub struct PerSource {
    /// Packets returned by the socket (all of them, broken included).
    pub rx_packets: AtomicU64,
    /// Packets that failed structural shred parsing.
    pub broken: AtomicU64,
    /// Events dropped because the bounded aggregator channel was full.
    pub channel_drops: AtomicU64,
    /// Arrivals stamped by the kernel (`SCM_TIMESTAMPNS` present).
    pub ts_kernel: AtomicU64,
    /// Arrivals stamped in userspace because the platform / socket has no
    /// kernel timestamping enabled.
    pub ts_user: AtomicU64,
    /// Arrivals on a kernel-timestamping socket whose cmsg was missing, so
    /// they fell back to a userspace stamp. Should be zero.
    pub ts_missing_cmsg: AtomicU64,
    /// Kernel socket-buffer overflow drops (`SO_RXQ_OVFL`, cumulative; the
    /// max value seen). Linux UDP sockets only.
    pub socket_drops: AtomicU64,
    /// Kernel stamps converted to a time *after* the userspace time the batch
    /// was received at — impossible unless the conversion is wrong.
    pub k2u_negative: AtomicU64,
    /// Distribution of (userspace recv-return time − kernel stamp).
    pub k2u: Mutex<Hist>,
    /// Timestamp mode description for the report.
    pub ts_mode: Mutex<String>,
    /// CPU used by the receive thread (Linux), set when the thread exits.
    pub cpu: Mutex<Option<ThreadUsage>>,
    /// Set by the receive thread when it has exited and flushed its counters.
    pub finished: std::sync::atomic::AtomicBool,
}

impl PerSource {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn add_socket_drops_seen(&self, cumulative: u64) {
        self.socket_drops.fetch_max(cumulative, Ordering::Relaxed);
    }
    pub fn set_mode(&self, s: impl Into<String>) {
        *self.ts_mode.lock().unwrap() = s.into();
    }
}

/// Plain-number snapshot of [`PerSource`].
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SourceCounterSnapshot {
    pub rx_packets: u64,
    pub broken: u64,
    pub channel_drops: u64,
    pub ts_kernel: u64,
    pub ts_user: u64,
    pub ts_missing_cmsg: u64,
    pub socket_drops: u64,
    pub k2u_negative: u64,
    pub ts_mode: String,
    pub cpu: Option<ThreadUsage>,
}

/// Map of per-source counters. Cheap to clone; pass to each source's run().
#[derive(Clone, Default)]
pub struct SourceCounters {
    map: Arc<Mutex<BTreeMap<SourceId, Arc<PerSource>>>>,
}

impl SourceCounters {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, src: SourceId) -> Arc<PerSource> {
        self.map.lock().unwrap().entry(src).or_default().clone()
    }

    pub fn inc_drop(&self, src: SourceId) {
        self.get(src).channel_drops.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn inc_broken(&self, src: SourceId) {
        self.get(src).broken.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get_drops(&self, src: SourceId) -> u64 {
        self.get(src).channel_drops.load(Ordering::Relaxed)
    }

    pub fn get_broken(&self, src: SourceId) -> u64 {
        self.get(src).broken.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self, src: SourceId) -> SourceCounterSnapshot {
        let p = self.get(src);
        let ts_mode = p.ts_mode.lock().unwrap().clone();
        let cpu = *p.cpu.lock().unwrap();
        SourceCounterSnapshot {
            rx_packets: p.rx_packets.load(Ordering::Relaxed),
            broken: p.broken.load(Ordering::Relaxed),
            channel_drops: p.channel_drops.load(Ordering::Relaxed),
            ts_kernel: p.ts_kernel.load(Ordering::Relaxed),
            ts_user: p.ts_user.load(Ordering::Relaxed),
            ts_missing_cmsg: p.ts_missing_cmsg.load(Ordering::Relaxed),
            socket_drops: p.socket_drops.load(Ordering::Relaxed),
            k2u_negative: p.k2u_negative.load(Ordering::Relaxed),
            ts_mode,
            cpu,
        }
    }

    pub fn k2u(&self, src: SourceId) -> Hist {
        self.get(src).k2u.lock().unwrap().clone()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Events
// ─────────────────────────────────────────────────────────────────────────────

/// Event from a shred-level source (Raw UDP, AF_PACKET, Jito UDP, DoubleZero,
/// pcap replay).
#[derive(Debug, Clone, Copy)]
pub struct ShredEvent {
    pub source: SourceId,
    pub key: ShredKey,
    /// Receive time on the common timeline (see `clock`).
    pub t_ns: i64,
    /// Domain the receive time was taken in.
    pub domain: ClockDomain,
    /// Userspace time at which the receive call returned, on the same
    /// timeline (equal to `t_ns` for userspace stamps). `i64::MIN` when not
    /// applicable (replay). Used only to measure processing latency.
    pub user_t_ns: i64,
    pub validity: Validity,
}

/// Event from an entry/slot-level source (Yellowstone, Jito gRPC entries).
#[derive(Debug, Clone, Copy)]
pub struct SlotEvent {
    pub source: SourceId,
    pub slot: u64,
    pub t_ns: i64,
    pub domain: ClockDomain,
}

/// A single gRPC overhead sample: entry processed → account update delivered.
pub struct GrpcLatencyEvent {
    pub source: SourceId,
    pub latency_ns: u64,
}

// ─────────────────────────────────────────────────────────────────────────────
// Records
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arrival {
    pub source: SourceId,
    pub t_ns: i64,
    pub domain: ClockDomain,
    pub validity: Validity,
}

pub struct ShredRecord {
    /// Minimum receive time over all arrivals (any validity).
    pub first_t: i64,
    /// Source of that minimum (lowest id on a tie).
    pub first_source: SourceId,
    /// Every arrival, in processing order, duplicates included.
    pub arrivals: Vec<Arrival>,
}

pub struct SlotRecord {
    /// Earliest arrival across all shred-level sources. `None` until a shred
    /// for the slot arrives (an entry event alone does not set it).
    pub first_shred_t: Option<i64>,
    /// Earliest arrival per entry-level source.
    pub entry_arrivals: Vec<(SourceId, i64, ClockDomain)>,
}

pub struct Registry {
    pub shreds: DashMap<ShredKey, ShredRecord>,
    pub slots: DashMap<u64, SlotRecord>,
    pub grpc_latencies: DashMap<SourceId, Vec<u64>>,
    /// Arrivals whose timestamp was earlier than the record's current first
    /// arrival when processed — how often processing order disagreed with
    /// receive order (the case the old code got wrong).
    pub reorders: AtomicU64,
    /// Total `record_shred` calls.
    pub recorded: AtomicU64,
    /// Keys / arrivals removed by `evict_below_slot` (bench retention).
    pub evicted_keys: AtomicU64,
    pub evicted_arrivals: AtomicU64,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    pub fn new() -> Self {
        Self {
            shreds: DashMap::new(),
            slots: DashMap::new(),
            grpc_latencies: DashMap::new(),
            reorders: AtomicU64::new(0),
            recorded: AtomicU64::new(0),
            evicted_keys: AtomicU64::new(0),
            evicted_arrivals: AtomicU64::new(0),
        }
    }

    pub fn record_grpc_latency(&self, event: GrpcLatencyEvent) {
        self.grpc_latencies.entry(event.source).or_default().push(event.latency_ns);
    }

    pub fn record_shred(&self, ev: ShredEvent) {
        self.recorded.fetch_add(1, Ordering::Relaxed);
        let arrival = Arrival { source: ev.source, t_ns: ev.t_ns, domain: ev.domain, validity: ev.validity };
        match self.shreds.entry(ev.key) {
            Entry::Occupied(mut o) => {
                let rec = o.get_mut();
                if (ev.t_ns, ev.source) < (rec.first_t, rec.first_source) {
                    if ev.t_ns < rec.first_t {
                        self.reorders.fetch_add(1, Ordering::Relaxed);
                    }
                    rec.first_t = ev.t_ns;
                    rec.first_source = ev.source;
                }
                rec.arrivals.push(arrival);
            }
            Entry::Vacant(v) => {
                v.insert(ShredRecord { first_t: ev.t_ns, first_source: ev.source, arrivals: vec![arrival] });
            }
        }

        match self.slots.entry(ev.key.slot) {
            Entry::Occupied(mut o) => {
                let rec = o.get_mut();
                rec.first_shred_t = Some(rec.first_shred_t.map_or(ev.t_ns, |t| t.min(ev.t_ns)));
            }
            Entry::Vacant(v) => {
                v.insert(SlotRecord { first_shred_t: Some(ev.t_ns), entry_arrivals: vec![] });
            }
        }
    }

    pub fn record_slot_event(&self, ev: SlotEvent) {
        match self.slots.entry(ev.slot) {
            Entry::Occupied(mut o) => {
                let rec = o.get_mut();
                if let Some(existing) = rec.entry_arrivals.iter_mut().find(|(s, _, _)| *s == ev.source) {
                    if ev.t_ns < existing.1 {
                        existing.1 = ev.t_ns;
                        existing.2 = ev.domain;
                    }
                } else {
                    rec.entry_arrivals.push((ev.source, ev.t_ns, ev.domain));
                }
            }
            Entry::Vacant(v) => {
                v.insert(SlotRecord { first_shred_t: None, entry_arrivals: vec![(ev.source, ev.t_ns, ev.domain)] });
            }
        }
    }

    /// Remove every key and slot below `cutoff` (bounded-memory bench mode).
    pub fn evict_below_slot(&self, cutoff: u64) {
        let mut keys = 0u64;
        let mut arrivals = 0u64;
        self.shreds.retain(|k, rec| {
            if k.slot < cutoff {
                keys += 1;
                arrivals += rec.arrivals.len() as u64;
                false
            } else {
                true
            }
        });
        self.slots.retain(|s, _| *s >= cutoff);
        self.evicted_keys.fetch_add(keys, Ordering::Relaxed);
        self.evicted_arrivals.fetch_add(arrivals, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shred::{ShredKey, ShredType, Validity};

    fn key(slot: u64, index: u32) -> ShredKey {
        ShredKey { slot, index, shred_type: ShredType::Data }
    }

    fn ev(source: u32, key: ShredKey, t: i64) -> ShredEvent {
        ShredEvent {
            source: SourceId(source),
            key,
            t_ns: t,
            domain: ClockDomain::KERNEL,
            user_t_ns: t,
            validity: Validity::Valid,
        }
    }

    fn first(reg: &Registry, k: ShredKey) -> (i64, SourceId, usize) {
        let r = reg.shreds.get(&k).unwrap();
        (r.first_t, r.first_source, r.arrivals.len())
    }

    // ── Phase 1 regression tests ────────────────────────────────────────────

    #[test]
    fn a_processed_first_but_b_earlier_gives_b() {
        let reg = Registry::new();
        let k = key(100, 0);
        reg.record_shred(ev(1, k, 2_000)); // A processed first, stamped later
        reg.record_shred(ev(2, k, 1_000)); // B processed second, stamped earlier
        assert_eq!(first(&reg, k), (1_000, SourceId(2), 2));
        assert_eq!(reg.reorders.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn b_processed_first_but_a_earlier_gives_a() {
        let reg = Registry::new();
        let k = key(100, 0);
        reg.record_shred(ev(2, k, 5_000));
        reg.record_shred(ev(1, k, 4_999));
        assert_eq!(first(&reg, k), (4_999, SourceId(1), 2));
    }

    #[test]
    fn equal_timestamps_resolve_to_lowest_source_in_any_order() {
        for order in [[1u32, 2, 3], [3, 2, 1], [2, 3, 1]] {
            let reg = Registry::new();
            let k = key(7, 3);
            for s in order {
                reg.record_shred(ev(s, k, 1_000));
            }
            assert_eq!(first(&reg, k), (1_000, SourceId(1), 3), "order {order:?}");
            assert_eq!(reg.reorders.load(Ordering::Relaxed), 0, "a tie is not a reorder");
        }
    }

    #[test]
    fn duplicates_are_kept_and_an_earlier_duplicate_moves_first_seen() {
        let reg = Registry::new();
        let k = key(1, 1);
        reg.record_shred(ev(1, k, 300));
        reg.record_shred(ev(1, k, 500)); // later dupe
        reg.record_shred(ev(1, k, 100)); // earlier dupe processed last
        assert_eq!(first(&reg, k), (100, SourceId(1), 3));
    }

    #[test]
    fn out_of_order_channel_delivery_matches_sorted_delivery() {
        // 3 sources × 50 keys with interleaved timestamps, fed in a scrambled
        // order and in timestamp order: identical first_t / first_source.
        let mut events = Vec::new();
        for i in 0..50u32 {
            for s in 0..3u32 {
                let t = (i as i64) * 1_000 + ((s as i64 * 7 + i as i64 * 13) % 11) * 10;
                events.push(ev(s, key(10 + (i / 10) as u64, i), t));
            }
        }
        let sorted = {
            let mut e = events.clone();
            e.sort_by_key(|e| (e.t_ns, e.source));
            e
        };
        let mut scrambled = events.clone();
        // deterministic scramble
        let n = scrambled.len();
        for i in 0..n {
            let j = (i * 7919 + 13) % n;
            scrambled.swap(i, j);
        }
        let reg_a = Registry::new();
        let reg_b = Registry::new();
        for e in sorted {
            reg_a.record_shred(e);
        }
        for e in scrambled {
            reg_b.record_shred(e);
        }
        for r in reg_a.shreds.iter() {
            let b = reg_b.shreds.get(r.key()).unwrap();
            assert_eq!((r.first_t, r.first_source), (b.first_t, b.first_source), "key {:?}", r.key());
            assert_eq!(r.arrivals.len(), b.arrivals.len());
        }
        assert_eq!(reg_a.shreds.len(), reg_b.shreds.len());
    }

    #[test]
    fn missing_source_arrivals_leave_record_from_present_sources() {
        let reg = Registry::new();
        let k = key(5, 0);
        reg.record_shred(ev(3, k, 900));
        assert_eq!(first(&reg, k), (900, SourceId(3), 1));
        assert!(reg.shreds.get(&key(5, 1)).is_none());
    }

    #[test]
    fn timestamp_earlier_than_recorded_minimum_never_yields_negative_delta() {
        let reg = Registry::new();
        let k = key(9, 9);
        for t in [5_000i64, 4_000, 6_000, 3_000, 3_500] {
            reg.record_shred(ev((t / 1000) as u32, k, t));
        }
        let r = reg.shreds.get(&k).unwrap();
        assert_eq!(r.first_t, 3_000);
        assert_eq!(r.first_source, SourceId(3));
        for a in &r.arrivals {
            assert!(a.t_ns - r.first_t >= 0);
        }
    }

    // ── slot / entry records ────────────────────────────────────────────────

    #[test]
    fn slot_first_shred_tracks_earliest_arrival() {
        let reg = Registry::new();
        reg.record_shred(ev(1, key(100, 0), 2_000));
        reg.record_shred(ev(2, key(100, 1), 1_000));
        assert_eq!(reg.slots.get(&100).unwrap().first_shred_t, Some(1_000));
    }

    #[test]
    fn entry_event_before_any_shred_does_not_set_first_shred() {
        let reg = Registry::new();
        reg.record_slot_event(SlotEvent { source: SourceId(9), slot: 200, t_ns: 500, domain: ClockDomain::USER });
        assert_eq!(reg.slots.get(&200).unwrap().first_shred_t, None);
        reg.record_shred(ev(1, key(200, 0), 900));
        assert_eq!(reg.slots.get(&200).unwrap().first_shred_t, Some(900));
    }

    #[test]
    fn record_slot_event_keeps_earliest_per_source() {
        let reg = Registry::new();
        let se = |s: u32, t: i64| SlotEvent { source: SourceId(s), slot: 200, t_ns: t, domain: ClockDomain::USER };
        reg.record_slot_event(se(9, 10_000));
        reg.record_slot_event(se(9, 9_000));
        reg.record_slot_event(se(9, 11_000));
        reg.record_slot_event(se(10, 12_000));
        let slot = reg.slots.get(&200).unwrap();
        assert_eq!(slot.entry_arrivals.len(), 2);
        assert_eq!(slot.entry_arrivals.iter().find(|e| e.0 == SourceId(9)).unwrap().1, 9_000);
    }

    #[test]
    fn record_grpc_latency_accumulates_per_source() {
        let reg = Registry::new();
        reg.record_grpc_latency(GrpcLatencyEvent { source: SourceId(7), latency_ns: 1_000 });
        reg.record_grpc_latency(GrpcLatencyEvent { source: SourceId(7), latency_ns: 2_500 });
        assert_eq!(reg.grpc_latencies.get(&SourceId(7)).unwrap().as_slice(), &[1_000u64, 2_500]);
    }

    #[test]
    fn eviction_counts_what_it_removes() {
        let reg = Registry::new();
        reg.record_shred(ev(1, key(1, 0), 1));
        reg.record_shred(ev(2, key(1, 0), 2));
        reg.record_shred(ev(1, key(5, 0), 3));
        reg.evict_below_slot(5);
        assert_eq!(reg.shreds.len(), 1);
        assert_eq!(reg.evicted_keys.load(Ordering::Relaxed), 1);
        assert_eq!(reg.evicted_arrivals.load(Ordering::Relaxed), 2);
    }
}
