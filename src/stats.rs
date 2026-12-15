use crate::registry::{SourceCounters, Registry, SourceId};
use crate::shred::{ShredType, Validity};

/// Stats for a shred-level source (Raw UDP, Jito UDP, DoubleZero, …)
#[derive(Debug, Default)]
pub struct SourceStats {
    pub id: SourceId,
    pub name: String,
    /// Distinct shred keys delivered (≥1 structurally-valid arrival).
    pub received: u64,
    pub data_shreds: u64,
    pub code_shreds: u64,
    /// Raw first-arrival wins: this source's earliest arrival for a shred was
    /// strictly earlier than every other source's (any validity).
    pub wins: u64,
    /// Shreds where this source's earliest arrival equalled the earliest
    /// arrival of at least one other source (shared first place).
    pub ties: u64,
    pub missed: u64,
    pub dupes: u64,
    /// Events dropped to bounded-channel backpressure (see registry).
    pub drops: u64,
    /// Packets rejected as structurally broken (not a well-formed shred).
    pub broken: u64,
    /// Total arrivals (incl. dupes) from this source across all shreds.
    pub arrivals_total: u64,
    /// Of `arrivals_total`, those whose validity is `Valid`.
    pub arrivals_valid: u64,
    /// Distinct shred keys where this source delivered ≥1 `Valid` arrival
    /// (denominator for the valid-only win rate).
    pub valid_received: u64,
    /// Valid-only first-arrival wins: among shreds that had any valid arrival,
    /// this source's earliest *valid* arrival was strictly the earliest valid
    /// arrival. This is the win rate with invalid shreds removed.
    pub valid_wins: u64,
    /// Latency deltas in nanoseconds (vs global first arrival)
    pub latency_ns: Vec<u64>,
    /// Deltas that came out negative (must stay 0; see registry).
    pub negative_deltas: u64,
}

/// Stats for an entry/slot-level source (Yellowstone, Jito gRPC entries)
#[derive(Debug)]
pub struct EntrySourceStats {
    pub id: SourceId,
    pub name: String,
    pub slots_seen: u64,
    /// Slots where the entry event arrived before any shred source's first shred.
    pub before_first_shred: u64,
    /// See [`SourceStats::drops`].
    pub drops: u64,
    /// Latency vs first shred arrival for same slot (nanoseconds)
    pub latency_ns: Vec<u64>,
}

#[derive(Debug, Default)]
pub struct Percentiles {
    pub p50: u64,
    pub p90: u64,
    pub p95: u64,
    pub p99: u64,
    pub p99_9: u64,
    pub max: u64,
    #[allow(dead_code)]
    pub min: u64,
    #[allow(dead_code)]
    pub mean: u64,
}

pub fn compute_percentiles(mut v: Vec<u64>) -> Percentiles {
    if v.is_empty() {
        return Percentiles::default();
    }
    v.sort_unstable();
    let mean = v.iter().sum::<u64>() / v.len() as u64;
    Percentiles {
        min: v[0],
        p50: percentile(&v, 50.0),
        p90: percentile(&v, 90.0),
        p95: percentile(&v, 95.0),
        p99: percentile(&v, 99.0),
        p99_9: percentile(&v, 99.9),
        max: *v.last().unwrap(),
        mean,
    }
}

pub fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 * p / 100.0).ceil() as usize).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

#[derive(Debug, Default)]
pub struct SlotStats {
    pub total_slots: u64,
    /// One entry per active entry-level source
    pub entry_sources: Vec<EntrySourceStats>,
}

/// Per-source gRPC overhead stats: entry processed → account update delivered.
/// Only populated for Yellowstone sources with an account_pubkey configured.
#[derive(Debug)]
pub struct GrpcOverheadStats {
    #[allow(dead_code)]
    pub id: SourceId,
    pub name: String,
    pub samples: u64,
    pub latency_ns: Vec<u64>,
}

pub struct BenchmarkStats {
    pub sources: Vec<SourceStats>,
    pub total_unique_shreds: u64,
    pub slot_stats: SlotStats,
    pub grpc_overhead: Vec<GrpcOverheadStats>,
    pub duration_secs: f64,
    pub min_slot: u64,
    pub max_slot: u64,
}

pub fn compute_stats(
    registry: &Registry,
    active_shred_sources: &[(SourceId, String)],
    active_entry_sources: &[(SourceId, String)],
    drops: &SourceCounters,
    duration_secs: f64,
) -> BenchmarkStats {
    let total_unique_shreds = registry.shreds.len() as u64;

    let mut min_slot = u64::MAX;
    let mut max_slot = 0u64;
    for entry in registry.slots.iter() {
        let slot = *entry.key();
        min_slot = min_slot.min(slot);
        max_slot = max_slot.max(slot);
    }
    if min_slot == u64::MAX {
        min_slot = 0;
    }

    // Per shred-level source stats
    let mut source_stats: Vec<SourceStats> = active_shred_sources
        .iter()
        .map(|(id, name)| SourceStats {
            id: *id,
            name: name.clone(),
            drops: drops.get_drops(*id),
            broken: drops.get_broken(*id),
            ..Default::default()
        })
        .collect();

    for entry in registry.shreds.iter() {
        let key = entry.key();
        let rec = entry.value();

        // Earliest arrival per source (any validity) and earliest valid one.
        let mut first_any: Vec<Option<i64>> = vec![None; source_stats.len()];
        let mut first_valid: Vec<Option<i64>> = vec![None; source_stats.len()];
        let mut counts: Vec<(u64, u64)> = vec![(0, 0); source_stats.len()];
        for a in &rec.arrivals {
            let Some(i) = source_stats.iter().position(|s| s.id == a.source) else { continue };
            first_any[i] = Some(first_any[i].map_or(a.t_ns, |t| t.min(a.t_ns)));
            counts[i].0 += 1;
            if a.validity == Validity::Valid {
                counts[i].1 += 1;
                first_valid[i] = Some(first_valid[i].map_or(a.t_ns, |t| t.min(a.t_ns)));
            }
        }
        let n_at = |v: &Vec<Option<i64>>, t: i64| v.iter().filter(|x| **x == Some(t)).count();
        let global_valid = first_valid.iter().flatten().min().copied();

        for (i, stats) in source_stats.iter_mut().enumerate() {
            let Some(mine) = first_any[i] else {
                stats.missed += 1;
                continue;
            };
            stats.arrivals_total += counts[i].0;
            stats.arrivals_valid += counts[i].1;
            stats.received += 1;
            match key.shred_type {
                ShredType::Data => stats.data_shreds += 1,
                ShredType::Code => stats.code_shreds += 1,
            }
            if counts[i].0 > 1 {
                stats.dupes += counts[i].0 - 1;
            }
            // first_t is the minimum over all arrivals, so delta >= 0 by
            // construction (registry ordering fix). Guard anyway: a negative
            // value would be a bug, and is clamped AND counted, never hidden.
            let delta = mine - rec.first_t;
            if delta < 0 {
                stats.negative_deltas += 1;
            }
            stats.latency_ns.push(delta.max(0) as u64);
            if delta == 0 {
                if n_at(&first_any, mine) == 1 {
                    stats.wins += 1;
                } else {
                    stats.ties += 1;
                }
            }
            if let Some(mv) = first_valid[i] {
                stats.valid_received += 1;
                if global_valid == Some(mv) && n_at(&first_valid, mv) == 1 {
                    stats.valid_wins += 1;
                }
            }
        }
    }

    // Per entry/slot-level source stats
    let mut slot_stats = SlotStats {
        total_slots: registry.slots.len() as u64,
        entry_sources: active_entry_sources
            .iter()
            .map(|(id, name)| EntrySourceStats {
                id: *id,
                name: name.clone(),
                slots_seen: 0,
                before_first_shred: 0,
                drops: drops.get_drops(*id),
                latency_ns: vec![],
            })
            .collect(),
    };

    for slot_entry in registry.slots.iter() {
        let rec = slot_entry.value();
        let Some(first_shred_t) = rec.first_shred_t else { continue };
        for entry_stats in &mut slot_stats.entry_sources {
            if let Some(&(_, arrival, _)) = rec.entry_arrivals.iter().find(|(s, _, _)| *s == entry_stats.id) {
                entry_stats.slots_seen += 1;
                // An entry event can precede the first shred we saw (the
                // validator may sit closer to the leader); clamp to 0 and
                // count it rather than wrapping.
                let d = arrival - first_shred_t;
                if d < 0 {
                    entry_stats.before_first_shred += 1;
                }
                entry_stats.latency_ns.push(d.max(0) as u64);
            }
        }
    }

    // gRPC overhead stats: entry processed → account update delivered
    let grpc_overhead: Vec<GrpcOverheadStats> = active_entry_sources
        .iter()
        .filter_map(|(id, name)| {
            registry.grpc_latencies.get(id).map(|samples| {
                let v = samples.clone();
                let count = v.len() as u64;
                GrpcOverheadStats { id: *id, name: name.clone(), samples: count, latency_ns: v }
            })
        })
        .collect();

    BenchmarkStats {
        sources: source_stats,
        total_unique_shreds,
        slot_stats,
        grpc_overhead,
        duration_secs,
        min_slot,
        max_slot,
    }
}
