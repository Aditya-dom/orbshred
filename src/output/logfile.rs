use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Write};

use anyhow::Result;
use chrono::Utc;
use serde::Serialize;

use crate::clock::ClockDomain;
use crate::registry::{Registry, SourceId};
use crate::shred::{ShredKey, Validity};

#[derive(Serialize)]
struct ShredLogEntry {
    slot: u64,
    index: u32,
    shred_type: String,
    first_source: String,
    /// First (minimum) receive time on the common timeline, ns.
    first_seen_ns: i64,
    arrivals: Vec<ArrivalEntry>,
}

#[derive(Serialize)]
struct ArrivalEntry {
    source: String,
    /// This source's earliest arrival − the shred's first arrival (≥ 0).
    delta_ns: u64,
    /// Clock domain of this source's earliest arrival.
    clock: String,
    /// True if this source's earliest arrival verified valid.
    valid: bool,
}

/// Write one JSON line per shred, ordered by (slot, type, index) so two runs
/// over the same input produce byte-identical files (apart from the header).
pub fn write_log(registry: &Registry, path: &str, source_names: &HashMap<SourceId, String>) -> Result<()> {
    let file = File::create(path)?;
    let mut writer = BufWriter::new(file);
    writeln!(writer, "// orbshred log — {}", Utc::now().to_rfc3339())?;

    let mut keys: Vec<ShredKey> = registry.shreds.iter().map(|e| *e.key()).collect();
    keys.sort_by_key(|k| (k.slot, k.shred_type, k.index));

    let name = |s: &SourceId| source_names.get(s).cloned().unwrap_or_else(|| format!("source_{}", s.0));

    for key in keys {
        let rec = registry.shreds.get(&key).expect("key collected above");
        let mut by_source: HashMap<SourceId, (i64, ClockDomain, Validity)> = HashMap::new();
        for a in &rec.arrivals {
            by_source
                .entry(a.source)
                .and_modify(|e| {
                    if a.t_ns < e.0 {
                        *e = (a.t_ns, a.domain, a.validity);
                    }
                })
                .or_insert((a.t_ns, a.domain, a.validity));
        }
        let mut arrivals: Vec<(SourceId, ArrivalEntry)> = by_source
            .iter()
            .map(|(src, &(t, d, v))| {
                (
                    *src,
                    ArrivalEntry {
                        source: name(src),
                        delta_ns: (t - rec.first_t).max(0) as u64,
                        clock: d.label(),
                        valid: v == Validity::Valid,
                    },
                )
            })
            .collect();
        arrivals.sort_by_key(|(s, a)| (a.delta_ns, *s));

        let entry = ShredLogEntry {
            slot: key.slot,
            index: key.index,
            shred_type: key.shred_type.to_string(),
            first_source: name(&rec.first_source),
            first_seen_ns: rec.first_t,
            arrivals: arrivals.into_iter().map(|(_, a)| a).collect(),
        };
        writeln!(writer, "{}", serde_json::to_string(&entry)?)?;
    }
    writer.flush()?;
    Ok(())
}
