//! Clock domains, the common timeline, and clock-discontinuity monitoring.
//!
//! Every arrival orbshred records carries a timestamp `t_ns` **and** the clock
//! domain it was taken in. Nothing is compared across domains silently.
//!
//! ## The common timeline
//!
//! Live runs: `t_ns` is nanoseconds of `CLOCK_MONOTONIC` since the run anchor
//! (taken at startup). Replay runs: `t_ns` is nanoseconds since the earliest
//! pcap record across all replay inputs.
//!
//! ## Domains
//!
//! | domain            | where the stamp is taken                                   |
//! |-------------------|------------------------------------------------------------|
//! | `kernel_realtime` | kernel software RX stamp (`SO_TIMESTAMPNS`/`SCM_TIMESTAMPNS`), `CLOCK_REALTIME`, converted to the monotonic timeline with the live offset below. NOT a NIC hardware stamp. |
//! | `user_monotonic`  | `CLOCK_MONOTONIC` read in userspace after `recv()` returned (or on gRPC delivery). Includes kernel→user wakeup latency. |
//! | `pcap_file`       | the pcap record header of a recorded capture (the capturing host's clock). Replay only. `group` = the input's `clock_group`. |
//!
//! Two arrivals are directly comparable (`Compat::Exact`) only when their
//! domains are identical. `kernel_realtime` vs `user_monotonic` on the same
//! host is `Compat::Converted`: the conversion is bounded (see below) but the
//! two stamps are taken at different points in the stack, so the userspace
//! side carries the wakeup latency as a bias. Different pcap clock groups are
//! `Compat::Incompatible`.
//!
//! ## Conversion `CLOCK_REALTIME` → timeline
//!
//! `t = rt − offset − anchor_mono`, with `offset = realtime − monotonic`.
//! On Linux `offset` changes ONLY on a wall-clock step (settimeofday,
//! clock_settime, an NTP/chrony step, ADJ_SETOFFSET), a leap second, or a
//! suspend/resume (realtime advances during suspend, monotonic does not). NTP
//! *slewing* changes the shared clocksource rate and moves both clocks
//! together, so it does not change `offset`. A monitor thread samples the
//! offset every `interval` (default 100 ms); any change larger than
//! `step_threshold_ns` is recorded as a [`ClockEvent`] with the time window in
//! which it happened. Arrivals stamped inside such a window are "clock
//! suspect" and are excluded from paired latency statistics.
//!
//! Each sample reads monotonic, realtime, monotonic back to back; the offset
//! is taken against the midpoint, so its error is at most half the bracket.
//! The best (narrowest) of several reads is used, and samples whose best
//! bracket is wider than half the step threshold are rejected (counted) so
//! scheduler preemption cannot fake a step.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;

// ─────────────────────────────────────────────────────────────────────────────
// Domains
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainKind {
    KernelRealtime,
    UserMonotonic,
    PcapFile,
}

impl DomainKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            DomainKind::KernelRealtime => "kernel_realtime",
            DomainKind::UserMonotonic => "user_monotonic",
            DomainKind::PcapFile => "pcap_file",
        }
    }
}

/// A clock domain: what took the stamp, and which clock (host / pcap clock
/// group) it belongs to. Live sources are all group 0 (this host).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClockDomain {
    pub kind: DomainKind,
    pub group: u16,
}

impl ClockDomain {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub const KERNEL: ClockDomain = ClockDomain { kind: DomainKind::KernelRealtime, group: 0 };
    pub const USER: ClockDomain = ClockDomain { kind: DomainKind::UserMonotonic, group: 0 };
    pub fn pcap(group: u16) -> ClockDomain {
        ClockDomain { kind: DomainKind::PcapFile, group }
    }
    pub fn label(&self) -> String {
        match self.kind {
            DomainKind::PcapFile => format!("pcap_file/{}", self.group),
            k => k.as_str().to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compat {
    /// Same domain: the difference of two stamps is a direct measurement.
    Exact,
    /// Same host, kernel vs userspace stamp: comparable after conversion, but
    /// biased by the kernel→user wakeup latency on the userspace side.
    Converted,
    /// Different clocks (e.g. pcaps from two capture hosts): never compared.
    Incompatible,
}

pub fn compat(a: ClockDomain, b: ClockDomain) -> Compat {
    if a == b {
        return Compat::Exact;
    }
    let live = |k: DomainKind| matches!(k, DomainKind::KernelRealtime | DomainKind::UserMonotonic);
    if a.group == b.group && live(a.kind) && live(b.kind) {
        Compat::Converted
    } else {
        Compat::Incompatible
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Raw clock reads
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(unix)]
fn read_clock(id: libc::clockid_t) -> i64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::clock_gettime(id, &mut ts) };
    if r != 0 {
        return i64::MIN;
    }
    ts.tv_sec as i64 * 1_000_000_000 + ts.tv_nsec as i64
}

/// `CLOCK_MONOTONIC` in nanoseconds.
#[cfg(unix)]
pub fn mono_ns() -> i64 {
    read_clock(libc::CLOCK_MONOTONIC)
}

/// `CLOCK_REALTIME` in nanoseconds since the unix epoch.
#[cfg(unix)]
pub fn realtime_ns() -> i64 {
    read_clock(libc::CLOCK_REALTIME)
}

/// Resolution of a clock in ns (`clock_getres`).
#[cfg(unix)]
pub fn resolution_ns(id: libc::clockid_t) -> i64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_getres(id, &mut ts) } != 0 {
        return 0;
    }
    ts.tv_sec as i64 * 1_000_000_000 + ts.tv_nsec as i64
}

#[cfg(target_os = "linux")]
fn boottime_ns() -> Option<i64> {
    Some(read_clock(libc::CLOCK_BOOTTIME))
}
#[cfg(not(target_os = "linux"))]
fn boottime_ns() -> Option<i64> {
    None
}

#[cfg(unix)]
fn mono_raw_ns() -> Option<i64> {
    let v = read_clock(libc::CLOCK_MONOTONIC_RAW);
    if v == i64::MIN { None } else { Some(v) }
}

#[cfg(not(unix))]
pub fn mono_ns() -> i64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static BASE: OnceLock<Instant> = OnceLock::new();
    BASE.get_or_init(Instant::now).elapsed().as_nanos() as i64
}
#[cfg(not(unix))]
pub fn realtime_ns() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0)
}
#[cfg(not(unix))]
fn mono_raw_ns() -> Option<i64> {
    None
}

// ─────────────────────────────────────────────────────────────────────────────
// Samples and readers
// ─────────────────────────────────────────────────────────────────────────────

/// One bracketed read of the clocks.
#[derive(Debug, Clone, Copy)]
pub struct ClockSample {
    pub mono_before: i64,
    pub realtime: i64,
    pub mono_after: i64,
    /// `CLOCK_BOOTTIME` (Linux), read right after `mono_after`.
    pub boottime: Option<i64>,
    /// `CLOCK_MONOTONIC_RAW`, read right after.
    pub mono_raw: Option<i64>,
}

impl ClockSample {
    pub fn mid_mono(&self) -> i64 {
        self.mono_before + (self.mono_after - self.mono_before) / 2
    }
    /// realtime − monotonic, against the bracket midpoint.
    pub fn offset(&self) -> i64 {
        self.realtime - self.mid_mono()
    }
    pub fn bracket(&self) -> i64 {
        self.mono_after - self.mono_before
    }
    /// boottime − monotonic: grows by the suspended time on resume.
    pub fn boot_offset(&self) -> Option<i64> {
        self.boottime.map(|b| b - self.mono_after)
    }
}

/// Source of clock samples. The system implementation reads the real clocks;
/// tests inject a fake one to simulate steps, suspend and preemption.
pub trait ClockReader: Send + Sync + 'static {
    fn sample(&self) -> ClockSample;
}

pub struct SystemClock;

impl ClockReader for SystemClock {
    fn sample(&self) -> ClockSample {
        let mono_before = mono_ns();
        let realtime = realtime_ns();
        let mono_after = mono_ns();
        let boottime = boottime_ns();
        let mono_raw = mono_raw_ns();
        ClockSample { mono_before, realtime, mono_after, boottime, mono_raw }
    }
}

/// Narrowest-bracket sample out of `n` reads.
fn best_of(reader: &dyn ClockReader, n: usize) -> ClockSample {
    let mut best = reader.sample();
    for _ in 1..n {
        let s = reader.sample();
        if s.bracket() < best.bracket() {
            best = s;
        }
    }
    best
}

// ─────────────────────────────────────────────────────────────────────────────
// Events and report
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClockEventKind {
    /// `CLOCK_REALTIME` moved relative to `CLOCK_MONOTONIC` (step / leap second).
    WallClockStep,
    /// `CLOCK_BOOTTIME` moved relative to `CLOCK_MONOTONIC` (suspend/resume).
    Suspend,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClockEvent {
    pub kind: ClockEventKind,
    /// Timeline window [start, end] in which the discontinuity happened: the
    /// previous accepted sample and the one that saw it.
    pub window_start_ns: i64,
    pub window_end_ns: i64,
    /// Size of the change in realtime−monotonic (or boottime−monotonic).
    pub step_ns: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClockReport {
    pub timeline: &'static str,
    pub anchor_realtime_ns: i64,
    pub monitor_interval_ms: u64,
    pub step_threshold_ns: i64,
    pub samples_accepted: u64,
    pub samples_rejected_wide_bracket: u64,
    pub bracket_ns_min: i64,
    pub bracket_ns_median: i64,
    pub bracket_ns_max: i64,
    /// clock_getres of CLOCK_MONOTONIC / CLOCK_REALTIME. Resolution is not
    /// accuracy, but a bound can never be finer than the clock's tick.
    pub resolution_mono_ns: i64,
    pub resolution_realtime_ns: i64,
    /// Upper bound on the realtime→timeline conversion error from the anchor
    /// reads alone: half of max(widest accepted bracket, sum of the two clock
    /// resolutions).
    pub conversion_error_bound_ns: i64,
    pub offset_first_ns: i64,
    pub offset_last_ns: i64,
    /// last − first realtime−monotonic offset. Zero unless the wall clock was
    /// stepped or the host suspended.
    pub offset_drift_ns: i64,
    /// Rate difference CLOCK_MONOTONIC vs CLOCK_MONOTONIC_RAW over the run,
    /// i.e. the NTP frequency correction in effect. Affects every interval
    /// equally (e.g. 50 ppm on a 100 µs delta = 5 ns).
    pub ntp_freq_adjust_ppm: Option<f64>,
    pub events: Vec<ClockEvent>,
    /// True when no discontinuity was seen.
    pub ok: bool,
}

// ─────────────────────────────────────────────────────────────────────────────
// ClockSync
// ─────────────────────────────────────────────────────────────────────────────

struct MonitorState {
    accepted: u64,
    rejected: u64,
    brackets: Vec<i64>,
    first_offset: i64,
    last_offset: i64,
    last_boot_offset: Option<i64>,
    last_sample_t: i64,
    first_raw: Option<(i64, i64)>,
    last_raw: Option<(i64, i64)>,
    events: Vec<ClockEvent>,
}

struct Inner {
    anchor_mono: i64,
    anchor_realtime: i64,
    offset: AtomicI64,
    step_threshold_ns: i64,
    interval_ms: AtomicI64,
    reader: Box<dyn ClockReader>,
    state: Mutex<MonitorState>,
}

/// Shared clock state for a run. Cheap to clone.
#[derive(Clone)]
pub struct ClockSync {
    inner: Arc<Inner>,
}

pub const DEFAULT_STEP_THRESHOLD_NS: i64 = 10_000;
const READS_PER_SAMPLE: usize = 5;

impl ClockSync {
    pub fn new() -> Self {
        Self::with_reader(Box::new(SystemClock), DEFAULT_STEP_THRESHOLD_NS)
    }

    pub fn with_reader(reader: Box<dyn ClockReader>, step_threshold_ns: i64) -> Self {
        let s = best_of(reader.as_ref(), READS_PER_SAMPLE);
        let anchor_mono = s.mid_mono();
        let offset = s.offset();
        let state = MonitorState {
            accepted: 1,
            rejected: 0,
            brackets: vec![s.bracket()],
            first_offset: offset,
            last_offset: offset,
            last_boot_offset: s.boot_offset(),
            last_sample_t: 0,
            first_raw: s.mono_raw.map(|r| (s.mono_after, r)),
            last_raw: s.mono_raw.map(|r| (s.mono_after, r)),
            events: Vec::new(),
        };
        ClockSync {
            inner: Arc::new(Inner {
                anchor_mono,
                anchor_realtime: s.realtime,
                offset: AtomicI64::new(offset),
                step_threshold_ns,
                interval_ms: AtomicI64::new(100),
                reader,
                state: Mutex::new(state),
            }),
        }
    }

    /// Userspace "now" on the common timeline (domain `user_monotonic`).
    #[inline]
    pub fn now_t(&self) -> i64 {
        mono_ns() - self.inner.anchor_mono
    }

    /// Convert a kernel `CLOCK_REALTIME` stamp to the common timeline.
    #[inline]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn kernel_to_t(&self, realtime_ns: i64) -> i64 {
        realtime_ns - self.inner.offset.load(Ordering::Relaxed) - self.inner.anchor_mono
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn anchor_realtime_ns(&self) -> i64 {
        self.inner.anchor_realtime
    }

    /// Take one sample and update the offset / event log. Called by the
    /// monitor thread; public for tests and for `clockcheck`.
    pub fn poll(&self) {
        let s = best_of(self.inner.reader.as_ref(), READS_PER_SAMPLE);
        let thr = self.inner.step_threshold_ns;
        let mut st = self.inner.state.lock().unwrap();
        if s.bracket() > thr / 2 {
            st.rejected += 1;
            return;
        }
        let t = s.mid_mono() - self.inner.anchor_mono;
        let off = s.offset();
        let d_off = off - st.last_offset;
        let d_boot = match (s.boot_offset(), st.last_boot_offset) {
            (Some(a), Some(b)) => a - b,
            _ => 0,
        };
        let prev_t = st.last_sample_t;
        if d_boot.abs() > thr {
            st.events.push(ClockEvent {
                kind: ClockEventKind::Suspend,
                window_start_ns: prev_t,
                window_end_ns: t,
                step_ns: d_boot,
            });
        } else if d_off.abs() > thr {
            st.events.push(ClockEvent {
                kind: ClockEventKind::WallClockStep,
                window_start_ns: prev_t,
                window_end_ns: t,
                step_ns: d_off,
            });
        }
        st.accepted += 1;
        st.brackets.push(s.bracket());
        st.last_offset = off;
        st.last_boot_offset = s.boot_offset();
        st.last_sample_t = t;
        if let Some(r) = s.mono_raw {
            st.last_raw = Some((s.mono_after, r));
        }
        drop(st);
        self.inner.offset.store(off, Ordering::Relaxed);
    }

    /// Start the background monitor. It stops when `stop` is set.
    pub fn start_monitor(&self, interval: Duration, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<()> {
        self.inner.interval_ms.store(interval.as_millis() as i64, Ordering::Relaxed);
        let me = self.clone();
        std::thread::Builder::new()
            .name("orbshred-clock".into())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(interval);
                    me.poll();
                }
            })
            .expect("spawn clock monitor")
    }

    /// Timeline windows in which a discontinuity happened.
    pub fn suspect_windows(&self) -> Vec<(i64, i64)> {
        let st = self.inner.state.lock().unwrap();
        st.events.iter().map(|e| (e.window_start_ns, e.window_end_ns)).collect()
    }

    pub fn report(&self) -> ClockReport {
        let st = self.inner.state.lock().unwrap();
        let mut b = st.brackets.clone();
        b.sort_unstable();
        let (bmin, bmed, bmax) = if b.is_empty() {
            (0, 0, 0)
        } else {
            (b[0], b[b.len() / 2], b[b.len() - 1])
        };
        let ppm = match (st.first_raw, st.last_raw) {
            (Some((m0, r0)), Some((m1, r1))) if r1 - r0 > 1_000_000_000 => {
                let dm = (m1 - m0) as f64;
                let dr = (r1 - r0) as f64;
                Some((dm - dr) / dr * 1e6)
            }
            _ => None,
        };
        ClockReport {
            timeline: "CLOCK_MONOTONIC ns since run anchor",
            anchor_realtime_ns: self.inner.anchor_realtime,
            monitor_interval_ms: self.inner.interval_ms.load(Ordering::Relaxed) as u64,
            step_threshold_ns: self.inner.step_threshold_ns,
            samples_accepted: st.accepted,
            samples_rejected_wide_bracket: st.rejected,
            bracket_ns_min: bmin,
            bracket_ns_median: bmed,
            bracket_ns_max: bmax,
            resolution_mono_ns: resolution_ns(libc::CLOCK_MONOTONIC),
            resolution_realtime_ns: resolution_ns(libc::CLOCK_REALTIME),
            conversion_error_bound_ns: (bmax.max(resolution_ns(libc::CLOCK_MONOTONIC) + resolution_ns(libc::CLOCK_REALTIME)) + 1) / 2,
            offset_first_ns: st.first_offset,
            offset_last_ns: st.last_offset,
            offset_drift_ns: st.last_offset - st.first_offset,
            ntp_freq_adjust_ppm: ppm,
            events: st.events.clone(),
            ok: st.events.is_empty(),
        }
    }
}

impl Default for ClockSync {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicI64;

    /// Fake clocks: monotonic advances by `tick` per read; realtime =
    /// monotonic + `rt_off`; boottime = monotonic + `boot_off`; an optional
    /// extra delay is inserted between the two monotonic reads (preemption).
    struct Fake {
        mono: AtomicI64,
        tick: i64,
        rt_off: AtomicI64,
        boot_off: AtomicI64,
        preempt_ns: AtomicI64,
    }
    impl Fake {
        fn new() -> Arc<Fake> {
            Arc::new(Fake {
                mono: AtomicI64::new(1_000_000_000),
                tick: 20,
                rt_off: AtomicI64::new(1_700_000_000_000_000_000),
                boot_off: AtomicI64::new(5_000),
                preempt_ns: AtomicI64::new(0),
            })
        }
    }
    struct FakeReader(Arc<Fake>);
    impl ClockReader for FakeReader {
        fn sample(&self) -> ClockSample {
            let f = &self.0;
            let m0 = f.mono.fetch_add(f.tick, Ordering::SeqCst) + f.tick;
            let rt = m0 + f.tick / 2 + f.rt_off.load(Ordering::SeqCst);
            let m1 = f.mono.fetch_add(f.tick + f.preempt_ns.load(Ordering::SeqCst), Ordering::SeqCst)
                + f.tick
                + f.preempt_ns.load(Ordering::SeqCst);
            ClockSample {
                mono_before: m0,
                realtime: rt,
                mono_after: m1,
                boottime: Some(m1 + f.boot_off.load(Ordering::SeqCst)),
                mono_raw: Some(m1),
            }
        }
    }
    fn advance(f: &Fake, ns: i64) {
        f.mono.fetch_add(ns, Ordering::SeqCst);
    }

    #[test]
    fn steady_clocks_produce_no_events() {
        let f = Fake::new();
        let cs = ClockSync::with_reader(Box::new(FakeReader(f.clone())), 10_000);
        for _ in 0..50 {
            advance(&f, 100_000_000);
            cs.poll();
        }
        let r = cs.report();
        assert!(r.ok, "{:?}", r.events);
        assert_eq!(r.offset_drift_ns, 0);
        assert_eq!(r.samples_accepted, 51);
    }

    #[test]
    fn wall_clock_step_is_detected_with_window() {
        let f = Fake::new();
        let cs = ClockSync::with_reader(Box::new(FakeReader(f.clone())), 10_000);
        advance(&f, 100_000_000);
        cs.poll();
        let before = cs.report();
        // NTP step: realtime jumps back by 2.5 ms.
        f.rt_off.fetch_sub(2_500_000, Ordering::SeqCst);
        advance(&f, 100_000_000);
        cs.poll();
        let r = cs.report();
        assert_eq!(r.events.len(), 1);
        let e = &r.events[0];
        assert_eq!(e.kind, ClockEventKind::WallClockStep);
        assert_eq!(e.step_ns, -2_500_000);
        assert!(e.window_start_ns < e.window_end_ns);
        assert!(!r.ok);
        assert_eq!(r.offset_drift_ns, -2_500_000);
        assert_eq!(before.events.len(), 0);
    }

    #[test]
    fn conversion_follows_the_offset_after_a_step() {
        let f = Fake::new();
        let cs = ClockSync::with_reader(Box::new(FakeReader(f.clone())), 10_000);
        // A kernel stamp equal to (anchor realtime + 1 ms) maps to t ≈ 1 ms.
        let rt = cs.anchor_realtime_ns() + 1_000_000;
        let t = cs.kernel_to_t(rt);
        assert!((t - 1_000_000).abs() <= 40, "t={t}");
        // Step realtime forward by 7 ms; after the monitor sees it, the same
        // physical instant (realtime now 7 ms larger) still maps to the same t.
        f.rt_off.fetch_add(7_000_000, Ordering::SeqCst);
        cs.poll();
        let t2 = cs.kernel_to_t(rt + 7_000_000);
        assert!((t2 - t).abs() <= 100, "t={t} t2={t2}");
    }

    #[test]
    fn suspend_is_classified_separately_from_a_step() {
        let f = Fake::new();
        let cs = ClockSync::with_reader(Box::new(FakeReader(f.clone())), 10_000);
        // Suspend 30 s: realtime and boottime advance, monotonic does not.
        f.rt_off.fetch_add(30_000_000_000, Ordering::SeqCst);
        f.boot_off.fetch_add(30_000_000_000, Ordering::SeqCst);
        cs.poll();
        let r = cs.report();
        assert_eq!(r.events.len(), 1);
        assert_eq!(r.events[0].kind, ClockEventKind::Suspend);
    }

    #[test]
    fn preempted_sample_is_rejected_not_reported_as_a_step() {
        let f = Fake::new();
        let cs = ClockSync::with_reader(Box::new(FakeReader(f.clone())), 10_000);
        f.preempt_ns.store(50_000, Ordering::SeqCst); // 50 µs between reads
        cs.poll();
        let r = cs.report();
        assert_eq!(r.samples_rejected_wide_bracket, 1);
        assert!(r.ok);
    }

    #[test]
    fn small_jitter_under_threshold_is_not_an_event() {
        let f = Fake::new();
        let cs = ClockSync::with_reader(Box::new(FakeReader(f.clone())), 10_000);
        f.rt_off.fetch_add(3_000, Ordering::SeqCst); // 3 µs < 10 µs threshold
        cs.poll();
        assert!(cs.report().ok);
    }

    #[test]
    fn real_clock_conversion_is_consistent_with_monotonic_now() {
        let cs = ClockSync::new();
        for _ in 0..1000 {
            let before = cs.now_t();
            let t = cs.kernel_to_t(realtime_ns());
            let after = cs.now_t();
            // The realtime read happened between the two monotonic reads; the
            // conversion may be off by the anchor bracket only.
            let bound = cs.report().conversion_error_bound_ns + 1_000;
            assert!(t >= before - bound && t <= after + bound, "before={before} t={t} after={after}");
        }
    }

    #[test]
    fn compat_rules() {
        assert_eq!(compat(ClockDomain::KERNEL, ClockDomain::KERNEL), Compat::Exact);
        assert_eq!(compat(ClockDomain::KERNEL, ClockDomain::USER), Compat::Converted);
        assert_eq!(compat(ClockDomain::pcap(1), ClockDomain::pcap(1)), Compat::Exact);
        assert_eq!(compat(ClockDomain::pcap(1), ClockDomain::pcap(2)), Compat::Incompatible);
        assert_eq!(compat(ClockDomain::pcap(0), ClockDomain::KERNEL), Compat::Incompatible);
    }
}
