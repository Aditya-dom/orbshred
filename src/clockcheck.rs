//! `orbshred clockcheck`: validate the timestamp path on this host (Phase 2).
//!
//! 1. Monitor: samples realtime−monotonic every `interval_ms` for `secs`
//!    seconds and reports drift, steps / suspends and the conversion bound.
//! 2. Loopback bracket (Linux): a sender stamps `t_send` (userspace) and sends
//!    a UDP packet; the receiver gets the kernel `SO_TIMESTAMPNS` stamp, converts
//!    it to the timeline (`t_k`) and stamps `t_recv` after recv returns. A
//!    correct conversion must satisfy `t_send ≤ t_k ≤ t_recv`. Run with sender
//!    and receiver on the same CPU and on different CPUs.
//! 3. Cross-CPU monotonic ordering: thread A on CPU a publishes its
//!    CLOCK_MONOTONIC reading; thread B on CPU b reads it and then its own
//!    clock; B's reading must never be earlier.
//! 4. Host facts: clocksource, TSC flags.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::clock::{ClockReport, ClockSync};
#[cfg(target_os = "linux")]
use crate::hist::Hist;
use crate::hist::HistSummary;

#[derive(Debug, Serialize)]
pub struct Bracket {
    pub label: String,
    pub sender_cpu: Option<usize>,
    pub receiver_cpu: Option<usize>,
    pub packets: u64,
    pub missing_kernel_stamp: u64,
    /// t_k < t_send − conversion_bound
    pub violations_before_send: u64,
    /// t_k > t_recv + conversion_bound
    pub violations_after_recv: u64,
    pub send_to_kernel_ns: HistSummary,
    pub kernel_to_user_ns: HistSummary,
}

#[derive(Debug, Serialize)]
pub struct CrossCpu {
    pub cpu_pairs: u64,
    pub iterations_per_pair: u64,
    pub backwards: u64,
    pub min_forward_ns: i64,
    pub single_thread_backwards: u64,
}

#[derive(Debug, Serialize)]
pub struct ClockCheckReport {
    pub host: BTreeMap<String, String>,
    pub monitor: ClockReport,
    pub brackets: Vec<Bracket>,
    pub cross_cpu: Option<CrossCpu>,
    pub verdict: Vec<String>,
}

#[cfg(target_os = "linux")]
fn bracket(clock: &ClockSync, n: u64, scpu: Option<usize>, rcpu: Option<usize>, label: &str) -> std::io::Result<Bracket> {
    use std::net::UdpSocket;
    use std::os::unix::io::AsRawFd;
    let rx = UdpSocket::bind("127.0.0.1:0")?;
    let addr = rx.local_addr()?;
    crate::sources::kernel_ts::enable_kernel_timestamps(rx.as_raw_fd())?;
    rx.set_read_timeout(Some(Duration::from_millis(500)))?;
    let bound = clock.report().conversion_error_bound_ns;

    let go = Arc::new(AtomicBool::new(false));
    let c2 = clock.clone();
    let go2 = go.clone();
    let sender = std::thread::spawn(move || -> std::io::Result<()> {
        if let Some(c) = scpu {
            let _ = crate::sources::affinity::pin_current_thread(c);
        }
        let tx = UdpSocket::bind("127.0.0.1:0")?;
        while !go2.load(Ordering::Acquire) {
            std::hint::spin_loop();
        }
        for _ in 0..n {
            let t = c2.now_t();
            tx.send_to(&t.to_le_bytes(), addr)?;
            // pace so the receive queue never builds up
            let until = Instant::now() + Duration::from_micros(20);
            while Instant::now() < until {
                std::hint::spin_loop();
            }
        }
        Ok(())
    });
    if let Some(c) = rcpu {
        let _ = crate::sources::affinity::pin_current_thread(c);
    }
    go.store(true, Ordering::Release);
    let mut buf = [0u8; 64];
    let (mut s2k, mut k2u) = (Hist::new(), Hist::new());
    let (mut got, mut missing, mut before, mut after) = (0u64, 0u64, 0u64, 0u64);
    while got < n {
        let (len, ts) = match crate::sources::kernel_ts::recv_with_timestamp(rx.as_raw_fd(), &mut buf) {
            Ok(v) => v,
            Err(_) => break,
        };
        let t_recv = clock.now_t();
        got += 1;
        if len < 8 {
            continue;
        }
        let t_send = i64::from_le_bytes(buf[..8].try_into().unwrap());
        match ts {
            None => missing += 1,
            Some(rt) => {
                let tk = clock.kernel_to_t(rt);
                if tk < t_send - bound {
                    before += 1;
                }
                if tk > t_recv + bound {
                    after += 1;
                }
                s2k.record(tk - t_send);
                k2u.record(t_recv - tk);
            }
        }
    }
    let _ = sender.join();
    Ok(Bracket {
        label: label.into(),
        sender_cpu: scpu,
        receiver_cpu: rcpu,
        packets: got,
        missing_kernel_stamp: missing,
        violations_before_send: before,
        violations_after_recv: after,
        send_to_kernel_ns: s2k.summary(),
        kernel_to_user_ns: k2u.summary(),
    })
}

fn cross_cpu(cpus: usize, iters: u64) -> CrossCpu {
    let cpus = cpus.min(12);
    let mut backwards = 0u64;
    let mut min_fwd = i64::MAX;
    let mut pairs = 0u64;
    for a in 0..cpus {
        for b in 0..cpus {
            if a == b {
                continue;
            }
            pairs += 1;
            let slot = Arc::new(AtomicI64::new(i64::MIN));
            let seq = Arc::new(AtomicU64::new(0));
            let ack = Arc::new(AtomicU64::new(0));
            let (s1, q1, k1) = (slot.clone(), seq.clone(), ack.clone());
            let w = std::thread::spawn(move || {
                let _ = crate::sources::affinity::pin_current_thread(a);
                for i in 1..=iters {
                    while k1.load(Ordering::Acquire) != i - 1 {
                        std::hint::spin_loop();
                    }
                    s1.store(crate::clock::mono_ns(), Ordering::Release);
                    q1.store(i, Ordering::Release);
                }
            });
            let r = std::thread::spawn(move || {
                let _ = crate::sources::affinity::pin_current_thread(b);
                let mut bw = 0u64;
                let mut mf = i64::MAX;
                for i in 1..=iters {
                    while seq.load(Ordering::Acquire) != i {
                        std::hint::spin_loop();
                    }
                    let theirs = slot.load(Ordering::Acquire);
                    let mine = crate::clock::mono_ns();
                    let d = mine - theirs;
                    if d < 0 {
                        bw += 1;
                    }
                    mf = mf.min(d);
                    ack.store(i, Ordering::Release);
                }
                (bw, mf)
            });
            w.join().unwrap();
            let (bw, mf) = r.join().unwrap();
            backwards += bw;
            min_fwd = min_fwd.min(mf);
        }
    }
    // Unpinned thread that yields constantly (migrates): never goes backwards.
    let mut st_back = 0u64;
    let mut prev = crate::clock::mono_ns();
    for i in 0..200_000u32 {
        if i % 64 == 0 {
            std::thread::yield_now();
        }
        let now = crate::clock::mono_ns();
        if now < prev {
            st_back += 1;
        }
        prev = now;
    }
    CrossCpu { cpu_pairs: pairs, iterations_per_pair: iters, backwards, min_forward_ns: if min_fwd == i64::MAX { 0 } else { min_fwd }, single_thread_backwards: st_back }
}

pub fn run(secs: u64, interval_ms: u64, packets: u64) -> ClockCheckReport {
    let clock = ClockSync::new();
    let stop = Arc::new(AtomicBool::new(false));
    let mon = clock.start_monitor(Duration::from_millis(interval_ms.max(1)), stop.clone());
    let host = crate::bench::environment();
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);

    #[allow(unused_mut)]
    let mut brackets: Vec<Bracket> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let last = cpus.saturating_sub(1);
        for (label, s, r) in [("unpinned", None, None), ("same_cpu", Some(last), Some(last)), ("cross_cpu", Some(last), Some(last.saturating_sub(1)))] {
            match bracket(&clock, packets, s, r, label) {
                Ok(b) => brackets.push(b),
                Err(e) => tracing::warn!("bracket {label}: {e}"),
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = packets;
    let cross = if cfg!(target_os = "linux") { Some(cross_cpu(cpus, 20_000)) } else { None };

    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(secs) {
        std::thread::sleep(Duration::from_millis(200));
    }
    stop.store(true, Ordering::Relaxed);
    let _ = mon.join();
    let monitor = clock.report();

    let mut verdict = Vec::new();
    verdict.push(if monitor.ok {
        format!("no clock discontinuity in {} s (offset drift {} ns)", secs, monitor.offset_drift_ns)
    } else {
        format!("{} clock discontinuities: kernel-stamped arrivals in those windows are excluded from paired stats", monitor.events.len())
    });
    for b in &brackets {
        let bad = b.violations_before_send + b.violations_after_recv + b.missing_kernel_stamp;
        verdict.push(format!(
            "loopback {}: {} packets, {} outside [send, recv], {} missing stamps; send→kernel p50 {} ns, kernel→user p50 {} ns",
            b.label, b.packets, b.violations_before_send + b.violations_after_recv, b.missing_kernel_stamp, b.send_to_kernel_ns.p50, b.kernel_to_user_ns.p50
        ));
        if bad > 0 {
            verdict.push(format!("  FAIL: {} conversion/stamp problems on {}", bad, b.label));
        }
    }
    if let Some(c) = &cross {
        verdict.push(format!(
            "cross-CPU monotonic: {} pairs × {} — {} backwards readings (min forward {} ns); migrating thread backwards: {}",
            c.cpu_pairs, c.iterations_per_pair, c.backwards, c.min_forward_ns, c.single_thread_backwards
        ));
    }
    verdict.push(format!(
        "conversion bound from anchor reads: {} ns (bracket min/median/max {}/{}/{} ns, clock resolution mono/realtime {}/{} ns, {} rejected samples)",
        monitor.conversion_error_bound_ns, monitor.bracket_ns_min, monitor.bracket_ns_median, monitor.bracket_ns_max, monitor.resolution_mono_ns, monitor.resolution_realtime_ns, monitor.samples_rejected_wide_bracket
    ));
    if let Some(ppm) = monitor.ntp_freq_adjust_ppm {
        verdict.push(format!("NTP frequency correction in effect: {:.3} ppm", ppm));
    }
    ClockCheckReport { host, monitor, brackets, cross_cpu: cross, verdict }
}
