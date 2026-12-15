//! Shared UDP receive loop for Raw UDP, Jito UDP and DoubleZero sources.
//!
//! One implementation so every UDP path stamps, counts and reports the same
//! way:
//! - Linux: `recvmmsg` batches with `SO_TIMESTAMPNS` kernel stamps and the
//!   `SO_RXQ_OVFL` socket-drop counter. A packet whose timestamp cmsg is
//!   missing is stamped in userspace, tagged `user_monotonic`, and counted in
//!   `ts_missing_cmsg` — never silently mixed in.
//! - If `SO_TIMESTAMPNS` cannot be enabled, or off Linux: per-packet userspace
//!   stamps, tagged `user_monotonic`, counted in `ts_user`, and the mode
//!   string says why.
//! - For kernel-stamped packets, (userspace recv-return time − kernel stamp)
//!   is recorded per source. It must be ≥ 0; a negative value means the
//!   realtime→timeline conversion is wrong and is counted.

use std::net::UdpSocket;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::clock::{ClockDomain, ClockSync};
#[cfg(target_os = "linux")]
use crate::hist::Hist;
use crate::registry::{PerSource, ShredEvent, SourceId};
use crate::validate::{Classifier, Outcome};

/// Largest datagram we accept without truncation (Ethernet MTU payload).
const RX_BUF: usize = 1500;
#[cfg(target_os = "linux")]
const RECV_BATCH_SIZE: usize = 64;

pub struct RxCtx {
    pub source: SourceId,
    pub label: String,
    pub clock: ClockSync,
    pub classifier: Classifier,
    pub tx: mpsc::Sender<ShredEvent>,
    pub counters: Arc<PerSource>,
    pub cancel: CancellationToken,
    /// Log the first packet's header bytes (DoubleZero debugging aid).
    pub dump_first_packet: bool,
}

impl RxCtx {
    #[inline]
    fn handle(&self, frame: &[u8], t_ns: i64, domain: ClockDomain, user_t_ns: i64) {
        match self.classifier.classify(frame) {
            Outcome::Broken => {
                self.counters.broken.fetch_add(1, Ordering::Relaxed);
            }
            Outcome::Shred { key, validity } => {
                let ev = ShredEvent { source: self.source, key, t_ns, domain, user_t_ns, validity };
                if self.tx.try_send(ev).is_err() {
                    self.counters.channel_drops.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn dump(&self, frame: &[u8]) {
        let hex: String = frame[..frame.len().min(96)].iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" ");
        info!("{}: first packet len={} header bytes: {}", self.label, frame.len(), hex);
    }
}

/// Run the receive loop until cancelled. Records per-thread CPU at exit.
pub fn run(socket: &UdpSocket, ctx: &RxCtx) {
    socket.set_read_timeout(Some(std::time::Duration::from_millis(100))).ok();
    run_inner(socket, ctx);
    *ctx.counters.cpu.lock().unwrap() = crate::sources::kernel_ts::thread_usage();
    ctx.counters.finished.store(true, Ordering::Release);
    info!("{} listener stopped", ctx.label);
}

#[cfg(target_os = "linux")]
fn run_inner(socket: &UdpSocket, ctx: &RxCtx) {
    use crate::sources::kernel_ts::{enable_kernel_timestamps, enable_rxq_ovfl, recv_buffer_size, BatchRecv};
    use std::os::unix::io::AsRawFd;

    let fd = socket.as_raw_fd();
    let kernel_ts = match enable_kernel_timestamps(fd) {
        Ok(()) => {
            ctx.counters.set_mode("kernel_realtime (SO_TIMESTAMPNS)");
            true
        }
        Err(e) => {
            warn!("{}: SO_TIMESTAMPNS failed ({}); stamping in userspace — this source is NOT comparable 1:1 with kernel-stamped sources", ctx.label, e);
            ctx.counters.set_mode(format!("user_monotonic (SO_TIMESTAMPNS failed: {e})"));
            false
        }
    };
    if let Err(e) = enable_rxq_ovfl(fd) {
        warn!("{}: SO_RXQ_OVFL unavailable ({}); socket drops will not be counted", ctx.label, e);
    }
    info!(
        "{} listener started on {} ({}; SO_RCVBUF {} bytes)",
        ctx.label,
        socket.local_addr().map(|a| a.to_string()).unwrap_or_default(),
        if kernel_ts { "kernel timestamps, recvmmsg" } else { "userspace timestamps" },
        recv_buffer_size(fd).map(|v| v.to_string()).unwrap_or_else(|| "?".into())
    );

    // Userspace-stamped mode receives one packet per call so each stamp is
    // taken right after its own packet.
    let batch_size = if kernel_ts { RECV_BATCH_SIZE } else { 1 };
    let mut batch = BatchRecv::new(batch_size, RX_BUF);
    let mut k2u = Hist::new();
    let mut seen_first = !ctx.dump_first_packet;

    loop {
        if ctx.cancel.is_cancelled() {
            break;
        }
        match batch.recvmmsg(fd) {
            Ok(0) => continue,
            Ok(n) => {
                let user_t = ctx.clock.now_t();
                ctx.counters.rx_packets.fetch_add(n as u64, Ordering::Relaxed);
                let mut n_kernel = 0u64;
                let mut n_missing = 0u64;
                for i in 0..n {
                    let (rt, ovfl) = batch.meta(i);
                    if let Some(o) = ovfl {
                        ctx.counters.add_socket_drops_seen(o as u64);
                    }
                    let frame = batch.frame(i);
                    if !seen_first {
                        ctx.dump(frame);
                        seen_first = true;
                    }
                    match (kernel_ts, rt) {
                        (true, Some(rt)) => {
                            let t = ctx.clock.kernel_to_t(rt);
                            k2u.record(user_t - t);
                            n_kernel += 1;
                            ctx.handle(frame, t, ClockDomain::KERNEL, user_t);
                        }
                        (true, None) => {
                            n_missing += 1;
                            ctx.handle(frame, user_t, ClockDomain::USER, user_t);
                        }
                        (false, _) => {
                            ctx.handle(frame, user_t, ClockDomain::USER, user_t);
                        }
                    }
                }
                if kernel_ts {
                    ctx.counters.ts_kernel.fetch_add(n_kernel, Ordering::Relaxed);
                    if n_missing > 0 {
                        ctx.counters.ts_missing_cmsg.fetch_add(n_missing, Ordering::Relaxed);
                    }
                } else {
                    ctx.counters.ts_user.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
            Err(e) => warn!("{} recvmmsg error: {}", ctx.label, e),
        }
    }
    ctx.counters.k2u_negative.store(k2u.summary().negative, Ordering::Relaxed);
    ctx.counters.k2u.lock().unwrap().merge(&k2u);
}

#[cfg(not(target_os = "linux"))]
fn run_inner(socket: &UdpSocket, ctx: &RxCtx) {
    ctx.counters.set_mode("user_monotonic (platform has no SO_TIMESTAMPNS path)");
    info!(
        "{} listener started on {} (userspace timestamps — platform)",
        ctx.label,
        socket.local_addr().map(|a| a.to_string()).unwrap_or_default()
    );
    let mut buf = vec![0u8; RX_BUF];
    let mut seen_first = !ctx.dump_first_packet;
    loop {
        if ctx.cancel.is_cancelled() {
            break;
        }
        match socket.recv_from(&mut buf) {
            Ok((len, _)) => {
                let user_t = ctx.clock.now_t();
                ctx.counters.rx_packets.fetch_add(1, Ordering::Relaxed);
                ctx.counters.ts_user.fetch_add(1, Ordering::Relaxed);
                if !seen_first {
                    ctx.dump(&buf[..len]);
                    seen_first = true;
                }
                ctx.handle(&buf[..len], user_t, ClockDomain::USER, user_t);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => warn!("{} recv error: {}", ctx.label, e),
        }
    }
}
