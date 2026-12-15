use std::net::UdpSocket;

use anyhow::Result;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::clock::ClockSync;
use crate::config::RawUdpConfig;
use crate::registry::{ShredEvent, SourceCounters, SourceId};
use crate::sources::udp_rx::{self, RxCtx};
use crate::validate::Classifier;

/// Bind the socket synchronously (so a bind failure is an error for the
/// caller), then spawn the receive thread.
pub fn start(
    config: RawUdpConfig,
    source_id: SourceId,
    clock: ClockSync,
    classifier: Classifier,
    tx: mpsc::Sender<ShredEvent>,
    counters: SourceCounters,
    cancel: CancellationToken,
) -> Result<std::thread::JoinHandle<()>> {
    let socket = UdpSocket::bind(&config.bind_addr)
        .map_err(|e| anyhow::anyhow!("Raw UDP: failed to bind {}: {}", config.bind_addr, e))?;
    if config.recv_buf_size > 0 {
        let s2 = socket2::SockRef::from(&socket);
        if let Err(e) = s2.set_recv_buffer_size(config.recv_buf_size) {
            warn!("Raw UDP: set_recv_buffer_size({}) failed: {}", config.recv_buf_size, e);
        }
    }
    let label = if config.name.is_empty() { "Raw UDP".to_string() } else { config.name.clone() };
    let pin_cpu = config.pin_cpu;
    let ctx = RxCtx {
        source: source_id,
        label: label.clone(),
        clock,
        classifier,
        tx,
        counters: counters.get(source_id),
        cancel,
        dump_first_packet: false,
    };
    let h = std::thread::Builder::new()
        .name(format!("rx-{}", source_id.0))
        .spawn(move || {
            if let Some(cpu) = pin_cpu {
                match crate::sources::affinity::pin_current_thread(cpu) {
                    Ok(()) => info!("{}: pinned listener thread to CPU {}", ctx.label, cpu),
                    Err(e) => warn!("{}: failed to pin to CPU {}: {}", ctx.label, cpu, e),
                }
            }
            udp_rx::run(&socket, &ctx);
        })?;
    Ok(h)
}

/// Async wrapper kept for the live path.
pub async fn run(
    config: RawUdpConfig,
    source_id: SourceId,
    clock: ClockSync,
    classifier: Classifier,
    tx: mpsc::Sender<ShredEvent>,
    counters: SourceCounters,
    cancel: CancellationToken,
) -> Result<()> {
    match start(config, source_id, clock, classifier, tx, counters, cancel) {
        Ok(_) => Ok(()),
        Err(e) => {
            error!("{:#}", e);
            Err(e)
        }
    }
}
