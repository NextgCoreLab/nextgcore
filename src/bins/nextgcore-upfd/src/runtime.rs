//! The UPF's running tasks (#2208): moved out of `main.rs` unchanged, so the
//! binary and an in-process test (another crate's, through this library) start
//! the same ones over one PFCP server and one data plane: the report forwarding
//! toward the CP function, heartbeats, N3 path management, the optional GTP-U path
//! QoS, per QoS flow and N6 delay measurements, the data plane, the PFCP server,
//! the apply of its session events, and the URR checks.

use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::data_plane::{self, DataPlane};
use crate::n6_delay;
use crate::pfcp_path::{PfcpServer, PfcpSessionEvent};

/// Where N6 traffic goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum N6 {
    /// The data plane's TUN device (the binary).
    Tun,
    /// A file descriptor in its place (an in-process test's datagram socket):
    /// uplink IP packets are written to it, downlink ones read from it.
    Fd(RawFd),
    /// No data plane task (`--no-dataplane`).
    Disabled,
}

/// What [`start`] runs besides the always-on tasks.
#[derive(Debug, Clone, Copy)]
pub struct RuntimeOptions {
    pub n6: N6,
    /// GTP-U path QoS monitoring (#1389), its probe interval.
    pub path_qos_probe_interval: Option<Duration>,
    /// Per QoS flow QoS monitoring (#1389 part 3): its probe interval, and
    /// whether the clocks are synchronised.
    pub qos_flow_monitoring: Option<(Duration, bool)>,
    /// N6 delay measurement (#1389 part 2), its probe interval.
    pub n6_delay_probe_interval: Option<Duration>,
}

/// The tasks [`start`] spawned that [`Runtime::abort`] stops (the optional
/// measurement tasks end with `shutdown`, as they always did).
pub struct Runtime {
    handles: Vec<tokio::task::AbortHandle>,
    shutdown: Arc<AtomicBool>,
    ended_tx: tokio::sync::mpsc::UnboundedSender<TaskEnded>,
    ended_rx: tokio::sync::mpsc::UnboundedReceiver<TaskEnded>,
}

/// #3142: a task the UPF cannot serve without has ended with no shutdown requested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskEnded {
    pub task: &'static str,
    pub reason: String,
}

impl std::fmt::Display for TaskEnded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the {} task ended: {}", self.task, self.reason)
    }
}

impl std::error::Error for TaskEnded {}

impl Runtime {
    /// A runtime with no task yet; its tasks may end once `shutdown` is set.
    pub fn new(shutdown: Arc<AtomicBool>) -> Self {
        let (ended_tx, ended_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            handles: Vec::new(),
            shutdown,
            ended_tx,
            ended_rx,
        }
    }

    /// Spawn `work` as the task `task`, which runs until the shutdown: when it ends
    /// before, by itself, with an error or a panic, [`Self::task_ended`] tells (#3142).
    pub fn spawn_watched<E: std::fmt::Display + Send + 'static>(
        &mut self,
        task: &'static str,
        work: impl std::future::Future<Output = Result<(), E>> + Send + 'static,
    ) {
        let handle = tokio::spawn(work);
        self.handles.push(handle.abort_handle());
        let shutdown = self.shutdown.clone();
        let ended = self.ended_tx.clone();
        tokio::spawn(async move {
            let reason = match handle.await {
                Ok(Ok(())) => "it returned".to_string(),
                Ok(Err(e)) => e.to_string(),
                Err(e) if e.is_cancelled() => return, // `abort`
                Err(e) => match e.into_panic().downcast::<String>() {
                    Ok(message) => format!("panic: {message}"),
                    Err(other) => format!(
                        "panic: {}",
                        other.downcast_ref::<&str>().unwrap_or(&"no message")
                    ),
                },
            };
            if !shutdown.load(Ordering::SeqCst) {
                let _ = ended.send(TaskEnded { task, reason });
            }
        });
    }

    /// Waits until a watched task has ended without a requested shutdown.
    pub async fn task_ended(&mut self) -> TaskEnded {
        match self.ended_rx.recv().await {
            Some(ended) => ended,
            // Not reached: `self` holds a sender.
            None => std::future::pending().await,
        }
    }

    /// Stop the tasks.
    pub fn abort(&self) {
        for h in &self.handles {
            h.abort();
        }
    }
}

/// Start the UPF's tasks over `pfcp_server` and `data_plane`, applying the
/// session events of `pfcp_session_rx` (the server's channel).
pub fn start(
    pfcp_server: Arc<PfcpServer>,
    data_plane: Arc<DataPlane>,
    pfcp_session_rx: tokio::sync::mpsc::Receiver<PfcpSessionEvent>,
    shutdown: Arc<AtomicBool>,
    opts: RuntimeOptions,
) -> Runtime {
    let mut runtime = Runtime::new(shutdown.clone());
    // #2742, #985: a local F-TEID the UPF chooses carries the address of the GTP-U
    // socket, as the data plane has it, so uplink arrives where it is read.
    pfcp_server.set_n3_ipv4(Some(*data_plane.local_gtpu_addr.read().unwrap()));
    pfcp_server.set_n3_ipv6(*data_plane.local_gtpu_addr6.read().unwrap());
    // Let the PFCP server read final URR counters on session deletion
    pfcp_server.set_data_plane(data_plane.clone());
    // #2287: and know which session events are in effect, so it answers a Session
    // Establishment, Modification or Deletion only once its change is applied.
    let (events_applied, applied_events) = crate::pfcp_path::applied_events();
    pfcp_server.set_applied_events(applied_events);

    // Data plane → PFCP report channel (Downlink Data Reports on first
    // buffered packet, usage and monitoring reports)
    let (report_tx, report_rx) = tokio::sync::mpsc::channel::<data_plane::UpfReportEvent>(100);
    data_plane.set_report_channel(report_tx);
    let pfcp_for_reports = pfcp_server.clone();
    let dp_for_reports = data_plane.clone();
    runtime.spawn_watched("report", async move {
        run_reports(&dp_for_reports, report_rx, &pfcp_for_reports).await;
        Ok::<(), std::io::Error>(())
    });

    // UPF-initiated PFCP heartbeats toward every associated CP function
    // (TS 29.244 6.2.2: either node may initiate heartbeats)
    let pfcp_for_hb = pfcp_server.clone();
    let shutdown_hb = shutdown.clone();
    let heartbeat_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(10));
        loop {
            interval.tick().await;
            if shutdown_hb.load(Ordering::SeqCst) {
                break;
            }
            // Close the PREVIOUS round first: whatever was sent last tick has had a
            // full interval to be answered, so anything still outstanding is a miss.
            // Three consecutive misses declare that peer down (TS 23.007 Section
            // 19A). Without this the heartbeat was fire-and-forget and a silently
            // dead CP function was never detected.
            pfcp_for_hb.close_heartbeat_round().await;
            pfcp_for_hb.send_heartbeat_requests().await;
        }
    });
    // GTP-U N3 path management (upfd-04): periodic Echo Request / path-failure detection
    let dp_for_path = data_plane.clone();
    let path_mgmt_handle = tokio::spawn(async move {
        dp_for_path.run_path_management().await;
    });
    // #1389: GTP-U path QoS monitoring probes, only when the operator enabled it.
    if let Some(interval) = opts.path_qos_probe_interval {
        let dp_for_qos = data_plane.clone();
        tokio::spawn(async move {
            dp_for_qos.run_path_qos_monitoring(interval).await;
        });
    }

    // #1389 part 3: the QoS Monitoring Packet rounds, only when the operator
    // enabled per QoS flow monitoring.
    if let Some((interval, qos_flow_clock_synced)) = opts.qos_flow_monitoring {
        data_plane.set_qos_flow_clock_synced(qos_flow_clock_synced);
        let dp_for_qfm = data_plane.clone();
        tokio::spawn(async move {
            dp_for_qfm.run_qos_flow_monitoring(interval).await;
        });
    }

    // #1389 part 2: the STAMP Session-Sender, only when the operator enabled N6
    // delay measurement. It needs no TUN data plane.
    if let Some(interval) = opts.n6_delay_probe_interval {
        let dp_for_n6 = data_plane.clone();
        tokio::spawn(async move {
            n6_delay::run_n6_delay_measurement(dp_for_n6, interval).await;
        });
    }

    if opts.n6 != N6::Disabled {
        log::info!("Starting data plane task...");
        let dp_clone = data_plane.clone();
        runtime.spawn_watched("data plane", async move {
            log::info!("Data plane task spawned, calling run()");
            let result = match opts.n6 {
                N6::Fd(fd) => dp_clone.run_on(fd).await,
                _ => dp_clone.run().await,
            };
            log::info!("Data plane task finished");
            result
        });
    }

    // Run PFCP server
    log::info!("Starting PFCP server task...");
    let pfcp_server_clone = pfcp_server.clone();
    runtime.spawn_watched("PFCP server", async move {
        log::info!("PFCP server task spawned");
        let result = pfcp_server_clone.run().await;
        log::info!("PFCP server task finished");
        result
    });

    // Run PFCP session event handler (connects PFCP to data plane)
    log::info!("Starting PFCP session event handler...");
    let dp_for_pfcp = data_plane.clone();
    let shutdown_events = shutdown.clone();
    let mut pfcp_session_rx = pfcp_session_rx;
    runtime.spawn_watched("PFCP session event", async move {
        log::info!("PFCP session event handler started");
        while let Some(event) = pfcp_session_rx.recv().await {
            if shutdown_events.load(Ordering::SeqCst) {
                break;
            }
            #[cfg(any(test, feature = "test-support"))]
            if let Some(d) = dp_for_pfcp.apply_delay_for_test() {
                tokio::time::sleep(d).await;
            }
            crate::handle_pfcp_session_event(&dp_for_pfcp, event).await;
            #[cfg(any(test, feature = "test-support"))]
            if let Some(d) = dp_for_pfcp.mark_delay_for_test() {
                tokio::time::sleep(d).await;
            }
            events_applied.mark_applied();
        }
        log::info!("PFCP session event handler finished");
        Ok::<(), std::io::Error>(())
    });

    // The buffered downlink packets: drop the old ones (#2751), and raise the Downlink
    // Data Reports again that did not reach the CP function (#2749).
    let dp_for_buffers = data_plane.clone();
    let shutdown_buffers = shutdown.clone();
    runtime.spawn_watched("downlink buffer", async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(1));
        let mut next_ageing = std::time::Instant::now();
        while !shutdown_buffers.load(Ordering::SeqCst) {
            interval.tick().await;
            let now = std::time::Instant::now();
            // #3509: the switches have the same settings.
            if now >= next_ageing {
                for switch in dp_for_buffers.switches() {
                    switch.expire(now);
                    next_ageing = now + switch.expire_every();
                }
            }
            dp_for_buffers.expire_buffered_dl(now);
            dp_for_buffers.repeat_lost_downlink_reports(now);
        }
        Ok::<(), std::io::Error>(())
    });

    // Run URR threshold check task (periodic usage report generation)
    log::info!("Starting URR threshold check task...");
    let dp_for_urr = data_plane.clone();
    let pfcp_for_urr = pfcp_server.clone();
    let shutdown_urr = shutdown.clone();
    runtime.spawn_watched("URR check", async move {
        // #772: every second, so a periodic report goes out within 1 s of its period
        // boundary (it was up to 10 s, and the old reset-anchored check added that
        // lateness to every following period). Detection is a read of atomics and one
        // instant per URR; nothing is taken unless a report is due.
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(1));
        loop {
            interval.tick().await;
            if shutdown_urr.load(Ordering::SeqCst) {
                break;
            }
            // #821: detect here, TAKE inside the PFCP server while it holds the session,
            // so a Session Deletion cannot slip between the take and the send.
            for (upf_seid, smf_seid) in dp_for_urr.due_urr_sessions() {
                match pfcp_for_urr.send_due_urr_reports(upf_seid, smf_seid).await {
                    Ok(0) => {}
                    Ok(n) => log::info!("Sent {n} URR reports for SEID={upf_seid:#x}"),
                    // The usage was handed back to its URRs (#780 m2).
                    Err(e) => log::error!("Failed to send URR report: {e}"),
                }
            }
        }
        Ok::<(), std::io::Error>(())
    });

    runtime
        .handles
        .extend([heartbeat_handle, path_mgmt_handle].map(|h| h.abort_handle()));
    runtime
}

/// Send the CP functions what the data plane reports: the events of `queue` until it
/// closes, and the path and tunnel states they are owed (#3242).
pub(crate) async fn run_reports(
    data_plane: &DataPlane,
    mut queue: tokio::sync::mpsc::Receiver<data_plane::UpfReportEvent>,
    pfcp: &PfcpServer,
) {
    loop {
        // Neither side waits for the other to run empty: one of the ready ones is taken.
        let event = tokio::select! {
            event = queue.recv() => match event {
                Some(event) => event,
                None => return,
            },
            event = data_plane.next_owed_report() => event,
        };
        send_report(pfcp, event).await;
    }
}

async fn send_report(pfcp: &PfcpServer, event: data_plane::UpfReportEvent) {
    match event {
        data_plane::UpfReportEvent::DownlinkDataReport {
            upf_seid,
            smf_seid,
            pdr_id,
            flow,
        } => {
            if let Err(e) = pfcp
                .send_downlink_data_report(upf_seid, smf_seid, pdr_id, flow)
                .await
            {
                log::error!("Failed to send Downlink Data Report: {e}");
            }
        }
        data_plane::UpfReportEvent::ErrorIndicationReport {
            upf_seid,
            smf_seid,
            remote_teid,
            peer,
        } => {
            if let Err(e) = pfcp
                .send_error_indication_report(upf_seid, smf_seid, remote_teid, peer)
                .await
            {
                log::error!("Failed to send Error Indication Report: {e}");
            }
        }
        // #80: a quota exhausted on the forwarding path. Reported IMMEDIATELY
        // rather than waiting for the 10-second harvest, because TS 29.244
        // §5.2.2.2.2 has the UP function report when the quota is exhausted --
        // and for online charging the moment a subscriber is cut off is the one
        // moment the CP function needs promptly. The harvest still reports it as
        // a backstop if this event is dropped (the URR's `threshold_exceeded` is
        // also set), so the report cannot be lost, only duplicated -- and a
        // duplicate carries its own UR-SEQN, which is what §8.2.60 exists for.
        // #935: N3 path failure/recovery -> PFCP Node Report (§7.4.5.1).
        // #1389: GTP-U path QoS -> PFCP Node Report with GPQR (§5.24.5.2).
        data_plane::UpfReportEvent::PathQosReport { cp, reports } => {
            if let Err(e) = pfcp.send_gtpu_path_qos_report(&cp, &reports).await {
                log::warn!("GTP-U path QoS report was NOT sent: {e}");
            }
        }
        // #1389 part 2: N6 delay -> PFCP Node Report with N6DR (§5.33.8.3).
        data_plane::UpfReportEvent::N6DelayReport { cp, reports } => {
            if let Err(e) = pfcp.send_n6_delay_report(&cp, &reports).await {
                log::warn!("N6 delay measurement report was NOT sent: {e}");
            }
        }
        // #1389 part 3: per QoS flow QoS monitoring -> PFCP Session Report
        // with SESR (§5.24.4.3).
        data_plane::UpfReportEvent::QosMonitoringReport { upf_seid, reports } => {
            if let Err(e) = pfcp.send_qos_monitoring_report(upf_seid, &reports).await {
                log::warn!("QoS monitoring report was NOT sent: {e}");
            }
        }
        data_plane::UpfReportEvent::PathReport { failure, peers } => {
            if let Err(e) = pfcp.send_node_report(failure, &peers).await {
                log::warn!("User-plane path report for {peers:?} was NOT sent: {e}");
            }
        }
        data_plane::UpfReportEvent::ThresholdReached { upf_seid, smf_seid } => {
            if let Err(e) = pfcp.send_due_urr_reports(upf_seid, smf_seid).await {
                log::error!("Failed to send URR report: {e}");
            }
        }
        data_plane::UpfReportEvent::QuotaExhausted {
            upf_seid,
            smf_seid,
            urr_id,
        } => {
            if let Err(e) = pfcp
                .send_quota_exhausted_report(upf_seid, smf_seid, urr_id)
                .await
            {
                log::error!("Failed to send quota-exhausted Usage Report: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **#3142.** The data plane task that [`start`] spawns is watched: without a
    /// GTP-U socket its `run_on` returns an error, and `task_ended` tells it.
    #[tokio::test]
    async fn an_ended_data_plane_is_told_3142() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let addr = "127.0.0.1:0".parse().unwrap();
        let server = PfcpServer::new(addr, shutdown.clone(), tx).await.unwrap();
        let mut runtime = start(
            Arc::new(server),
            Arc::new(DataPlane::new(shutdown.clone())),
            rx,
            shutdown.clone(),
            RuntimeOptions {
                n6: N6::Fd(-1),
                path_qos_probe_interval: None,
                qos_flow_monitoring: None,
                n6_delay_probe_interval: None,
            },
        );
        let ended = tokio::time::timeout(Duration::from_secs(5), runtime.task_ended())
            .await
            .expect("told at once");
        assert_eq!(ended.task, "data plane");
        assert!(ended.reason.contains("GTP-U socket"), "{ended}");
        shutdown.store(true, Ordering::SeqCst);
        runtime.abort();
    }
}
