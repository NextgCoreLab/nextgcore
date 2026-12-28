//! The NG interface itself: which messages an association without NG Setup may send, and the
//! messages that this AMF sends to or relays between whole gNBs (TS 38.413 §8.7, §8.8).

use super::*;
use crate::ngap_asn1::ng_removal::{
    build_ng_removal_failure, build_ng_removal_response, decode_ng_removal_request, NgRemovalDecode,
};
use crate::ngap_asn1::{SonTransferTarget, UplinkRanConfigurationTransferDecode};

/// An Overload Start or Stop that could not be sent is tried again after this time.
const OVERLOAD_RETRY: Duration = Duration::from_secs(1);

/// How long after the end of the wait of [`NgapServer::announce_removal`] the message that is
/// being processed may take.
const LAST_MESSAGE_LIMIT: Duration = Duration::from_secs(5);

impl NgapServer {
    /// Whether `data` may be processed: the association has a successful NG Setup, or the
    /// message is one that comes without it (#2678).
    ///
    /// TS 38.413 §8.7.1.1: NG Setup "shall be the first NGAP procedure triggered after the
    /// TNL association has become operational". Anything else before it is a logical error
    /// (§10.4) that is answered and changes nothing. A RAN CONFIGURATION UPDATE goes on: it is
    /// the first message on an additional association of a gNB (TS 38.412 §7), and its handler
    /// judges that.
    pub(super) async fn has_ng_setup_for(
        &mut self,
        association_id: u64,
        data: &[u8],
    ) -> Result<bool> {
        let sessions = self.sessions.read().await;
        let session = sessions.get(&association_id);
        if session.is_some_and(|s| s.gnb.state.ng_setup_success) || data.len() < 3 {
            return Ok(true);
        }
        drop(sessions);
        // Without a procedure code it is a transfer syntax error, whatever the state.
        let Some(code) = self.extract_procedure_code(data) else {
            return Ok(true);
        };
        let without_setup = [
            proc_code::NG_SETUP,
            proc_code::ERROR_INDICATION,
            proc_code::RAN_CONFIGURATION_UPDATE,
        ];
        if without_setup.contains(&code) {
            return Ok(true);
        }
        crate::metrics::observe_ngap(crate::metrics::NgapDirection::Rx, data);
        log::warn!(
            "NGAP procedure {code} from association {association_id}, which has no successful NG \
             Setup: refused (TS 38.413 §8.7.1.1)"
        );
        // §10.4: an error in a response is handled locally.
        if data[0] == 0x00 {
            self.refuse_without_ng_setup(association_id, code, data)
                .await?;
        }
        Ok(false)
    }

    /// §10.4: the procedure's message for the unsuccessful outcome where it has one and what
    /// it must name is known, else an ERROR INDICATION.
    async fn refuse_without_ng_setup(
        &mut self,
        association_id: u64,
        code: u16,
        data: &[u8],
    ) -> Result<()> {
        use crate::ngap_types::{Cause, CauseProtocol};
        let cause = Cause::Protocol(CauseProtocol::MessageNotCompatibleWithReceiverState);
        let amf_ue_ngap_id = crate::ngap_asn1::extract_amf_ue_ngap_id(data);
        let ran_ue_ngap_id = crate::ngap_asn1::extract_ran_ue_ngap_id(data);
        let failure = match (code, amf_ue_ngap_id, ran_ue_ngap_id) {
            (proc_code::HANDOVER_PREPARATION, Some(amf_ue_ngap_id), Some(ran_ue_ngap_id)) => {
                crate::ngap_asn1::build_handover_preparation_failure_asn1(
                    &crate::ngap_types::HandoverPreparationFailure {
                        amf_ue_ngap_id,
                        ran_ue_ngap_id,
                        cause,
                        failure_container: None,
                        criticality_diagnostics: None,
                    },
                )
            }
            (proc_code::PATH_SWITCH_REQUEST, ..) => {
                use crate::ngap_asn1::PathSwitchRequestDecode::Proceed;
                match crate::ngap_asn1::decode_path_switch_request_asn1(data) {
                    Proceed { request, .. } => {
                        let sessions: Vec<u8> = request
                            .pdu_session_list
                            .iter()
                            .map(|s| s.pdu_session_id)
                            .collect();
                        path_switch_failure(
                            request.source_amf_ue_ngap_id,
                            request.ran_ue_ngap_id,
                            &sessions,
                            cause,
                            &[],
                        )
                    }
                    _ => None,
                }
            }
            (proc_code::NG_REMOVAL, ..) => {
                build_ng_removal_failure(CauseProtocol::MessageNotCompatibleWithReceiverState, &[])
            }
            _ => None,
        };
        if let Some(failure) = failure {
            return self.send_to_association(association_id, &failure).await;
        }
        self.send_error_indication(
            association_id,
            amf_ue_ngap_id,
            ran_ue_ngap_id,
            ngap_gen::Cause::Protocol(ngap_gen::CauseProtocol(
                ngap_gen::CauseProtocol::MESSAGE_NOT_COMPATIBLE_WITH_RECEIVER_STATE,
            )),
        )
        .await
    }

    /// NG REMOVAL REQUEST (#2691, TS 38.413 §8.7.9): the gNB ends the NG interface, and shuts
    /// the association down after the answer. Its UEs are released as by an NG Reset, and
    /// the association is then as one without NG Setup: the gNB gets no page and no handover,
    /// has to set up again before anything else, and is shut down when it does nothing.
    pub(super) async fn handle_ng_removal_request(
        &mut self,
        association_id: u64,
        data: &[u8],
    ) -> Result<()> {
        use crate::ngap_types::CauseProtocol;
        let judged = match decode_ng_removal_request(data) {
            NgRemovalDecode::Undecodable => {
                return self
                    .report_transfer_syntax_error(association_id, "NG Removal Request")
                    .await
            }
            NgRemovalDecode::Reject(ies) => Err((CauseProtocol::AbstractSyntaxErrorReject, ies)),
            NgRemovalDecode::Proceed { node, notify } => {
                let sessions = self.sessions.read().await;
                let session = sessions.get(&association_id);
                let is_sender = session
                    .zip(node.as_ref())
                    .is_some_and(|(session, node)| session_is_ran_node(session, node));
                if is_sender {
                    Ok(notify)
                } else {
                    // §10.4: a gNB cannot remove the interface of another one.
                    Err((CauseProtocol::SemanticError, notify))
                }
            }
        };
        let answer = match judged {
            Err((cause, ies)) => {
                log::warn!(
                    "NG Removal Request from association {association_id} refused: {cause:?}, \
                     IEs {ies:?}"
                );
                build_ng_removal_failure(cause, &ies)
            }
            Ok(notify) => {
                self.reset_ue_associations_of(association_id, "NG Removal (TS 38.413 §8.7.9)")
                    .await;
                self.forget_ng_setup(association_id).await;
                log::info!("NG interface of association {association_id} removed by the gNB");
                let ctx = crate::context::amf_self();
                let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
                build_ng_removal_response(ctx.amf_name.as_deref().unwrap_or("AMF"), &notify)
            }
        };
        match answer {
            Some(answer) => self.send_to_association(association_id, &answer).await,
            None => Ok(()),
        }
    }

    /// Erase what NG Setup and later messages configured for `association_id`. The time for a
    /// new NG Setup starts now.
    async fn forget_ng_setup(&mut self, association_id: u64) {
        let now = self.now();
        forget_association_rat(association_id);
        if let Some(session) = self.sessions.write().await.get_mut(&association_id) {
            let sctp_info = session.sctp_info.clone();
            *session = GnbSession::new(session.id, association_id, session.addr);
            session.fsm.init();
            session.sctp_info = sctp_info;
            session.started = now;
        }
        // It has none of its MBS sessions any more.
        self.mbs_started_nodes.push(association_id);
    }

    /// The associations of the gNBs that are set up, in order.
    async fn set_up_associations(&self) -> Vec<u64> {
        let sessions = self.sessions.read().await;
        let mut set_up: Vec<u64> = sessions
            .values()
            .filter(|s| s.gnb.state.ng_setup_success)
            .map(|s| s.association_id)
            .collect();
        set_up.sort_unstable();
        set_up
    }

    /// Keep what each gNB was told about overload in step with the NAS congestion posture
    /// (TS 38.413 §8.7.7, §8.7.8).
    pub(super) async fn sync_ngap_overload(&mut self) {
        let registered = crate::context::amf_self()
            .read()
            .map(|ctx| ctx.amf_ue_count())
            .unwrap_or(0);
        self.tell_overload(crate::congestion::is_active(registered))
            .await;
    }

    /// Send OVERLOAD START, or STOP, to every gNB that is set up and was told otherwise
    /// (#2680). One that cannot be told now does not keep the others from it, and is tried
    /// again.
    pub(super) async fn tell_overload(&mut self, overloaded: bool) {
        let now = self.now();
        let mut untold: Vec<u64> = self
            .sessions
            .read()
            .await
            .values()
            .filter(|s| {
                s.gnb.state.ng_setup_success
                    && s.told_overload != overloaded
                    && s.overload_retry.is_none_or(|at| now >= at)
            })
            .map(|s| s.association_id)
            .collect();
        if untold.is_empty() {
            return;
        }
        untold.sort_unstable();
        let (what, pdu) = if overloaded {
            let reduce = crate::congestion::ngap_reduce_percent();
            ("Start", crate::ngap_asn1::build_overload_start_asn1(reduce))
        } else {
            ("Stop", crate::ngap_asn1::build_overload_stop_asn1())
        };
        let mut told = 0usize;
        for association_id in &untold {
            let sent = match &pdu {
                Some(pdu) => self.send_to_association(*association_id, pdu).await,
                None => Err(anyhow::anyhow!("not encoded")),
            };
            if let Err(e) = &sent {
                log::warn!("Overload {what} not sent to association {association_id}: {e}");
            }
            if let Some(session) = self.sessions.write().await.get_mut(association_id) {
                if sent.is_ok() {
                    session.told_overload = overloaded;
                    session.overload_retry = None;
                    told += 1;
                } else {
                    session.overload_retry = Some(now + OVERLOAD_RETRY);
                }
            }
        }
        log::info!(
            "NGAP Overload {what} sent to {told} of {} gNB(s)",
            untold.len()
        );
    }

    /// Send AMF STATUS INDICATION with every GUAMI of this AMF to the gNBs that are set up
    /// (#2685, TS 38.413 §8.7.6, TS 23.501 §5.21.2.2.1), then go on with what they send until
    /// `wait` is over. Nothing a gNB does, or fails to do, takes longer than that, but for the
    /// message in hand at the end ([`Self::serve_until`]).
    pub(super) async fn announce_removal(&mut self, backup_amf_name: Option<&str>, wait: Duration) {
        let gnbs = self.set_up_associations().await;
        let guamis = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.served_guami[..ctx.num_of_served_guami.min(ctx.served_guami.len())].to_vec()
        };
        if gnbs.is_empty() || guamis.is_empty() {
            return;
        }
        let Some(pdu) = crate::ngap_asn1::build_amf_status_indication(&guamis, backup_amf_name)
        else {
            return;
        };
        let until = Instant::now() + wait;
        let tell = async {
            let mut told = 0usize;
            for association_id in &gnbs {
                match self.send_to_association(*association_id, &pdu).await {
                    Ok(()) => told += 1,
                    Err(e) => log::warn!(
                        "AMF Status Indication not sent to association {association_id}: {e}"
                    ),
                }
            }
            log::info!(
                "AMF Status Indication with {} GUAMI(s) sent to {told} of {} gNB(s)",
                guamis.len(),
                gnbs.len()
            );
        };
        let _over = tokio::time::timeout(wait, tell).await;
        self.serve_until(until, LAST_MESSAGE_LIMIT).await;
    }

    /// Process what the gNBs send until `until`. A handler may have the UE context out of the
    /// store while it waits, so the message in hand at that time is finished and only no new
    /// one is taken. One that takes `limit` longer is given up, and then no stored context is
    /// deleted any more: the one that is missing may be that of its UE.
    pub(super) async fn serve_until(&mut self, until: Instant, limit: Duration) {
        let serve = async {
            while Instant::now() < until {
                for supi in self.persist_ue_contexts(false).lost {
                    self.forget_moved_ue(&supi).await;
                }
                while Instant::now() < until {
                    let Ok(event) = self.server_event_rx.try_recv() else {
                        break;
                    };
                    if let Err(e) = self.handle_server_event(event).await {
                        log::warn!("NGAP message during the stop: {e}");
                    }
                }
                let left = until.saturating_duration_since(Instant::now());
                if let Err(e) = self.receive_within(left.min(SCTP_RECV_TIMEOUT)).await {
                    log::warn!("NGAP receive during the stop: {e}");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        let left = until.saturating_duration_since(Instant::now());
        if tokio::time::timeout(left + limit, serve).await.is_err() {
            self.message_given_up = true;
            log::warn!(
                "The last NGAP message was not processed within {limit:?} after the wait; no \
                 stored UE context is deleted any more"
            );
        }
    }

    /// UPLINK RAN CONFIGURATION TRANSFER (#2686, TS 38.413 §8.8.1.2): the SON Configuration
    /// Transfer goes to the RAN node that it names, as it came.
    pub(super) async fn handle_uplink_ran_configuration_transfer(
        &mut self,
        association_id: u64,
        data: &[u8],
    ) -> Result<()> {
        use UplinkRanConfigurationTransferDecode::{Proceed, Reject, Undecodable};
        let (son_transfer, other) =
            match crate::ngap_asn1::decode_uplink_ran_configuration_transfer(data) {
                Proceed {
                    son_transfer,
                    other,
                    error_indication,
                } => {
                    if let Some(report) = error_indication {
                        self.send_criticality_error_indication(association_id, &report)
                            .await?;
                    }
                    (son_transfer, other)
                }
                Reject(report) => {
                    return self
                        .send_criticality_error_indication(association_id, &report)
                        .await
                }
                Undecodable => {
                    return self
                        .report_transfer_syntax_error(
                            association_id,
                            "Uplink RAN Configuration Transfer",
                        )
                        .await
                }
            };
        if other {
            log::info!(
                "Uplink RAN Configuration Transfer from association {association_id}: its EN-DC \
                 or inter-system SON Configuration Transfer is for a node in EPS and not relayed"
            );
        }
        let Some(son_transfer) = son_transfer else {
            log::info!(
                "Uplink RAN Configuration Transfer from association {association_id} has no SON \
                 Configuration Transfer: nothing to relay"
            );
            return Ok(());
        };
        let target = crate::ngap_asn1::son_transfer_target(&son_transfer);
        let to = match &target {
            Some(target) => self.association_of_son_target(target).await,
            None => None,
        };
        let Some(to) = to else {
            crate::metrics::global().inc(crate::metrics::GlobalMetric::SonTransferNoTarget);
            log::warn!(
                "SON Configuration Transfer from association {association_id} not relayed: its \
                 target {target:?} is not a RAN node that is set up here"
            );
            return Ok(());
        };
        let Some(pdu) = crate::ngap_asn1::build_downlink_ran_configuration_transfer(&son_transfer)
        else {
            log::warn!(
                "SON Configuration Transfer of {} bytes from association {association_id} is too \
                 long to relay",
                son_transfer.len()
            );
            return Ok(());
        };
        // The sender is not to blame for a target that cannot be reached.
        match self.send_to_association(to, &pdu).await {
            Ok(()) => log::info!(
                "SON Configuration Transfer relayed from association {association_id} to {to}"
            ),
            Err(e) => log::warn!("SON Configuration Transfer not relayed to {to}: {e}"),
        }
        Ok(())
    }

    /// The association of the RAN node a SON Configuration Transfer is for.
    pub(super) async fn association_of_son_target(
        &self,
        target: &SonTransferTarget,
    ) -> Option<u64> {
        let sessions = self.sessions.read().await;
        let mut found: Vec<u64> = sessions
            .values()
            .filter(|s| match target {
                SonTransferTarget::Node(id) => session_is_ran_node(s, id),
                SonTransferTarget::NrCell { plmn, nci } => {
                    s.gnb.state.ng_setup_success
                        && s.gnb.gnb_id_presence
                        && s.gnb.ng_enb_id.is_none()
                        && s.gnb.plmn_id == PlmnId::from_ran_octets(*plmn)
                        && crate::nwdaf_mobility::gnb_id_of_nci(*nci, s.gnb.gnb_id_len)
                            == Some(s.gnb.gnb_id)
                }
            })
            .map(|s| s.association_id)
            .collect();
        found.sort_unstable();
        found.first().copied()
    }
}
