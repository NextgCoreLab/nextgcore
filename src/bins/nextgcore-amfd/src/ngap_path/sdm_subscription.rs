//! The SDM subscription of a UE whose registration went on without one (#3398).
//!
//! TS 23.502 §4.2.2.2.2 step 14b has the AMF subscribe after it read the data. When that
//! fails, the AMF "runs the risk to operate on stale subscription data" (TS 29.503
//! §5.2.2.3.2, NOTE), and whether it serves the UE is its operator's policy. This AMF does,
//! and subscribes again with each Registration Accept until the UDM accepts it.

use super::*;

/// How many of them are asked for at once. Each holds one of the [`MAX_OFFLOADED_SBI`]
/// permits, which the other exchanges need while a UDM does not answer.
const MAX_LATE_SUBSCRIPTIONS: usize = MAX_OFFLOADED_SBI / 4;

/// The longest the UDM is waited for: longer than it takes for its answer, as in a
/// registration.
const ANSWER_LIMIT: Duration = Duration::from_secs(5);

/// Those that are asked for, and the SUPIs whose turn has not come.
#[derive(Default)]
pub(super) struct LateSubscriptions {
    running: usize,
    waiting: std::collections::VecDeque<(String, Option<u8>)>,
}

/// The answer of the UDM to a subscription made after the registration.
pub(crate) struct LateSdmSubscription {
    supi: String,
    /// Its id, the UDM that has it, if known, and its token, or none.
    made: Option<(String, Option<(String, u16)>, String)>,
}

#[cfg(test)]
impl LateSdmSubscription {
    pub(super) fn of_test(supi: &str, token: &str) -> Self {
        let udm = ("127.0.0.1".to_string(), 1);
        Self {
            supi: supi.to_string(),
            made: Some(("sub".to_string(), Some(udm), token.to_string())),
        }
    }
}

/// Without the token and the SUPI.
impl std::fmt::Debug for LateSdmSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LateSdmSubscription")
            .field("made", &self.made.is_some())
            .finish_non_exhaustive()
    }
}

impl NgapServer {
    /// Subscribe for the UE if its registration could not, off the NGAP task.
    pub(super) fn subscribe_late(&mut self, amf_ue_ngap_id: u64) {
        let due = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            std::mem::take(&mut s.sdm_subscription_due)
                .then(|| Some((s.amf_ue.supi.clone()?, s.sbi_priority())))
                .flatten()
        });
        if let Some(due) = due.flatten() {
            self.late_subscriptions.waiting.push_back(due);
            self.start_late_subscriptions();
        }
    }

    fn start_late_subscriptions(&mut self) {
        while self.late_subscriptions.running < MAX_LATE_SUBSCRIPTIONS {
            let Some((supi, priority)) = self.late_subscriptions.waiting.pop_front() else {
                return;
            };
            self.late_subscriptions.running += 1;
            self.start_late_subscription(supi, priority);
        }
    }

    fn start_late_subscription(&mut self, supi: String, priority: Option<u8>) {
        let udm = self.pinned_udm();
        self.sbi_offload.spawn(with_priority(priority, async move {
            let udm = udm_or_selected(udm, crate::sbi_path::SbiServiceType::NudmSdm, &supi).await;
            let token = crate::sbi_path::new_callback_token();
            let instance = amf_instance_id();
            let call = crate::sbi_path::call_udm_sdm_subscribe(&udm, &supi, &instance, &token);
            let answer = tokio::time::timeout(ANSWER_LIMIT, call).await;
            let made = match answer.unwrap_or(Err(crate::sbi_path::SbiError::Timeout)) {
                Ok((id, udm)) => Some((id, udm, token)),
                Err(e) => {
                    log::warn!("Nudm_SDM_Subscribe failed again: {e}");
                    None
                }
            };
            Some(crate::sbi_offload::SbiOutcome::LateSdmSubscription(
                LateSdmSubscription { supi, made },
            ))
        }));
    }

    /// The subscription is the UE's if it is still here and has no other one meanwhile;
    /// else it is ended.
    pub(super) fn apply_late_sdm_subscription(&mut self, answer: LateSdmSubscription) {
        let LateSdmSubscription { supi, made } = answer;
        self.late_subscriptions.running = self.late_subscriptions.running.saturating_sub(1);
        self.start_late_subscriptions();
        let records = self.ue_auth_state.find_all_by_supi(&supi);
        let without = records
            .iter()
            .find(|(_, s)| s.amf_ue.uecm_dereg_token.is_some() && s.sdm_subscription_id.is_none())
            .map(|(id, _)| *id);
        match (made, without) {
            (Some((id, udm, token)), Some(ue)) => {
                log::info!("UE {ue}: subscribed to changes of its subscription data");
                self.ue_auth_state.with_mut(ue, |s| {
                    s.sdm_subscription_id = Some(id);
                    s.sdm_subscription_udm = udm;
                    s.amf_ue.sdm_notify_token = Some(token);
                    s.sdm_subscription_due = false;
                });
            }
            (Some((id, udm, _)), None) => self.end_sdm_subscription(&supi, id, udm, None),
            (None, Some(ue)) => {
                self.ue_auth_state
                    .with_mut(ue, |s| s.sdm_subscription_due = true);
            }
            (None, None) => {}
        }
    }
}
