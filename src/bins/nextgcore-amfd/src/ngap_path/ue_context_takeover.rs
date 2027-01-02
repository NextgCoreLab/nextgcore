//! #686 PR 2: an AMF of the AMF Set takes over a UE whose AMF failed.
//!
//! TS 23.501 §5.21.2.3 (AMF auto-recovery, with a UDSF):
//! - the 5G-AN selects "a different AMF from the same AMF set" for a UE whose AMF is
//!   marked failed, and "for deployments with UDSF, any AMF from the same AMF set can be
//!   selected";
//! - "the newly selected AMF retrieves the UE context from the UDSF using SUPI, 5G-GUTI
//!   or AMF UE NGAP ID and it processes the UE message accordingly and updates the
//!   5G-GUTI towards the UE, if necessary";
//! - "When there is a transaction with the UE, the new AMF updates the peer NFs ... with
//!   the new AMF information".
//!
//! TS 23.502 §4.2.2.2.2 step 4 says the same for a Registration ("the new AMF retrieves
//! the stored UE's SUPI and UE context directly from the UDSF").
//!
//! TS 23.527 was not available when this was written (archive downloads are denied in
//! this environment). Its restoration clauses are still to be checked.
//!
//! Here:
//! - **Lookup.** An initial SERVICE REQUEST, or an integrity-protected REGISTRATION
//!   REQUEST, that names a 5G-S-TMSI / 5G-GUTI of this AMF Set which no UE here holds is
//!   looked up in the storage entity, off the NGAP task.
//! - **Verify.** The message is verified with a copy of the stored 5G NAS security context
//!   (TS 33.501 §6.9.3). A UE whose message is not verified has no context here: the record
//!   stays as it is, and the message is processed as one with an unknown 5G-S-TMSI.
//! - **Claim.** A record another AMF instance wrote is claimed by compare-and-set on the
//!   record that was read (Annex C item 3), restored as a registered CM-IDLE UE, and the
//!   Initial UE Message is processed again.
//! - **Registration.** A UE that registers here has its record here from then on, whichever AMF
//!   wrote the one before (`claim_stored_context`).
//! - **Peer updates.** Once the message is verified, this AMF:
//!   - registers with the UDM as the serving AMF (Nudm_UECM_Registration, TS 29.503
//!     §5.3.2.2.2), under its own nfInstanceId and a new `deregCallbackUri`;
//!   - tells each SMF it serves the SM context: `servingNfId`, `smContextStatusUri`,
//!     `guami` and `servingNetwork` (TS 29.502 Table 6.1.6.2.2-1);
//!   - gives the UE a 5G-GUTI of its own GUAMI: in the Registration Accept, or after
//!     the Service Accept with a UE Configuration Update (TS 24.501 §5.4.4). The backup
//!     AMF "shall not use old GUAMI to allocate 5G-GUTI".
//!
//!   - (#1210) subscribes to the UE's SDM data under its own `callbackReference`
//!     (Nudm_SDM_Subscribe, TS 23.502 §4.2.2.2.2 step 14c), since an
//!     `SdmSubsModification` cannot change it (TS 29.503 §6.1.6.2.31), and then removes
//!     the old AMF's subscription, which the failed AMF cannot do (§5.2.2.4.2). With
//!     `implicitUnsubscribe` the UDM may already have dropped it, so a 404 is fine.
//!   - (#1210) points the PCF's AM and UE policy associations at itself:
//!     `notificationUri` and `guami` (TS 29.507 §4.2.3.1), and `notificationUri`,
//!     `guami` and `servingNfId` (TS 29.525 §4.2.3.1). Both clauses let "an AMF \[that\]
//!     knows by implementation specific means that the UE context has been transferred
//!     to an AMF with another GUAMI within the AMF set" update them, and §5.21.2.3 has
//!     "the new AMF update[] the peer NFs ... with the new AMF information".

use super::ue_context_store::{is_from_ue_of, off_thread, STmsi, StoredUeContext};
use super::*;
use nextgcore_sbi::log_redact::log_ue;

/// The most Initial UE Messages that wait for the lookup of one 5G-S-TMSI (#3164).
pub(super) const MAX_HELD_MESSAGES: usize = 8;

/// The most lookups at a time (#3164).
const MAX_LOOKUPS: usize = 1024;

/// An Initial UE Message that waits for the lookup of its 5G-S-TMSI.
#[derive(Clone)]
pub(super) struct HeldMessage {
    association_id: u64,
    message: Vec<u8>,
    nas: Vec<u8>,
}

/// What a takeover lookup found, applied on the NGAP task.
#[derive(Debug)]
pub(crate) struct TakeoverAnswer {
    /// The identity looked up: every Initial UE Message held for it is processed again
    /// once the lookup is applied (`NgapServer::pending_takeovers`).
    pub(crate) s_tmsi: STmsi,
    pub(crate) record: Option<Box<StoredUeContext>>,
    /// How many of the held messages the lookup verified. More can have come since.
    pub(crate) checked: usize,
}

/// Subscription data of a UE that another AMF handed over, read at the UDM.
#[derive(Debug)]
pub(crate) struct ArrivedSubscription {
    ue: u64,
    supi: String,
    data: ArrivedData,
}

#[derive(Debug)]
enum ArrivedData {
    AccessAndMobility(serde_json::Value),
    SmfSelection(Box<serde_json::Value>),
}

/// The UDM's answer to a takeover's UECM registration.
#[derive(Debug)]
pub(crate) struct TakeoverUecmAnswer {
    pub(crate) supi: String,
    /// The `deregCallbackUri` token registered, kept only if the UDM accepted it (#753).
    pub(crate) token: String,
    /// The GUAMI registered, kept with the token.
    pub(crate) guami: crate::context::UecmGuami,
    pub(crate) accepted: bool,
    /// #1210: the SDM subscription this AMF made after the registration, if the UDM
    /// accepted it. #1748: with the token its `callbackReference` ends in, the UE's
    /// from now on (a context from before #1518 is moved to a tokened URI this way).
    pub(crate) sdm_subscription: Option<SdmResubscription>,
    /// The UDM, when the UE came without its subscription data.
    pub(crate) read_subscription_at: Option<Producer>,
}

/// #1748: the SDM subscription a takeover or restore made, as the UDM accepted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SdmResubscription {
    pub(crate) id: String,
    pub(crate) notify_token: String,
    /// #2370 review R2 M2: the UDM (host, port) that holds it, if known.
    pub(crate) udm: Option<(String, u16)>,
}

/// Which of a UE's policy associations a re-issued `notificationUri` is for (#1642).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyKind {
    /// Npcf_AMPolicyControl.
    Am,
    /// Npcf_UEPolicyControl.
    Ue,
}

/// #1642: the PCF accepted the tokened `notificationUri` a takeover or restore
/// re-issued for a policy association that had none (made before #1518, or carried
/// over without one). The token is the association's from now on.
#[derive(Debug)]
pub(crate) struct PolicyTokenAnswer {
    pub(crate) supi: String,
    pub(crate) kind: PolicyKind,
    pub(crate) pol_asso_id: String,
    pub(crate) token: String,
}

/// #1642: the SMF accepted the tokened `smContextStatusUri` a takeover or restore
/// re-issued for a session that had none. `key` is the UE's key the token was
/// derived with; the nonce is recorded only while the UE still holds that key.
#[derive(Debug, Clone)]
pub(crate) struct StatusTokenAnswer {
    pub(crate) supi: String,
    pub(crate) psi: u8,
    pub(crate) sm_ref: String,
    pub(crate) key: String,
    pub(crate) nonce: String,
}

/// Whether another AMF instance's record holds a UE this AMF was told to deregister
/// locally (#1185 review M1).
#[derive(Debug)]
pub(crate) struct DeregOwnerAnswer {
    pub(crate) amf_ue_ngap_id: u64,
    /// The record names another AMF instance: the UE was taken over.
    pub(crate) moved: bool,
    /// What runs when it was not.
    pub(crate) then: AfterOwnerCheck,
}

/// The deregistration an owner check stands before (#1185 review M1, m1). Both release
/// the UE's PDU sessions and policy associations, which a taken-over UE's are not this
/// AMF's to release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AfterOwnerCheck {
    /// The local deregistration a Nudm_UECM_DeregistrationNotification asks for (#602).
    LocalDeregistration,
    /// The implicit deregistration timer expired (TS 24.501 §5.3.7).
    ImplicitDeregistration,
}

/// Which message a taken-over UE came back with: it decides how its new 5G-GUTI goes out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TakeoverVia {
    /// The Registration Accept carries the new 5G-GUTI.
    Registration,
    /// A UE Configuration Update after the Service Accept carries it.
    Service,
}

impl NgapServer {
    /// The 5G-S-TMSI to look for in the store, when `nas` (an initial NAS message) names
    /// one of this AMF Set that no UE here holds.
    ///
    /// `None` in all of these cases:
    /// - the storage is off;
    /// - the message is neither a SERVICE REQUEST nor an integrity-protected
    ///   REGISTRATION REQUEST identified by a 5G-GUTI;
    /// - the identity belongs to another AMF Set;
    /// - a UE here already holds it.
    pub(super) fn takeover_candidate(&self, nas: &[u8]) -> Option<STmsi> {
        self.ue_context_store.as_ref()?;
        let served = self.served_guamis();
        let s_tmsi = match initial_service_request_plain(nas) {
            Some(plain) => service_request_s_tmsi(&plain)?,
            None => {
                let cleartext = initial_protected_registration_request(nas)?;
                let guti = parse_registration_request_pdu(cleartext)
                    .filter(|r| r.identity_type == mobile_identity_type::GUTI)
                    .and_then(|r| r.guti)?;
                let same_region = served.is_empty()
                    || served.iter().any(|(plmn, region, set, _)| {
                        *plmn == guti.plmn_id
                            && *region == guti.amf_region_id
                            && *set == guti.amf_set_id
                    });
                if !same_region {
                    return None;
                }
                (guti.amf_set_id, guti.amf_pointer, guti.tmsi)
            }
        };
        let (set, pointer, tmsi) = s_tmsi;
        if !served.is_empty() && !served.iter().any(|(_, _, s, _)| *s == set) {
            return None;
        }
        // #1185 review m3: looked up by 5G-GUTI under each served GUAMI of the set, not by
        // copying every UE context.
        let held = if served.is_empty() {
            self.ue_auth_state
                .count_matching(|st| st.is_registered_with(s_tmsi))
                > 0
        } else {
            served
                .iter()
                .filter(|(_, _, s, _)| *s == set)
                .any(|(plmn, region, _, _)| {
                    let guti = crate::context::Guti5gs {
                        plmn_id: plmn.clone(),
                        amf_region_id: *region,
                        amf_set_id: set,
                        amf_pointer: pointer,
                        tmsi,
                    };
                    self.ue_auth_state
                        .find_by_guti(&guti)
                        .is_some_and(|(_, st)| st.registered)
                })
        };
        (!held).then_some(s_tmsi)
    }

    /// Look `s_tmsi` up in the store and claim the record that verifies `nas`, the NAS message
    /// of `initial_ue_message`, off the NGAP task. The outcome re-processes
    /// `initial_ue_message`, with or without a context.
    ///
    /// `false`: too many messages wait already (#3164), and the caller processes this one
    /// as if no context was stored. So the UE gets an answer in any case.
    pub(super) fn start_takeover(
        &mut self,
        association_id: u64,
        initial_ue_message: Vec<u8>,
        nas: &[u8],
        s_tmsi: STmsi,
    ) -> bool {
        // #1185 review m2: a second Initial UE Message for an identity being looked up
        // (a retransmission, a second RRC attempt) waits for the same lookup, rather than
        // finding the record already claimed and being rejected.
        let lookups = self.pending_takeovers.len();
        let waiting = self.pending_takeovers.get_mut(&s_tmsi);
        let has_room = match &waiting {
            Some(waiting) => waiting.len() < MAX_HELD_MESSAGES,
            None => lookups < MAX_LOOKUPS,
        };
        if !has_room {
            if crate::metrics::count_takeover_not_held() == 0 {
                log::warn!(
                    "Too many Initial UE Messages wait for the UE context store; further ones \
                     are processed without it (logged once, counted in \
                     amf_takeover_messages_not_held_total)"
                );
            }
            return false;
        }
        let held = HeldMessage {
            association_id,
            message: initial_ue_message,
            nas: nas.to_vec(),
        };
        if let Some(waiting) = waiting {
            waiting.push(held);
            return true;
        }
        log::info!(
            "Initial UE Message names 5G-S-TMSI {:#05x}/{:#04x}/{:#010x} of this AMF Set, held \
             by no UE here: looking for its stored context (TS 23.501 §5.21.2.3)",
            s_tmsi.0,
            s_tmsi.1,
            s_tmsi.2
        );
        self.look_up_stored_context(s_tmsi, vec![held])
    }

    /// Look for the stored context that one of the messages `held` for `s_tmsi` is verified with.
    /// `false`: there is no store.
    fn look_up_stored_context(&mut self, s_tmsi: STmsi, held: Vec<HeldMessage>) -> bool {
        let Some(store) = self.ue_context_store.as_ref() else {
            return false;
        };
        let backend = Arc::clone(&store.backend);
        let instance = self.amf_instance();
        let messages: Vec<Vec<u8>> = held.iter().map(|m| m.nas.clone()).collect();
        let checked = messages.len();
        self.pending_takeovers.insert(s_tmsi, held);
        self.sbi_offload.spawn(async move {
            let look_up = move || {
                backend.take_over(s_tmsi, &instance, &|rec| {
                    messages.iter().any(|nas| is_from_ue_of(rec, nas))
                })
            };
            let record = match off_thread(look_up).await {
                Ok(record) => record.map(Box::new),
                Err(e) => {
                    log::warn!("Stored UE context lookup failed: {e}");
                    None
                }
            };
            Some(crate::sbi_offload::SbiOutcome::Takeover(TakeoverAnswer {
                s_tmsi,
                record,
                checked,
            }))
        });
        true
    }

    /// Restore the claimed context, if any, as a registered CM-IDLE UE owed the takeover's
    /// peer updates, then process the Initial UE Messages as if they had just arrived. The ones
    /// that the context does not verify go first: for them there is none.
    pub(super) async fn apply_takeover(&mut self, answer: TakeoverAnswer) -> Result<()> {
        let mut waiting = self
            .pending_takeovers
            .remove(&answer.s_tmsi)
            .unwrap_or_default();
        let later = waiting.split_off(answer.checked.min(waiting.len()));
        let (verified, others): (Vec<_>, Vec<_>) = waiting.into_iter().partition(|m| {
            let rec = answer.record.as_deref();
            rec.is_some_and(|rec| is_from_ue_of(rec, &m.nas))
        });
        self.process_held(others).await;
        if answer.record.is_none() && !later.is_empty() {
            // The UE's own message can be among them.
            self.look_up_stored_context(answer.s_tmsi, later);
            return Ok(());
        }
        if let Some(rec) = answer.record {
            let held = self
                .ue_auth_state
                .find_by_supi(&rec.supi)
                .is_some_and(|(_, s)| s.registered);
            if held {
                log::info!(
                    "UE {} registered here while its context was being fetched; the stored one \
                     is not used",
                    log_ue(&rec.supi)
                );
            } else if let Some(id) = self.install_restored(&rec) {
                self.ue_auth_state.with_mut(id, |s| {
                    // The UE is in 5GMM-IDLE here whatever it was at its old AMF: this
                    // Initial UE Message opens its N1 connection.
                    s.cm_idle = true;
                    s.taken_over = true;
                });
                self.start_reachability_supervision(id).await;
                log::info!(
                    "UE context of {} taken over from AMF instance it was stored by, as UE {id} \
                     ({} PDU session(s))",
                    log_ue(&rec.supi),
                    rec.sessions.len()
                );
            }
        } else {
            log::info!("No stored context claimed for the Initial UE Message; processed as is");
        }
        self.process_held(verified).await;
        self.process_held(later).await;
        Ok(())
    }

    /// Each held message is processed; one that fails does not drop the others.
    async fn process_held(&mut self, held: Vec<HeldMessage>) {
        for held in held {
            if let Err(e) = self
                .handle_initial_ue_message_with(held.association_id, &held.message, false)
                .await
            {
                log::warn!("A held Initial UE Message was not processed: {e}");
            }
        }
    }

    /// The takeover's peer updates for UE `amf_ue_ngap_id`, once its message verified
    /// under the taken-over context, or under a context this AMF restored after its own
    /// restart (#1329: same updates, no GUTI reallocation). They are owed once; a no-op
    /// for any other UE.
    /// Called on the NGAP task before the procedure's own SMF exchanges are queued, so
    /// each SMF learns of the new AMF first.
    pub(super) fn complete_takeover(&mut self, amf_ue_ngap_id: u64, via: TakeoverVia) {
        let our = self.served_guamis().first().cloned();
        let Some(state) = self
            .ue_auth_state
            .with_mut(amf_ue_ngap_id, |s| {
                let taken_over = std::mem::take(&mut s.taken_over);
                let peers_stale = std::mem::take(&mut s.peers_stale);
                if !taken_over && !peers_stale {
                    return None;
                }
                // #1329: a restart restore keeps its GUAMI, so its 5G-GUTI stays; only
                // the peers' callback addresses moved.
                if !taken_over {
                    return Some((false, s.clone()));
                }
                let (plmn, region, set, pointer) = our.clone().unwrap_or((
                    s.amf_ue.nr_tai.plmn_id.clone(),
                    s.amf_ue.current_guti.amf_region_id,
                    s.amf_ue.current_guti.amf_set_id,
                    s.amf_ue.current_guti.amf_pointer,
                ));
                match via {
                    TakeoverVia::Registration => {
                        // The Accept carries `next_guti`; the UE takes it at Complete.
                        s.amf_ue.next_guti = s.amf_ue.current_guti.clone();
                        s.amf_ue.generate_new_guti();
                        s.amf_ue.next_guti.plmn_id = plmn;
                        s.amf_ue.next_guti.amf_region_id = region;
                        s.amf_ue.next_guti.amf_set_id = set;
                        s.amf_ue.next_guti.amf_pointer = pointer;
                    }
                    TakeoverVia::Service => s.guti_reallocation_owed = true,
                }
                Some((true, s.clone()))
            })
            .flatten()
        else {
            return;
        };
        let (taken_over, state) = state;
        let Some(supi) = state.amf_ue.supi.clone() else {
            return;
        };
        if taken_over {
            self.bring_sms_here(amf_ue_ngap_id, matches!(via, TakeoverVia::Registration));
        }
        let instance = self.amf_instance();
        let (plmn, region, set, pointer) = our.unwrap_or((
            state.amf_ue.nr_tai.plmn_id.clone(),
            state.amf_ue.current_guti.amf_region_id,
            state.amf_ue.current_guti.amf_set_id,
            state.amf_ue.current_guti.amf_pointer,
        ));
        let amf_id_hex = crate::sbi_path::amf_id_hex(&crate::context::AmfId {
            region,
            set,
            pointer,
        });
        let (guami_mcc, guami_mnc) = plmn_mcc_mnc_strings(&plmn);
        if taken_over {
            log::info!(
                "UE {amf_ue_ngap_id} taken over: registering with the UDM and telling \
                 its SMFs this AMF serves it"
            );
        } else {
            log::info!(
                "UE {amf_ue_ngap_id} restored after this AMF's restart: giving the UDM \
                 and the PCF this process's callback addresses (its SMFs had them at restore)"
            );
        }

        // The UDM: this AMF is the serving AMF now (TS 29.503 §5.3.2.2.2).
        let udm = self.pinned_udm();
        let token = crate::sbi_path::new_dereg_callback_token();
        let (uecm_supi, uecm_instance, uecm_mcc, uecm_mnc, uecm_amf_id) = (
            supi.clone(),
            instance.clone(),
            guami_mcc.clone(),
            guami_mnc.clone(),
            amf_id_hex.clone(),
        );
        let old_sdm_subscription = state
            .sdm_subscription_id
            .clone()
            .map(|id| (id, state.sdm_subscription_udm.clone()));
        // A UE that another AMF handed over comes without its subscription data.
        let lacks_subscription = state.from_amf == super::peer_handover::FromAmf::Arrived
            && state.amf_ue.am_data.is_none();
        let purge = self.await_udm_purge(&supi);
        let pei = state.amf_ue.pei.clone();
        let access = crate::sbi_path::ServedAccess::of(&state.amf_ue);
        let places = Arc::clone(&self.udm_purge_permits);
        self.sbi_offload.spawn(async move {
            if let Some(purge) = purge {
                super::udm_purge_ended(purge).await;
            }
            let udm =
                udm_or_selected(udm, crate::sbi_path::SbiServiceType::NudmUecm, &uecm_supi).await;
            let result = crate::sbi_path::retry_peer_update("UECM registration", || {
                crate::sbi_path::call_udm_uecm_registration(
                    &udm,
                    &uecm_supi,
                    &uecm_instance,
                    &token,
                    &uecm_mcc,
                    &uecm_mnc,
                    &uecm_amf_id,
                    None,
                    pei.as_deref(),
                    access,
                )
            })
            .await;
            if let Err(e) = &result {
                log::warn!("UE {amf_ue_ngap_id}: takeover UECM registration failed: {e}");
            }
            // #1210: the SDM subscription, after the registration: with
            // `implicitUnsubscribe` the UDM ends the old AMF's when this AMF registers.
            let service = crate::sbi_path::SbiServiceType::NudmSdm;
            let sdm = crate::sbi_path::same_udm(&udm, service, &uecm_supi);
            let sdm_subscription = if result.is_ok() {
                takeover_sdm_resubscribe(
                    &sdm,
                    &uecm_supi,
                    &uecm_instance,
                    old_sdm_subscription,
                    places,
                )
                .await
            } else {
                None
            };
            Some(crate::sbi_offload::SbiOutcome::TakeoverUecm(
                TakeoverUecmAnswer {
                    supi: uecm_supi,
                    token,
                    guami: crate::context::UecmGuami {
                        mcc: uecm_mcc,
                        mnc: uecm_mnc,
                        amf_id: uecm_amf_id,
                    },
                    accepted: result.is_ok(),
                    sdm_subscription,
                    read_subscription_at: lacks_subscription.then_some(sdm),
                },
            ))
        });

        // Each SMF: the new serving AMF, keyed on the session so it precedes the
        // procedure's own exchanges for it. #1329 review M1: a restart restore told
        // its SMFs at restore time (`point_smfs_at_self`), so only a takeover here.
        if taken_over {
            self.spawn_smf_serving_updates(amf_ue_ngap_id, &state, ServingSince::Takeover);
        }

        // #1210: the PCF's policy associations now notify this AMF.
        let guami = serde_json::json!({
            "plmnId": { "mcc": guami_mcc, "mnc": guami_mnc },
            "amfId": amf_id_hex,
        });
        // Each association is at the PCF that made it, if that is known.
        let pcf = self.pcf_for_takeover();
        let ue_pcf = pcf
            .clone()
            .or_else(|| state.amf_ue.ue_policy_association.pcf.clone());
        let pcf = pcf.or_else(|| state.amf_ue.policy_association.pcf.clone());
        // #1518: the association's token, restored with it. #1642: an association
        // without one (made before #1518, or carried over without it) is re-issued a
        // tokened URI here, and the token is its own only once the PCF accepted it:
        // until then the PCF may still notify the URI it holds.
        let token_for = |held: &Option<String>| match held {
            Some(token) => (token.clone(), false),
            None => (crate::sbi_path::new_callback_token(), true),
        };
        if let Some(pol_asso_id) = state.policy_association_id.clone() {
            let (token, adopt) = token_for(&state.amf_ue.policy_association.notify_token);
            let registered_here = crate::context::UecmGuami {
                mcc: guami_mcc.clone(),
                mnc: guami_mnc.clone(),
                amf_id: amf_id_hex.clone(),
            };
            let (uri, guami, pcf, supi) = (
                crate::sbi_path::am_policy_notification_uri(&supi, Some(&token)),
                guami.clone(),
                pcf.clone(),
                supi.clone(),
            );
            self.sbi_offload.spawn(async move {
                let (host, port) = takeover_pcf(pcf).await;
                match crate::sbi_path::retry_peer_update("AM policy update", || {
                    crate::sbi_path::call_pcf_am_policy_update_serving_amf(
                        &host,
                        port,
                        &pol_asso_id,
                        &uri,
                        &guami,
                    )
                })
                .await
                {
                    Ok(answer) => {
                        crate::am_policy::take_answer(&supi, &pol_asso_id, &answer);
                        adopt.then_some(crate::sbi_offload::SbiOutcome::PolicyTokenAdopted(
                            PolicyTokenAnswer {
                                supi,
                                kind: PolicyKind::Am,
                                pol_asso_id,
                                token,
                            },
                        ))
                    }
                    Err(e) => {
                        log::warn!(
                            "UE {amf_ue_ngap_id}: AM policy association {pol_asso_id} not \
                             pointed at the new serving AMF: {e}"
                        );
                        if crate::am_policy_renewal::is_lost(&e) {
                            let guami = Some(registered_here);
                            crate::am_policy_renewal::renew(&supi, &pol_asso_id, guami).await;
                        }
                        None
                    }
                }
            });
        }
        if let Some(pol_asso_id) = state.ue_policy_association_id.clone() {
            let (token, adopt) = token_for(&state.amf_ue.ue_policy_association.notify_token);
            let uri = crate::sbi_path::ue_policy_notification_uri(&supi, Some(&token));
            self.sbi_offload.spawn(async move {
                let (host, port) = takeover_pcf(ue_pcf).await;
                match crate::sbi_path::retry_peer_update("UE policy update", || {
                    crate::sbi_path::call_pcf_ue_policy_update_serving_amf(
                        &host,
                        port,
                        &pol_asso_id,
                        &uri,
                        &guami,
                        &instance,
                    )
                })
                .await
                {
                    Ok(()) => adopt.then_some(crate::sbi_offload::SbiOutcome::PolicyTokenAdopted(
                        PolicyTokenAnswer {
                            supi,
                            kind: PolicyKind::Ue,
                            pol_asso_id,
                            token,
                        },
                    )),
                    Err(e) => {
                        log::warn!(
                            "UE {amf_ue_ngap_id}: UE policy association {pol_asso_id} not \
                             pointed at the new serving AMF: {e}"
                        );
                        if crate::am_policy_renewal::is_lost(&e) {
                            crate::am_policy_renewal::forget_ue_policy(&supi, &pol_asso_id);
                        }
                        None
                    }
                }
            });
        }
    }

    /// #1642: the PCF accepted a policy association's tokened `notificationUri`:
    /// the token is the association's, and its token-less URI is no longer served.
    /// Nothing changes when the UE no longer holds that association, or it got a
    /// token meanwhile.
    pub(super) fn apply_policy_token(&mut self, answer: PolicyTokenAnswer) {
        let Some((id, _)) = self.ue_auth_state.find_by_supi(&answer.supi) else {
            return;
        };
        let adopted = self
            .ue_auth_state
            .with_mut(id, |s| {
                let (held_id, assoc) = match answer.kind {
                    PolicyKind::Am => (&s.policy_association_id, &mut s.amf_ue.policy_association),
                    PolicyKind::Ue => (
                        &s.ue_policy_association_id,
                        &mut s.amf_ue.ue_policy_association,
                    ),
                };
                if held_id.as_deref() != Some(answer.pol_asso_id.as_str())
                    || assoc.notify_token.is_some()
                {
                    return false;
                }
                assoc.notify_token = Some(answer.token);
                true
            })
            .unwrap_or(false);
        if adopted {
            log::info!(
                "UE {id}: {:?} policy association {} moved to a tokened notificationUri",
                answer.kind,
                answer.pol_asso_id
            );
            self.clear_pre_1518_once_migrated(id);
        }
    }

    /// #1642: the SMF accepted a session's tokened `smContextStatusUri`: its nonce
    /// is recorded, and the session's token-less URI is no longer served. Nothing
    /// changes when the session is gone, is another SM context now, or was given a
    /// nonce meanwhile (a retry's or another update's answer: the first accepted
    /// wins), or the UE no longer holds the key the token was derived with.
    pub(super) fn apply_status_token(&mut self, answer: StatusTokenAnswer) {
        let Some((id, _)) = self.ue_auth_state.find_by_supi(&answer.supi) else {
            return;
        };
        if self.sm_context_refs.get(&(id, answer.psi)) != Some(&answer.sm_ref) {
            return;
        }
        let ctx = crate::context::amf_self();
        let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
        let Some(mut sess) = guard
            .sess_find_by_psi(id, answer.psi)
            .filter(|sess| sess.sm_context_status_nonce.is_none())
        else {
            return;
        };
        let key_held = self.ue_auth_state.get(id).is_some_and(|s| {
            s.amf_ue.sm_context_status_key.as_deref() == Some(answer.key.as_str())
        });
        if !key_held {
            log::warn!(
                "UE {id}: PSI {}'s tokened smContextStatusUri was accepted under a key the \
                 UE no longer holds; the session keeps the URI it had",
                answer.psi
            );
            return;
        }
        sess.sm_context_status_nonce = Some(answer.nonce);
        guard.sess_update(&sess);
        drop(guard);
        log::info!(
            "UE {id}: PSI {} moved to a tokened smContextStatusUri",
            answer.psi
        );
        self.clear_pre_1518_once_migrated(id);
    }

    /// #1642: a UE context from before #1518 stops being one once none of its
    /// callbacks is token-less: every policy association it holds has a token, and
    /// every session a nonce. Its record is then written as tokened.
    fn clear_pre_1518_once_migrated(&mut self, id: u64) {
        let Some(state) = self.ue_auth_state.get(id) else {
            return;
        };
        if !state.amf_ue.pre_1518_callbacks {
            return;
        }
        let policies = (state.policy_association_id.is_none()
            || state.amf_ue.policy_association.notify_token.is_some())
            && (state.ue_policy_association_id.is_none()
                || state.amf_ue.ue_policy_association.notify_token.is_some());
        let sessions = {
            let ctx = crate::context::amf_self();
            let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
            self.ue_sm_contexts(id).iter().all(|(psi, ..)| {
                guard
                    .sess_find_by_psi(id, *psi)
                    .is_none_or(|sess| sess.sm_context_status_nonce.is_some())
            })
        };
        // #1748: and the SDM subscription's callbackReference, which a takeover or
        // restore re-subscription tokens (`apply_takeover_uecm`).
        let sdm = state.sdm_subscription_id.is_none() || state.amf_ue.sdm_notify_token.is_some();
        if policies && sessions && sdm && state.amf_ue.sm_context_status_key.is_some() {
            self.ue_auth_state
                .with_mut(id, |s| s.amf_ue.pre_1518_callbacks = false);
            log::info!("UE {id}: every callback is tokened now; no longer a pre-#1518 context");
        }
    }

    /// Record the UDM's answer to a takeover's UECM registration: the new
    /// `deregCallbackUri` token is the UE's only once the UDM accepted it (#753).
    /// The serving-AMF identity this AMF gives a peer for UE `state`: its nfInstanceId,
    /// its GUAMI's AMF ID (hex) and PLMN, and the UE's serving PLMN.
    fn serving_identity(
        &self,
        state: &UeNasContext,
    ) -> (String, String, String, String, String, String) {
        let instance = self.amf_instance();
        let (plmn, region, set, pointer) = self.served_guamis().first().cloned().unwrap_or((
            state.amf_ue.nr_tai.plmn_id.clone(),
            state.amf_ue.current_guti.amf_region_id,
            state.amf_ue.current_guti.amf_set_id,
            state.amf_ue.current_guti.amf_pointer,
        ));
        let amf_id_hex = crate::sbi_path::amf_id_hex(&crate::context::AmfId {
            region,
            set,
            pointer,
        });
        let (guami_mcc, guami_mnc) = plmn_mcc_mnc_strings(&plmn);
        let (serving_mcc, serving_mnc) = plmn_mcc_mnc_strings(&state.amf_ue.nr_tai.plmn_id);
        (
            instance,
            amf_id_hex,
            guami_mcc,
            guami_mnc,
            serving_mcc,
            serving_mnc,
        )
    }

    /// Tell each SMF of UE `amf_ue_ngap_id` that this AMF serves its SM context, with
    /// this process's `smContextStatusUri` (TS 29.502 Table 6.1.6.2.2-1): the SMF sends
    /// its status notifications and N1N2 transfers, paging among them, there.
    ///
    /// Each attempt is keyed on the session and durable, so it is serialised with the
    /// session's other exchanges and not dropped, and the first precedes the session's
    /// exchanges queued after it. A failed attempt is retried as
    /// [`crate::sbi_path::peer_update_retry_wait`] says (not after a definitive 4xx),
    /// but its backoff holds neither the key nor a permit (#1329 review): the UE's own
    /// procedures for the session (a Service Request's ACTIVATING, a release) run
    /// meanwhile, and the retry is queued behind them.
    pub(super) fn spawn_smf_serving_updates(
        &mut self,
        amf_ue_ngap_id: u64,
        state: &UeNasContext,
        since: ServingSince,
    ) {
        let Some(supi) = state.amf_ue.supi.clone() else {
            return;
        };
        let (instance, amf_id_hex, guami_mcc, guami_mnc, serving_mcc, serving_mnc) =
            self.serving_identity(state);
        // #1518: this update re-issues each session's smContextStatusUri, tokened.
        // #1642: a session without a nonce (made before #1518, or carried over
        // without one) is given a fresh one here, recorded only once that SMF
        // accepted the URI (`apply_status_token`). Until then the session's
        // token-less URI stays served for a pre-#1518 context, since its SMF may
        // still notify it. A UE without a key (a context from before #1518) has
        // one minted and stored now, as at its first new session: a key admits
        // nothing without a session's nonce, and holding it from the start means
        // every session's token, accepted in any order, is derived from the key
        // the UE keeps.
        let mut contexts = self.ue_sm_contexts(amf_ue_ngap_id);
        if let ServingSince::Always(sessions) = since {
            contexts.retain(|(psi, ..)| sessions & crate::context::AmfUe::psi_bit(*psi) != 0);
        }
        if contexts.is_empty() {
            return;
        }
        let have_key = state.amf_ue.sm_context_status_key.is_some();
        let Some(key) = self.sm_context_status_key_for_new_session(amf_ue_ngap_id) else {
            return;
        };
        for (psi, sm_ref, smf) in contexts {
            let held = {
                let ctx = crate::context::amf_self();
                let guard = ctx.read().unwrap_or_else(|e| e.into_inner());
                guard
                    .sess_find_by_psi(amf_ue_ngap_id, psi)
                    .and_then(|sess| sess.sm_context_status_nonce)
                    .filter(|_| have_key)
            };
            let (nonce, adopt) = match held {
                Some(nonce) => (nonce, None),
                None => {
                    let nonce = crate::sbi_path::new_callback_token();
                    let adopt = StatusTokenAnswer {
                        supi: supi.clone(),
                        psi,
                        sm_ref: sm_ref.clone(),
                        key: key.clone(),
                        nonce: nonce.clone(),
                    };
                    (nonce, Some(adopt))
                }
            };
            let serving = serde_json::json!({
                "servingNfId": instance,
                "smContextStatusUri": crate::sbi_path::sm_context_status_uri(
                    &supi,
                    psi,
                    Some(&crate::sbi_path::sm_context_status_token(&key, psi, &nonce)),
                ),
                "guami": {
                    "plmnId": { "mcc": guami_mcc, "mnc": guami_mnc },
                    "amfId": amf_id_hex,
                },
                "servingNetwork": { "mcc": serving_mcc, "mnc": serving_mnc },
                "supportedFeatures": crate::sbi_path::PDU_SESSION_FEATURES,
            });
            let update = ServingUpdate {
                amf_ue_ngap_id,
                psi,
                smf,
                sm_ref,
                serving,
                attempt: 1,
                limits: (since == ServingSince::Restore)
                    .then(|| Arc::clone(&self.restore_peer_limits)),
                correction: matches!(since, ServingSince::Always(_)),
                adopt,
            };
            self.sbi_offload
                .spawn_keyed_requeueable((amf_ue_ngap_id, psi), update.job(None));
        }
    }

    /// #1329 review M1: after this AMF's restart, every restored UE's SMFs learn this
    /// process's addresses AT RESTORE, not at the UE's next message. An idle UE may send
    /// nothing for a long time, and the SMF pages it through the `smContextStatusUri`
    /// it holds (smfd's paging N1N2MessageTransfer): until then that is the dead pod's,
    /// and downlink data would page nobody. The record is this AMF's own and the GUAMI
    /// is unchanged, so nothing waits on the UE.
    pub(super) fn point_smfs_at_self(&mut self, amf_ue_ngap_id: u64) {
        let Some(state) = self.ue_auth_state.get(amf_ue_ngap_id) else {
            return;
        };
        self.spawn_smf_serving_updates(amf_ue_ngap_id, &state, ServingSince::Restore);
    }

    pub(super) fn apply_takeover_uecm(&mut self, mut answer: TakeoverUecmAnswer) {
        if !answer.accepted {
            return;
        }
        let read_subscription_at = answer.read_subscription_at.take();
        if let Some((id, _)) = self.ue_auth_state.find_by_supi(&answer.supi) {
            self.claim_stored_context(&answer.supi);
            self.ue_auth_state.with_mut(id, |s| {
                s.amf_ue.uecm_dereg_token = Some(answer.token.clone());
                s.amf_ue.uecm_guami = Some(answer.guami.clone());
                s.amf_ue.udm_synchronization = crate::context::UdmSynchronization::now();
                // #1210: this AMF's own SDM subscription replaces the old AMF's.
                // #1748: and its token replaces the old one, so a notification on the
                // old subscription's URI is refused from now on.
                if let Some(sub) = &answer.sdm_subscription {
                    s.sdm_subscription_id = Some(sub.id.clone());
                    s.sdm_subscription_udm = sub.udm.clone();
                    s.amf_ue.sdm_notify_token = Some(sub.notify_token.clone());
                }
            });
            if answer.sdm_subscription.is_some() {
                self.clear_pre_1518_once_migrated(id);
            }
            if let Some(udm) = read_subscription_at {
                self.read_arrived_subscription(udm, id, &answer.supi);
            }
        }
    }

    /// Read the subscription data of UE `ue`, each kind tried again on its own as the other
    /// updates of a takeover are.
    fn read_arrived_subscription(&self, udm: Producer, ue: u64, supi: &str) {
        use crate::sbi_offload::SbiOutcome::ArrivedSubscription as Read;
        use crate::sbi_path::{
            call_udm_sdm_get_am_data, call_udm_sdm_get_smf_select_data, retry_peer_update,
        };
        let (at, of) = (udm.clone(), supi.to_string());
        self.sbi_offload.spawn(async move {
            let read = || call_udm_sdm_get_am_data(&at, &of);
            let read = retry_peer_update("Reading the am-data of a UE that arrived", read).await;
            let data = ArrivedData::AccessAndMobility(read.ok()?.document);
            Some(Read(ArrivedSubscription { ue, supi: of, data }))
        });
        let of = supi.to_string();
        self.sbi_offload.spawn(async move {
            let read = || call_udm_sdm_get_smf_select_data(&udm, &of);
            let read = retry_peer_update("Reading its SMF selection data", read).await;
            let data = ArrivedData::SmfSelection(Box::new(read.ok()?));
            Some(Read(ArrivedSubscription { ue, supi: of, data }))
        });
    }

    pub(super) fn apply_arrived_subscription(&mut self, read: ArrivedSubscription) {
        let ArrivedSubscription { ue, supi, data } = read;
        let mut slices_changed = false;
        let adopted = self.ue_auth_state.with_mut(ue, |s| {
            if s.amf_ue.supi.as_deref() != Some(supi.as_str()) {
                return false;
            }
            // A registration of the UE may have brought either meanwhile.
            match data {
                ArrivedData::AccessAndMobility(mut data) if s.amf_ue.am_data.is_none() => {
                    crate::steering::take_from(&mut data, &mut s.amf_ue);
                    crate::sdm_notify::adopt_am_data(&supi, &mut s.amf_ue, data);
                    slices_changed = s.arrived_with_a_slice_change();
                    true
                }
                ArrivedData::SmfSelection(data) if s.amf_ue.smf_select_data.is_none() => {
                    s.amf_ue.smf_select_data = Some(data);
                    false
                }
                _ => false,
            }
        });
        if slices_changed {
            self.slice_changes.open.insert(ue);
        }
        if adopted == Some(true) {
            // The gNB and the UE learn the restrictions in them.
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            ctx.service_area_update_add(ue);
        }
    }

    /// The PCF a takeover re-points the policy associations at: `None` resolves it as
    /// their termination does. Tests pin a stand-in with `pcf_override`.
    fn pcf_for_takeover(&self) -> Option<(String, u16)> {
        #[cfg(test)]
        if let Some(pcf) = &self.pcf_override {
            return Some(pcf.clone());
        }
        None
    }

    /// The UDM a takeover or a registration registers with: `None` resolves it. Tests
    /// pin a stand-in with `udm_override` (the resolution reads process-global state).
    pub(super) fn pinned_udm(&self) -> Option<(String, u16)> {
        #[cfg(test)]
        if let Some(udm) = &self.udm_override {
            return Some(udm.clone());
        }
        None
    }

    /// A UE another AMF of the set took over (#1185 review M1): forgotten here, with no
    /// NAS message, no SM context release and no policy termination. Its context,
    /// sessions and policy associations belong to the new AMF (TS 23.502 §4.2.2.2.2
    /// step 14d: SM contexts are released only for an Initial Registration, and policy
    /// associations only when not transferred). A UE with an N2 connection here has it
    /// released (AN release, same step).
    pub(super) async fn forget_moved_ue(&mut self, supi: &str) {
        let Some((id, state)) = self.ue_auth_state.find_by_supi(supi) else {
            return;
        };
        log::info!(
            "UE {id} is served by another AMF of the set now; its context is \
             forgotten here, its sessions and policies stay with the new AMF"
        );
        self.leave_sms_to_new_amf(id);
        if !state.cm_idle && state.is_bound() {
            if let Err(e) = self
                .release_ue(
                    state.association_id,
                    id,
                    state.ran_ue_ngap_id,
                    // Cause: NAS deregister (TS 38.413 Section 9.3.1.2, CauseNas value 2)
                    2,
                )
                .await
            {
                log::warn!("UE Context Release Command for UE {id} not sent: {e}");
            }
        } else {
            self.forget_ue(id);
        }
        self.forget_global_ue_entries(id, &state);
        // Its counts at the NSACF go on with the new AMF, which gives them back.
        let access_type = super::nsac_access_type(state.amf_ue.access_type);
        crate::nsac::take(supi, access_type, &[]);
    }

    /// Before a deregistration that releases the UE's sessions and policies (`then`),
    /// with the store armed: ask, off the NGAP task, whose the UE's record is. `true` when
    /// the question was asked (the answer decides, [`Self::apply_dereg_owner`]); `false`
    /// when the deregistration goes ahead now. A lookup that fails counts as "not moved",
    /// so the deregistration still runs: an unreachable store must not keep a UE this AMF
    /// serves registered forever.
    pub(super) fn check_owner_before(
        &mut self,
        amf_ue_ngap_id: u64,
        then: AfterOwnerCheck,
    ) -> bool {
        let Some(store) = self.ue_context_store.as_ref() else {
            return false;
        };
        let Some(supi) = self
            .ue_auth_state
            .get(amf_ue_ngap_id)
            .and_then(|s| s.amf_ue.supi.clone())
        else {
            return false;
        };
        let backend = Arc::clone(&store.backend);
        let instance = self.amf_instance();
        self.sbi_offload.spawn(async move {
            let owner = off_thread(move || backend.owner(&supi)).await;
            let moved = matches!(owner, Ok(Some(o)) if o != instance);
            Some(crate::sbi_offload::SbiOutcome::DeregOwner(
                DeregOwnerAnswer {
                    amf_ue_ngap_id,
                    moved,
                    then,
                },
            ))
        });
        true
    }

    /// Apply [`Self::check_owner_before_local_dereg`]'s answer.
    pub(super) async fn apply_dereg_owner(&mut self, mut answer: DeregOwnerAnswer) {
        answer.amf_ue_ngap_id = self.ue_id_now(answer.amf_ue_ngap_id);
        if answer.moved {
            if let Some(supi) = self
                .ue_auth_state
                .get(answer.amf_ue_ngap_id)
                .and_then(|s| s.amf_ue.supi.clone())
            {
                self.forget_moved_ue(&supi).await;
            }
        } else {
            match answer.then {
                AfterOwnerCheck::LocalDeregistration => {
                    if let Err(e) = self.local_deregistration(answer.amf_ue_ngap_id).await {
                        log::warn!(
                            "Local deregistration for UE {} failed: {e}",
                            answer.amf_ue_ngap_id
                        );
                    }
                }
                AfterOwnerCheck::ImplicitDeregistration => {
                    // #1185 review m1 (round 3): the timer expired a store round trip ago.
                    // A UE that came back meanwhile, or was supervised again, is not
                    // deregistered on that stale expiry.
                    let still_due = self
                        .ue_auth_state
                        .get(answer.amf_ue_ngap_id)
                        .is_some_and(|s| s.registered && s.cm_idle && s.reachability.is_none());
                    if still_due {
                        self.implicit_deregistration(answer.amf_ue_ngap_id).await;
                    } else {
                        log::info!(
                            "UE {} came back during the owner check; its implicit \
                             deregistration is dropped",
                            answer.amf_ue_ngap_id
                        );
                    }
                }
            }
        }
    }
}

/// #1210: the PCF of a taken-over UE's policy associations, `pinned` or resolved as
/// [`NgapServer::terminate_policy_associations`] resolves it.
async fn takeover_pcf(pinned: Option<(String, u16)>) -> (String, u16) {
    match pinned {
        Some(pcf) => pcf,
        None => {
            // #1974 (from #1973's review): this resolves the PCF too, so it is held to
            // `SMF_ENV_LOCK` like the other PCF resolution sites (#1933).
            #[cfg(test)]
            crate::test_support::assert_pcf_env_lock_held();
            crate::sbi_path::resolve_nf_endpoint_async(
                crate::sbi_path::SbiServiceType::NpcfAmPolicyControl,
            )
            .await
            .unwrap_or_else(|_| ("127.0.0.1".to_string(), 7777))
        }
    }
}

/// #1210: subscribe to a taken-over UE's SDM data under this AMF's callback, then remove
/// the old AMF's subscription `old`, with the UDM that has it if known (TS 29.503
/// §5.2.2.3.2, §5.2.2.4.2). Returns the new subscription's id and the token of its
/// `callbackReference` (#1748), or `None` when the UDM refused it. The old one is then
/// left alone, so the UE keeps the notifications it has, on the token it holds. The removal
/// is not waited for; `places` limits how many are sent at once.
pub(super) async fn takeover_sdm_resubscribe(
    udm: &Producer,
    supi: &str,
    amf_instance_id: &str,
    old: Option<(String, Option<(String, u16)>)>,
    places: Arc<tokio::sync::Semaphore>,
) -> Option<SdmResubscription> {
    // #1748: a fresh token for the new subscription's callbackReference. It is the
    // UE's only once the answer is applied (`apply_takeover_uecm`); until then the
    // UE keeps the token of the subscription it had.
    let notify_token = crate::sbi_path::new_callback_token();
    let (new, new_at) =
        match crate::sbi_path::call_udm_sdm_subscribe(udm, supi, amf_instance_id, &notify_token)
            .await
        {
            Ok(made) => made,
            Err(e) => {
                log::warn!("takeover SDM subscription failed: {e}");
                return None;
            }
        };
    if let Some((old, old_at)) = old.filter(|(old, _)| *old != new) {
        // One that the SCP finds now may be another one.
        let old_at = match (udm, old_at) {
            (Producer::Delegated(_), Some((host, port))) => Producer::At(host, port),
            _ => udm.clone(),
        };
        let end = super::spawn_sdm_unsubscribe(places, None, Some(old_at), supi.to_string(), old);
        drop(end);
    }
    Some(SdmResubscription {
        id: new,
        notify_token,
        udm: new_at,
    })
}

/// #1329 review: the bound on restart-restore serving-AMF updates in flight, overall
/// and per SMF. An update takes its permits before its attempt and gives them back
/// after it (not across a backoff), so with an SMF blackholed a large restore holds at
/// most `overall` of the offload's permits, and regular signalling keeps the rest.
#[derive(Debug)]
pub(crate) struct RestorePeerLimits {
    overall: Arc<tokio::sync::Semaphore>,
    per_smf_max: usize,
    per_smf: std::sync::Mutex<HashMap<(String, u16), Arc<tokio::sync::Semaphore>>>,
}

/// The permits one restore-time attempt holds.
type RestorePermits = (
    tokio::sync::OwnedSemaphorePermit,
    tokio::sync::OwnedSemaphorePermit,
);

impl RestorePeerLimits {
    pub(crate) fn new(overall: usize, per_smf: usize) -> Self {
        Self {
            overall: Arc::new(tokio::sync::Semaphore::new(overall.max(1))),
            per_smf_max: per_smf.max(1),
            per_smf: std::sync::Mutex::default(),
        }
    }

    fn smf(&self, host: &str, port: u16) -> Arc<tokio::sync::Semaphore> {
        let mut per_smf = self
            .per_smf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            per_smf
                .entry((host.to_string(), port))
                .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(self.per_smf_max))),
        )
    }

    /// The permits for one attempt toward `host:port`, if both are free now.
    fn try_take(&self, host: &str, port: u16) -> Option<RestorePermits> {
        let smf = self.smf(host, port).try_acquire_owned().ok()?;
        let all = Arc::clone(&self.overall).try_acquire_owned().ok()?;
        Some((smf, all))
    }

    /// Wait for the permits for one attempt toward `host:port`: the SMF's first, so
    /// every waiter takes them in the same order.
    async fn take(&self, host: &str, port: u16) -> Option<RestorePermits> {
        let smf = self.smf(host, port).acquire_owned().await.ok()?;
        let all = Arc::clone(&self.overall).acquire_owned().await.ok()?;
        Some((smf, all))
    }
}

/// Why the SMFs of a UE are told that this AMF serves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ServingSince {
    /// This AMF took the UE over from another one of its set.
    Takeover,
    /// This AMF has started again. The update also waits its turn at [`RestorePeerLimits`].
    Restore,
    /// The UE never left, but these PDU sessions, one bit each, were given to another AMF,
    /// which may have told their SMFs that it serves the UE (#3301).
    Always(u16),
}

/// One SM context's serving-AMF update and how far it got.
struct ServingUpdate {
    amf_ue_ngap_id: u64,
    psi: u8,
    /// The SMF holding the context. The restore limits are its recorded
    /// endpoint's; the update itself dials [`SessionSmf::dial`] (#2309).
    smf: SessionSmf,
    sm_ref: String,
    serving: serde_json::Value,
    /// The attempt this job makes, from 1.
    attempt: u32,
    /// A restore-time update's limits.
    limits: Option<Arc<RestorePeerLimits>>,
    /// The update of a [`ServingSince::Always`]: sent only while the UE is here, and a 404 of
    /// the session's SMF ends the session.
    correction: bool,
    /// #1642: the token this update re-issues, recorded only when the SMF accepts it.
    adopt: Option<StatusTokenAnswer>,
}

impl ServingUpdate {
    /// The keyed job for this attempt. It holds the session's key and an offload
    /// permit only while it runs; a backoff, or a wait for the restore limits, is
    /// spent outside both ([`crate::sbi_offload::Requeuer`]).
    fn job(self, permits: Option<RestorePermits>) -> crate::sbi_offload::RequeueableJob {
        Box::new(move |requeue| Box::pin(self.run(permits, requeue)))
    }

    async fn run(
        mut self,
        permits: Option<RestorePermits>,
        requeue: crate::sbi_offload::Requeuer,
    ) -> Option<crate::sbi_offload::SbiOutcome> {
        if self.correction {
            // A UE that came back from CM-IDLE has another ID.
            self.amf_ue_ngap_id = requeue.key().0;
        }
        let (amf_ue_ngap_id, psi) = (self.amf_ue_ngap_id, self.psi);
        if self.correction {
            use context_transfer::Kept;
            match context_transfer::keeps_session(amf_ue_ngap_id, psi, &self.sm_ref) {
                Kept::Yes => {}
                Kept::No => {
                    log::info!(
                        "UE {amf_ue_ngap_id}: PSI {psi}'s SMF is not told that this AMF serves \
                         the UE: it moves again, or is gone"
                    );
                    return None;
                }
                // Its record is out of the store for a moment, or for good.
                Kept::NoRecord if self.attempt < crate::sbi_path::PEER_UPDATE_ATTEMPTS => {
                    self.attempt += 1;
                    requeue.requeue_when(async move {
                        tokio::time::sleep(crate::sbi_path::PEER_UPDATE_FIRST_BACKOFF).await;
                        self.job(None)
                    });
                    return None;
                }
                Kept::NoRecord => return None,
            }
        }
        let permits = match (&self.limits, permits) {
            (None, _) => None,
            (Some(_), Some(p)) => Some(p),
            (Some(limits), None) => {
                match limits.try_take(&self.smf.endpoint.0, self.smf.endpoint.1) {
                    Some(p) => Some(p),
                    None => {
                        // The restore's share is in use: wait for it without the key.
                        let limits = Arc::clone(limits);
                        requeue.requeue_when(async move {
                            let (host, port) = &self.smf.endpoint;
                            let permits = limits.take(host, *port).await;
                            self.job(permits)
                        });
                        return None;
                    }
                }
            }
        };
        let smf_dialled = self.smf.dial().await;
        let result =
            crate::sbi_path::call_smf_update_serving_amf(&smf_dialled, &self.sm_ref, &self.serving)
                .await;
        drop(permits);
        let Err(e) = result else {
            return self
                .adopt
                .map(crate::sbi_offload::SbiOutcome::StatusTokenAdopted);
        };
        if self.correction && crate::sbi_path::sm_context_lost_at(&e, &smf_dialled) {
            return Some(crate::sbi_offload::SbiOutcome::Smf(
                SmfAnswer::SmContextLost {
                    amf_ue_ngap_id,
                    psi,
                    sm_ref: self.sm_ref,
                },
            ));
        }
        let what = format!("UE {amf_ue_ngap_id}: PSI {psi}'s SMF serving-AMF update");
        match crate::sbi_path::peer_update_retry_wait(self.attempt, &e) {
            None => {
                crate::sbi_path::log_peer_update_given_up(&what, self.attempt, &e);
                if self.correction {
                    context_transfer::correct_later(amf_ue_ngap_id, psi);
                }
            }
            Some(wait) => {
                log::warn!(
                    "{what} failed (attempt {} of {}): {e}; retrying in {wait:?}",
                    self.attempt,
                    crate::sbi_path::PEER_UPDATE_ATTEMPTS
                );
                self.attempt += 1;
                requeue.requeue_when(async move {
                    tokio::time::sleep(wait).await;
                    self.job(None)
                });
            }
        }
        None
    }
}
