//! A PDU session that came from EPS, for the others.
//!
//! At the UDM (#3584): the SMF registers for it (TS 23.502 §4.11.1.2.2.3 step 10), and
//! subscribes to the changes of the subscription data that it read (§4.3.2.2.1 step 4), as for
//! a session that was established in 5GS.
//!
//! For the consumers of Nsmf_EventExposure (#3233): TS 29.508 does not say whether a handover
//! from EPS is a "PDU Session Establishment". Here it is one, and `PDU_SES_EST` is sent when
//! the handover is complete, since the end of the session is told with `PDU_SES_REL` and a
//! consumer counts with the two. Before that there is only a PDN connection ([`is_prepared`]):
//! a handover that is cancelled, or an SM context released before the end of the handover,
//! gives neither event.

use crate::context::{PolicyBinding, SmfContext};
use crate::event_exposure::{self, event};
use crate::udm::{self, EpsInterworkingInd, UdmRegistration};
use crate::udm_restoration::{change_session, is_same};

/// Whether `sm_context_ref` is a PDN connection whose handover from EPS is prepared, but not
/// complete.
pub(crate) fn is_prepared(ctx: &SmfContext, sm_context_ref: &str) -> bool {
    ctx.sess_find_by_sm_context_ref(sm_context_ref)
        .filter(|s| s.sm_context_ref.as_deref() == Some(sm_context_ref))
        .is_some_and(|s| s.handover.creates_sm_context())
}

/// Whether the consumers were told of the session at `sm_context_ref`, and so are told of its
/// release. To be asked while the SM context is there.
pub(crate) fn is_announced(sm_context_ref: &str) -> bool {
    let smf = crate::context::smf_self();
    let smf = smf.read().unwrap_or_else(|e| e.into_inner());
    !is_prepared(&smf, sm_context_ref)
}

/// The session at `sm_context_ref` is in 5GS now: tells the consumers of its events.
pub(crate) fn announce(sm_context_ref: &str) {
    if let Some(session) = crate::lookup_policy_binding(sm_context_ref) {
        event_exposure::notify(event::PDU_SES_EST, &(&session).into());
    }
}

/// The session at `sm_context_ref` is in 5GS now. The AMF does not wait for the UDM: the move is
/// complete, also when the UDM does not answer.
pub(crate) fn tell_the_udm(sm_context_ref: &str) {
    let Some(session) = crate::lookup_policy_binding(sm_context_ref) else {
        return;
    };
    let of = sm_context_ref.to_string();
    let running = crate::SideEffectsRunning::begin();
    tokio::spawn(async move {
        let _running = running;
        register_and_subscribe(&of, session).await;
    });
}

async fn register_and_subscribe(of: &str, b: PolicyBinding) {
    // Another session can have its reference, or its PDU session ID, by the time of an answer.
    let is_it = |now: &PolicyBinding| is_same(&now.dereg_notify_token, &b.dereg_notify_token);
    let slice = (b.sst, b.sd.as_deref());
    // It moved over N26, and may move back.
    let interworking = EpsInterworkingInd::WithN26;
    let uri = b.dereg_notify_token.as_ref();
    let uri = uri.map(|token| crate::dereg_notify_uri(of, token));
    let registered = udm::register_as_serving_smf(
        &b.supi,
        b.psi,
        &b.dnn,
        slice.0,
        slice.1,
        crate::policy::plmn_ref(&b.nsac_plmn),
        interworking,
        uri.as_deref(),
    )
    .await;
    let registration = b.nsac_plmn.clone().filter(|_| registered);
    let registration = registration.map(|plmn| UdmRegistration::now(plmn, interworking));
    if !change_session(of, is_it, |now| now.udm_registration = registration) {
        crate::spawn_create_udm_rollback(&b.supi, b.psi, None);
        return;
    }
    let Some(token) = &b.sdm_notify_token else {
        return;
    };
    let uri = crate::sdm_notify_uri(of, token);
    let made = udm::subscribe_sm_data(&b.supi, &uri, &b.dnn, slice.0, slice.1, registered).await;
    let Some(made) = made else {
        return;
    };
    let is_recorded = change_session(of, is_it, |now| {
        now.has_sdm_subscription(Some(made.clone()))
    });
    if !is_recorded {
        crate::spawn_create_udm_rollback(&b.supi, b.psi, Some(made));
    }
}
