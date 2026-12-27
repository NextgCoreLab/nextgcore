//! A create for a PDU session whose anchor is another SMF (#2738).
//!
//! With `hSmfUri` the AMF asks this SMF to be the V-SMF of a home-routed session, with
//! `smfUri` to be the I-SMF of one (TS 29.502 §5.2.2.2.1, Table 6.1.6.2.2-1). This SMF has
//! neither role. Set up as a session of its own, the traffic would leave in the wrong
//! network, so the create is refused.

use super::{eps_to_5gs, policy, SessionCreate};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};

/// TS 29.502 Table 6.1.7.3-1, 403: "a requested functionality that is not supported for a
/// PDU session with an I-SMF/V-SMF".
const CAUSE: &str = "NOT_SUPPORTED_WITH_ISMF";

/// The attribute of `body` that names another SMF as the anchor, and the role it asks of
/// this one.
fn asked_role(body: &serde_json::Value) -> Option<(&'static str, &'static str)> {
    [("hSmfUri", "V-SMF"), ("smfUri", "I-SMF")]
        .into_iter()
        .find(|(attribute, _)| body.get(attribute).is_some_and(|v| !v.is_null()))
}

/// The refusal of a create that names another SMF as the anchor, before it changes
/// anything. The UE gets a reject with 5GSM cause #32, if its request can be read.
pub(crate) fn refuse(request: &SbiRequest, body: &serde_json::Value) -> Option<SbiResponse> {
    let (attribute, role) = asked_role(body)?;
    log::warn!("SM Context Create refused: it has {attribute}, and this SMF cannot be a {role}");
    let establishment = (!eps_to_5gs::is_handover_create(body))
        .then(|| SessionCreate::of(request, body))
        .flatten();
    Some(match establishment {
        Some(create) => create.refuse(
            403,
            CAUSE,
            policy::gsm_cause::SERVICE_OPTION_NOT_SUPPORTED,
            policy::RejectTo::from_create(request.http.message_priority(), body),
        ),
        None => eps_to_5gs::sm_context_error(
            403,
            CAUSE,
            &format!("{attribute}: this SMF cannot be a {role}"),
        ),
    })
}
