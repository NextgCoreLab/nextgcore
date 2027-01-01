//! The notification of a change of the SMS management data (Nudm_SDM_Notification, TS 29.503
//! §5.2.2.5.2): `POST /nsmsf-callback/v1/{reference}/sdm-notify/{token}`.

use crate::operations::Smsf;
use nextgcore_sbi::server::OAuth2CallbackExemption;
use std::sync::Arc;

pub const API: &str = "nsmsf-callback";

pub fn uri(api_root: &str, reference: &str, token: &str) -> String {
    format!("{api_root}/{API}/v1/{reference}/sdm-notify/{token}")
}

/// A notification has no access token (TS 33.501 §13.4.1). It is taken with the token of
/// its subscription, from a UDM with a verified certificate.
pub fn exemption(smsf: &Arc<Smsf>) -> OAuth2CallbackExemption {
    let smsf = smsf.clone();
    let pattern = format!("/{API}/v1/{{var}}/sdm-notify/{{token}}");
    OAuth2CallbackExemption::for_verified_peer("POST", pattern, move |cb, peer| {
        let smsf = smsf.clone();
        async move {
            let [reference] = cb.vars.as_slice() else {
                return false;
            };
            peer.has_nf_type("UDM") && smsf.store.subscriber_of(reference, &cb.token).is_some()
        }
    })
}
