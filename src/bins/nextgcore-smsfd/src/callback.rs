//! The notifications that the SMSF has asked for: `POST /nsmsf-callback/v1/{reference}/`
//! - `sdm-notify/{token}`: the SMS management data changed (Nudm_SDM_Notification, TS 29.503
//!   §5.2.2.5.2);
//! - `ue-reachability/{token}`: the UE can be reached again (Nudm_EventExposure_Notification,
//!   §5.5.2.4, or Namf_EventExposure_Notify, TS 29.518 §5.3.2.4, as the AMF reports it itself).

use crate::operations::Smsf;
use nextgcore_sbi::server::OAuth2CallbackExemption;
use std::sync::Arc;

pub const API: &str = "nsmsf-callback";

/// What a notification is about. A token is for one of them only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum About {
    Data,
    Reachability,
}

impl About {
    /// In `nextgcore_sbi::log_redact::CALLBACK_TOKEN_SEGMENTS`, so that no log has the token.
    const fn segment(self) -> &'static str {
        match self {
            Self::Data => "sdm-notify",
            Self::Reachability => "ue-reachability",
        }
    }

    pub fn of_segment(segment: &str) -> Option<Self> {
        let all = [Self::Data, Self::Reachability];
        all.into_iter().find(|about| about.segment() == segment)
    }

    const fn senders(self) -> &'static [&'static str] {
        match self {
            Self::Data => &["UDM"],
            Self::Reachability => &["UDM", "AMF"],
        }
    }
}

pub fn uri(api_root: &str, about: About, reference: &str, token: &str) -> String {
    let segment = about.segment();
    format!("{api_root}/{API}/v1/{reference}/{segment}/{token}")
}

/// A notification has no access token (TS 33.501 §13.4.1). It is taken with the token of
/// its subscription, from an NF of the right type with a verified certificate.
pub fn exemptions(smsf: &Arc<Smsf>) -> Vec<OAuth2CallbackExemption> {
    let of = |about: About| {
        let smsf = smsf.clone();
        let pattern = format!("/{API}/v1/{{var}}/{}/{{token}}", about.segment());
        OAuth2CallbackExemption::for_verified_peer("POST", pattern, move |cb, peer| {
            let smsf = smsf.clone();
            async move {
                let [reference] = cb.vars.as_slice() else {
                    return false;
                };
                about
                    .senders()
                    .iter()
                    .any(|sender| peer.has_nf_type(sender))
                    && smsf.subscriber_of(about, reference, &cb.token).is_some()
            }
        })
    };
    vec![of(About::Data), of(About::Reachability)]
}
