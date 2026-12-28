//! The NSACFs for a registration, and what this AMF says there of a UE that comes from another
//! AMF (#3008, TS 23.502 §4.2.11.2a).

use std::time::Duration;

use serde_json::Value;

use super::registration_steps::endpoint;
use super::{nsac_access_type, UeNasContext};
use crate::context::{PlmnId, SNssai};
use crate::nsac::Asked;
use crate::slice_selection::{normal, snssai_from_json};

/// The most S-NSSAIs that are read of an Allowed NSSAI (TS 24.501 §9.11.3.37).
const MOST: usize = 8;

/// The longest that a registration waits for the NRF to name the NSACFs of the area.
const DISCOVERY_WAIT: Duration = Duration::from_secs(2);

/// The slices that a UE had at the AMF that handed it over. They count for its first
/// registration here, however that ends.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum SlicesElsewhere {
    /// It has not started a registration here.
    Arrived(Vec<SNssai>),
    InRegistration(Vec<SNssai>),
}

impl SlicesElsewhere {
    pub(super) fn of_arrival(allowed: &[SNssai]) -> Option<Box<Self>> {
        Some(Box::new(Self::Arrived(allowed.to_vec())))
    }

    /// What is left of `held` when the UE starts a registration.
    pub(super) fn in_registration(held: Option<Box<Self>>) -> Option<Box<Self>> {
        match *held? {
            Self::Arrived(slices) => Some(Box::new(Self::InRegistration(slices))),
            Self::InRegistration(_) => None,
        }
    }
}

/// The slices that `ue` had at another AMF, when its registration comes from there. What an old
/// AMF transferred for an idle UE goes with that registration.
pub(super) fn slices_elsewhere(ue: &UeNasContext, supi: &str) -> Vec<SNssai> {
    if ue.amf_ue.registration_type != crate::gmm_build::registration_type::MOBILITY_UPDATING {
        return Vec::new();
    }
    let pending = ue.pending_context_transfer.as_ref();
    match (
        pending.filter(|p| p.supi == supi),
        ue.slices_elsewhere.as_deref(),
    ) {
        (Some(pending), _) => {
            allowed_in(&pending.ue_context, nsac_access_type(ue.amf_ue.access_type))
        }
        (None, Some(SlicesElsewhere::InRegistration(slices))) => slices.clone(),
        (None, _) => Vec::new(),
    }
}

/// The Allowed NSSAI for `access_type` in a `UeContext` (TS 29.518 §6.1.6.2.25).
fn allowed_in(ue_context: &Value, access_type: &str) -> Vec<SNssai> {
    let contexts = ue_context["mmContextList"].as_array().into_iter().flatten();
    let mut of_access = contexts.filter(|c| c["accessType"] == access_type);
    let allowed = of_access.next().and_then(|c| c["allowedNssai"].as_array());
    let allowed = allowed.into_iter().flatten().take(MOST);
    allowed.filter_map(snssai_from_json).collect()
}

/// Where to count a UE in on each S-NSSAI of `allowed`, in the serving PLMN `plmn`. With an
/// NSAC service area each slice has the NSACF of that area, and the NSACF learns which of them
/// the UE had `elsewhere`.
pub(super) async fn asked(
    allowed: &[SNssai],
    plmn: &PlmnId,
    elsewhere: &[SNssai],
    until: tokio::time::Instant,
) -> Vec<Asked> {
    let Some(area) = crate::sbi_path::nsac_service_area() else {
        let nsacf = endpoint(until, crate::sbi_path::SbiServiceType::NnsacfNsac).await;
        let one = |snssai: &SNssai| Asked {
            snssai: snssai.clone(),
            nsacf: Some(nsacf.clone()),
            was_elsewhere: false,
        };
        return allowed.iter().map(one).collect();
    };
    let left = until.saturating_duration_since(tokio::time::Instant::now());
    let wait = left.min(DISCOVERY_WAIT);
    // At the same time: a slow search is not to use up the wait of the others.
    let mut searches = tokio::task::JoinSet::new();
    for (n, snssai) in allowed.iter().enumerate() {
        let (area, snssai, plmn) = (area.clone(), snssai.clone(), plmn.clone());
        searches.spawn(async move {
            let nsacf = crate::sbi_path::nsacf_of_area(&area, &snssai, &plmn, wait).await;
            (n, nsacf)
        });
    }
    let one = |snssai: &SNssai| Asked {
        snssai: snssai.clone(),
        nsacf: None,
        was_elsewhere: elsewhere.iter().any(|s| normal(s) == normal(snssai)),
    };
    let mut asked: Vec<Asked> = allowed.iter().map(one).collect();
    while let Some(found) = searches.join_next().await {
        if let Ok((n, nsacf)) = found {
            asked[n].nsacf = nsacf;
        }
    }
    asked
}
