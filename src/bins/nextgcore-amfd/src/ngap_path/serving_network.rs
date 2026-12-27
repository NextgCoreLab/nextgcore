//! What a UE's connection and its REGISTRATION REQUEST say about networks: the SNPN that
//! serves the UE (TS 23.501 §5.30), the one that assigned its 5G-GUTI, and the PLMN with a
//! disaster condition (TS 23.501 §5.40).

use super::*;

/// Take over what an INITIAL UE MESSAGE says besides its NAS message: where the UE is now,
/// with the network it selected (TS 38.413 §8.6.1.2), and that it is a RedCap UE. Only the
/// gNB says these; the UE does not.
pub(super) fn apply_initial_ue_message(
    amf_ue: &mut AmfUe,
    message: &crate::ngap_asn1::InitialUeMessageData,
) {
    apply_user_location(amf_ue, &message.user_location_info);
    amf_ue.ue_context_request = message.ue_context_request;
    if message.redcap_indication {
        if !amf_ue.redcap_indication {
            log::info!("UE indicates RedCap (Reduced Capability) device");
        }
        amf_ue.redcap_indication = true;
        amf_ue.cap_ue_ambr_for_redcap();
    }
}

/// The NID of the NID IE's value (TS 24.501 §9.11.3.79, TS 24.502 §9.2.7) as eleven
/// hexadecimal digits: the assignment mode, then the ten digits of the NID value. Of two
/// digits in an octet the first one is in bits 1 to 4.
pub(super) fn nid_of_nas_ie(value: &[u8]) -> Option<String> {
    let octets = value.get(..6)?;
    let digits = octets.iter().flat_map(|o| [o & 0x0F, o >> 4]).take(11);
    Some(digits.map(|d| format!("{d:X}")).collect())
}

/// The PLMN of a PLMN identity IE's value (TS 24.501 §9.11.3.85), unless a digit is none.
pub(super) fn plmn_of_nas_ie(value: &[u8]) -> Option<PlmnId> {
    let plmn = crate::ngap_asn1::decode_plmn_id(value.get(..3)?);
    let digits = [plmn.mcc1, plmn.mcc2, plmn.mcc3, plmn.mnc1, plmn.mnc2];
    let valid = digits.iter().all(|d| *d <= 9) && (plmn.mnc3 <= 9 || plmn.mnc3 == 0x0F);
    valid.then_some(plmn)
}

/// The SNPNs this AMF serves: the NIDs in `AMF_SNPN_ALLOWED_NIDS`, separated by commas.
/// Empty when it is not set: any network is served then.
pub(super) fn served_nids() -> Vec<String> {
    parse_served_nids(&std::env::var("AMF_SNPN_ALLOWED_NIDS").unwrap_or_default())
}

pub(super) fn parse_served_nids(list: &str) -> Vec<String> {
    let nids = list.split(',').map(|nid| nid.trim().to_uppercase());
    let nids: Vec<String> = nids.filter(|nid| !nid.is_empty()).collect();
    let valid = |nid: &str| nid.len() == 11 && nid.bytes().all(|b| b.is_ascii_hexdigit());
    for nid in nids.iter().filter(|nid| !valid(nid)) {
        // Kept: without it the list could become empty, which serves every network.
        log::error!("AMF_SNPN_ALLOWED_NIDS: {nid} is no NID (11 hexadecimal digits)");
    }
    nids
}

/// Why a UE cannot register from the network `nid` its gNB names, when only the SNPNs in
/// `served` are served.
///
/// A cell without a NID is one of a PLMN, or the gNB does not send the NID. Such a
/// registration is refused too, or the list would protect nothing with such a gNB. 5GMM
/// cause #75 is defined for the cell of an SNPN only (TS 24.501 §5.5.1.2.5), so this one gets
/// #15, which has the UE look for another tracking area.
fn refusal(nid: Option<&str>, served: &[String]) -> Option<GmmCause> {
    match nid {
        _ if served.is_empty() => None,
        Some(nid) if served.iter().any(|s| s == nid) => None,
        Some(_) => Some(GmmCause::PermanentlyNotAuthorized),
        None => Some(GmmCause::NoSuitableCellsInTrackingArea),
    }
}

/// The PLMN whose disaster condition a UE registers for: the one it names, else the one that
/// assigned its Additional GUTI, else the one of its 5GS mobile identity, when that is of the
/// country of `serving` (TS 24.501 §5.5.1.2.4 and §5.5.1.3.4 a) to c)).
pub(super) fn plmn_with_disaster(
    req: &ParsedRegistrationRequest,
    serving: &PlmnId,
) -> Option<PlmnId> {
    if let Some(named) = &req.disaster_plmn {
        return Some(named.clone());
    }
    let of_guti = |guti: &Option<Guti5gs>| guti.as_ref().map(|g| g.plmn_id.clone());
    of_guti(&req.additional_guti)
        .or_else(|| of_guti(&req.guti))
        .or_else(|| req.plmn.clone())
        .filter(|plmn| plmn.mcc() == serving.mcc())
}

impl ParsedRegistrationRequest {
    /// Whether the 5G-GUTI was assigned by another SNPN than the one `ue` is in: the UE
    /// sends a NID in that case only (TS 24.501 §8.2.6.36).
    pub(super) fn guti_is_of_another_snpn(&self, ue: &AmfUe) -> bool {
        self.guti_nid.is_some() && self.guti_nid != ue.snpn_nid
    }
}

impl NgapServer {
    /// Refuse a registration from a network this AMF does not serve (TS 23.501 §5.30.2.4.2).
    /// Whether it was refused. Not one for emergency services, nor of a UE registered for
    /// them, which get service anywhere.
    pub(super) async fn refuse_unserved_network(
        &mut self,
        association_id: u64,
        amf_ue_ngap_id: u64,
        ran_ue_ngap_id: u32,
        registration_type: u8,
        integrity_protected: bool,
    ) -> Result<bool> {
        let ue = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            (s.amf_ue.snpn_nid.clone(), s.registered, s.is_emergency())
        });
        let Some((nid, registered, emergency)) = ue else {
            return Ok(false);
        };
        if emergency || registration_type == crate::gmm_build::registration_type::EMERGENCY {
            return Ok(false);
        }
        let Some(cause) = refusal(nid.as_deref(), &self.served_nids) else {
            if let Some(nid) = nid {
                log::info!("SNPN registration authorized for NID={nid}");
            }
            return Ok(false);
        };
        log::warn!(
            "SNPN registration rejected: NID={}, 5GMM cause #{}, AMF_SNPN_ALLOWED_NIDS is \
             {:?}",
            nid.as_deref().unwrap_or("none from the gNB"),
            cause as u8,
            self.served_nids
        );
        let reject = gmm_build::build_registration_reject(cause);
        if registered && integrity_protected {
            // The UE's own request: it goes on without this network, so nothing of its
            // registration stays in use from the refused cell.
            let reject = self.protect_when_secure(amf_ue_ngap_id, &reject);
            self.deliver_nas_best_effort(
                association_id,
                amf_ue_ngap_id,
                ran_ue_ngap_id,
                &reject,
                "the Registration Reject",
            )
            .await;
            self.finish_deregistration(association_id, amf_ue_ngap_id, ran_ue_ngap_id)
                .await?;
        } else {
            self.reject_registration(association_id, amf_ue_ngap_id, ran_ue_ngap_id, &reject)
                .await?;
        }
        Ok(true)
    }
}
