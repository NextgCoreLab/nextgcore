//! What another AMF may give this one with the keys of a UE: who it has to be, and the security
//! context of a `UeContext` (TS 33.501 §6.9.2.3.3, TS 29.518 `SeafData` and `MmContext`).

use base64::Engine as _;
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::owner_binding::{
    certificate_nf_type_refusal, is_relay_certificate, same_nf_instance_id,
    verified_consumer_id_with,
};
use serde_json::Value;

use crate::context::{AmfUe, PlmnId, Tai5gs, UeSecurityCapability};
use crate::namf_server::handover_to_amf::TargetAmf;

/// The AMF that sent `request`, by its NF instance ID, or why its keys are not taken.
///
/// With mutual TLS its own certificate names it as an AMF. One of an SCP or a SEPP does not do,
/// whatever token comes with it: the relay reads the body. Without mutual TLS (`tls_required`
/// is off, the `dev` profile) a verified access token names it. In both cases the NRF at
/// `nrf_uri` has to list it as an AMF of one of `plmns`.
pub(crate) async fn verified_peer_amf(
    request: &SbiRequest,
    nrf_uri: Option<&str>,
    plmns: &[PlmnId],
    tls_required: bool,
) -> Result<String, String> {
    if is_relay_certificate(&request.peer_cert_nf_types) {
        return Err("the request came through a relay, which could read the keys".into());
    }
    if tls_required || request.peer_cert_present {
        if request.peer_cert_nf_instance_id.is_none() {
            return Err("no client certificate names the requester".into());
        }
        certificate_nf_type_refusal(&request.peer_cert_nf_types, "AMF")?;
    }
    let id = verified_consumer_id_with(request, true)?
        .ok_or("the requester has no verified identity")?;
    let nrf_uri = nrf_uri.ok_or("no NRF is configured to look the requester up")?;
    let profile = amf_profile(nrf_uri, &id)
        .await?
        .ok_or("the NRF does not list the requester as an AMF")?;
    if !is_of_plmn(&profile, plmns) {
        return Err("the requester is not an AMF of this PLMN".into());
    }
    Ok(id)
}

/// The longest the NRF has to name an AMF. The source gNB waits for the handover meanwhile.
pub(crate) const NRF_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// The profile of the AMF `id` at the NRF (TS 29.510 §6.2.3.2.3.1), within [`NRF_WAIT`].
/// `None`: it lists none.
pub(crate) async fn amf_profile(nrf_uri: &str, id: &str) -> Result<Option<Value>, String> {
    let id_in_query = nextgcore_sbi::uri_encode::encode_query_value(id);
    let query = format!("target-nf-instance-id={id_in_query}");
    let profiles = amf_profiles(nrf_uri, &query).await?;
    let is_it = |p: &Value| {
        let named = p["nfInstanceId"].as_str();
        named.is_some_and(|n| same_nf_instance_id(n, id)) && p["nfType"] == "AMF"
    };
    Ok(profiles.into_iter().find(is_it))
}

/// The AMF that serves the target cell of a handover, in the tracking area `tai` (TS 23.502
/// §4.9.1.3.2 step 2): one of this PLMN and not this one. `None`: the NRF names none.
///
/// It gets the keys of the UE, so nothing but the NRF says which one it is: the one at `nrf_uri`,
/// else the one of this AMF.
pub(crate) async fn amf_of_tai(
    nrf_uri: Option<String>,
    tai: &Tai5gs,
) -> Result<Option<TargetAmf>, String> {
    let nrf_uri = match nrf_uri {
        Some(nrf_uri) => Some(nrf_uri),
        None => nextgcore_sbi::context::global_context().get_nrf_uri().await,
    };
    let nrf_uri = nrf_uri.ok_or("no NRF is configured to find the target AMF")?;
    let plmns: Vec<PlmnId> = {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.served_guami.iter().map(|g| g.plmn_id.clone()).collect()
    };
    let own = nextgcore_sbi::context::global_context()
        .get_self_instance()
        .await;
    let own = own.map(|own| own.id);
    amf_of_tai_at(&nrf_uri, tai, &plmns, own.as_deref()).await
}

pub(crate) async fn amf_of_tai_at(
    nrf_uri: &str,
    tai: &Tai5gs,
    plmns: &[PlmnId],
    own: Option<&str>,
) -> Result<Option<TargetAmf>, String> {
    if !plmns.contains(&tai.plmn_id) {
        // An AMF of another PLMN would get the keys (TS 33.501 §6.9.2.3.3 is for one PLMN).
        return Ok(None);
    }
    let area = serde_json::json!({
        "plmnId": { "mcc": tai.plmn_id.mcc(), "mnc": tai.plmn_id.mnc() },
        "tac": format!("{:06x}", tai.tac),
    });
    let area = nextgcore_sbi::uri_encode::encode_query_value(&area.to_string());
    let profiles = amf_profiles(nrf_uri, &format!("service-names=namf-comm&tai={area}")).await?;
    let mut found: Vec<(bool, u64, TargetAmf)> = profiles
        .iter()
        .filter(|p| p["nfType"] == "AMF" && p["nfStatus"] == "REGISTERED" && is_of_plmn(p, plmns))
        .filter_map(|p| {
            let id = p["nfInstanceId"].as_str()?;
            if own.is_some_and(|own| same_nf_instance_id(own, id)) {
                return None;
            }
            let (host, port) = crate::sbi_path::namf_comm_endpoint(p)?;
            // One without tracking areas is named for all of them.
            let areas = ["taiList", "taiRangeList"].map(|l| p["amfInfo"].get(l).is_some());
            let priority = p["priority"].as_u64().unwrap_or(u64::MAX);
            let nf_instance_id = id.to_string();
            let amf = TargetAmf {
                nf_instance_id,
                host,
                port,
            };
            Some((!areas.contains(&true), priority, amf))
        })
        .collect();
    found.sort_by_key(|(any_area, priority, _)| (*any_area, *priority));
    Ok(found.into_iter().next().map(|(_, _, amf)| amf))
}

/// The AMFs that the NRF finds with `query`, within [`NRF_WAIT`].
async fn amf_profiles(nrf_uri: &str, query: &str) -> Result<Vec<Value>, String> {
    let limit = crate::sbi_path::MAX_NRF_RESPONSE_BODY;
    let client = crate::sbi_path::capped_nrf_client(nrf_uri, limit).ok_or("invalid NRF URI")?;
    let path =
        format!("/nnrf-disc/v1/nf-instances?target-nf-type=AMF&requester-nf-type=AMF&{query}");
    let answer = tokio::time::timeout(NRF_WAIT, client.get(&path)).await;
    let answer = answer.map_err(|_| "the NRF does not answer".to_string())?;
    let answer = answer.map_err(|e| format!("the NRF lookup failed: {e}"))?;
    if answer.status != 200 {
        return Err(format!("the NRF lookup returned {}", answer.status));
    }
    let mut body: Value = serde_json::from_str(answer.http.content.as_deref().unwrap_or(""))
        .map_err(|e| format!("the NRF lookup answer does not parse: {e}"))?;
    match body["nfInstances"].take() {
        Value::Array(profiles) => Ok(profiles),
        _ => Ok(Vec::new()),
    }
}

/// Whether `profile` is of one of `plmns`. Without a `plmnList` it is of the PLMN of the NRF
/// (TS 29.510 Table 6.2.6.2.3-1), which is this one.
fn is_of_plmn(profile: &Value, plmns: &[PlmnId]) -> bool {
    let Some(list) = profile.get("plmnList") else {
        return true;
    };
    list.as_array().into_iter().flatten().any(|p| {
        let (mcc, mnc) = (p["mcc"].as_str(), p["mnc"].as_str());
        mcc.zip(mnc)
            .is_some_and(|(mcc, mnc)| plmns.contains(&PlmnId::new(mcc, mnc)))
    })
}

/// The NAS security context of a UE, as another AMF gave it. No `Debug`: it has the keys.
pub(crate) struct ReceivedSecurity {
    kamf: [u8; 32],
    nh: [u8; 32],
    ncc: u8,
    tsc: u8,
    ksi: u8,
    ul_count: u32,
    dl_count: u32,
    nia: u8,
    nea: u8,
    capability: UeSecurityCapability,
}

/// NAS COUNTs have 24 bits (TS 33.501 §6.4.3.1).
const NAS_COUNT_MAX: u64 = 0xFF_FFFF;

impl ReceivedSecurity {
    /// Reads `ue_context`. `integrity` and `ciphering` are the algorithms allowed here.
    ///
    /// Refused: a K_AMF that the UE does not have yet (`keyAmfHDerivationInd`) or that its gNB
    /// does not (`keyAmfChangeInd`), and algorithms that are not allowed here. Each needs a NAS
    /// container for the UE, which this AMF does not make. The reason names no value.
    pub(crate) fn read(
        ue_context: &Value,
        integrity: &[u8],
        ciphering: &[u8],
    ) -> Result<Self, &'static str> {
        let seaf = &ue_context["seafData"];
        for (name, why) in [
            ("keyAmfHDerivationInd", "a derived K_AMF is not supported"),
            ("keyAmfChangeInd", "a changed K_AMF is not supported"),
        ] {
            match seaf.get(name) {
                None | Some(Value::Bool(false)) => {}
                _ => return Err(why),
            }
        }
        if seaf["keyAmf"]["keyType"] != "KAMF" {
            return Err("seafData.keyAmf is no K_AMF");
        }
        let kamf = key(&seaf["keyAmf"]["keyVal"]).ok_or("seafData.keyAmf is no K_AMF")?;
        let nh = key(&seaf["nh"]).ok_or("seafData.nh is missing or malformed")?;
        let up_to = |v: &Value, max: u64| v.as_u64().filter(|v| *v <= max);
        let ncc = up_to(&seaf["ncc"], 7).ok_or("seafData.ncc is missing or malformed")?;
        let ksi = up_to(&seaf["ngKsi"]["ksi"], 6).ok_or("seafData.ngKsi is malformed")?;
        let tsc = match seaf["ngKsi"]["tsc"].as_str() {
            Some("NATIVE") => 0,
            Some("MAPPED") => 1,
            _ => return Err("seafData.ngKsi is malformed"),
        };

        let contexts = ue_context["mmContextList"].as_array();
        let mm = contexts
            .and_then(|l| l.iter().find(|c| c["accessType"] == "3GPP_ACCESS"))
            .ok_or("mmContextList has no context for 3GPP access")?;
        let count = |name: &str| up_to(&mm[name], NAS_COUNT_MAX).map(|c| c as u32);
        let mode = &mm["nasSecurityMode"];
        let nia = algorithm(&mode["integrityAlgorithm"], "NIA");
        let nea = algorithm(&mode["cipheringAlgorithm"], "NEA");
        let (nia, nea) = nia.zip(nea).ok_or("nasSecurityMode is malformed")?;
        if !integrity.contains(&nia) || !ciphering.contains(&nea) {
            return Err("the NAS algorithms of the UE are not allowed here");
        }
        let capability = mm["ueSecurityCapability"].as_str();
        let capability = capability
            .and_then(|c| base64::engine::general_purpose::STANDARD.decode(c).ok())
            // The IE from its IEI on (TS 24.501 §9.11.3.54).
            .filter(|c| (4..=10).contains(&c.len()) && c[0] == 0x2E)
            .filter(|c| usize::from(c[1]) == c.len() - 2)
            .ok_or("ueSecurityCapability is missing or malformed")?;
        let octet = |i: usize| capability.get(i + 2).copied().unwrap_or(0);
        Ok(Self {
            kamf,
            nh,
            ncc: ncc as u8,
            tsc,
            ksi: ksi as u8,
            ul_count: count("nasUplinkCount").ok_or("nasUplinkCount is missing or malformed")?,
            dl_count: count("nasDownlinkCount")
                .ok_or("nasDownlinkCount is missing or malformed")?,
            nia,
            nea,
            capability: UeSecurityCapability {
                ea: octet(0),
                ia: octet(1),
                eea: octet(2),
                eia: octet(3),
            },
        })
    }

    /// Puts the context in use for `ue`. {NH, NCC} stay as received: they go to the target gNB
    /// (TS 33.501 §6.9.2.3.3).
    pub(crate) fn apply(self, ue: &mut AmfUe) {
        ue.replace_kamf(self.kamf);
        ue.as_kamf = None;
        ue.nh = self.nh;
        ue.nhcc = self.ncc;
        ue.nas_tsc = self.tsc;
        ue.nas_ksi = self.ksi;
        ue.ul_count = self.ul_count;
        ue.ul_count_established = true;
        ue.dl_count = self.dl_count;
        ue.selected_int_algorithm = self.nia;
        ue.selected_enc_algorithm = self.nea;
        ue.ue_security_capability = self.capability;
        // TS 33.501 Annex A.8.
        let nas_key = |kind, algorithm| {
            nextgcore_crypt::kdf::nextgcore_kdf_nas_5gs(kind, algorithm, &self.kamf)
        };
        ue.knas_enc = nas_key(0x01, self.nea);
        ue.knas_int = nas_key(0x02, self.nia);
    }
}

/// 256 bits in hexadecimal digits.
fn key(value: &Value) -> Option<[u8; 32]> {
    let digits = value.as_str().filter(|s| s.is_ascii() && s.len() == 64)?;
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = [0u8; 32];
    for (i, octet) in key.iter_mut().enumerate() {
        *octet = u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(key)
}

/// The number of `NIA2` or `NEA2`.
fn algorithm(value: &Value, kind: &str) -> Option<u8> {
    let number = value.as_str()?.strip_prefix(kind)?;
    matches!(number, "0" | "1" | "2" | "3").then(|| number.as_bytes()[0] - b'0')
}

#[cfg(test)]
#[path = "peer_amf_tests.rs"]
mod tests;
