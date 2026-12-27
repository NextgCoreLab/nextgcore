//! What another AMF may give this one with the keys of a UE: who it has to be, and the security
//! context of a `UeContext` (TS 33.501 §6.9.2.3.3, TS 29.518 `SeafData` and `MmContext`).

use base64::Engine as _;
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::owner_binding::{
    certificate_nf_type_refusal, is_relay_certificate, same_nf_instance_id,
    verified_consumer_id_with,
};
use serde_json::Value;

use crate::context::{AmfUe, PlmnId, SNssai, Tai5gs, UeSecurityCapability};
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
    let own = own_instance_id().await;
    amf_of_tai_at(&nrf_uri, tai, &own_plmns(), own.as_deref()).await
}

/// The PLMNs of the GUAMIs of this AMF.
pub(crate) fn own_plmns() -> Vec<PlmnId> {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    ctx.served_guami.iter().map(|g| g.plmn_id.clone()).collect()
}

/// The NF instance ID that this AMF has at the NRF.
pub(crate) async fn own_instance_id() -> Option<String> {
    let ctx = nextgcore_sbi::context::global_context();
    ctx.get_self_instance().await.map(|own| own.id)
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
    let area = crate::namf_server::tai_json(tai);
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

/// The AMF that a registration is to go to (TS 23.502 §4.2.2.2.3 step 3).
pub(crate) struct Wanted<'a> {
    /// `candidateAmfList` of the NSSF: NF instance IDs.
    pub(crate) candidates: &'a [String],
    /// `targetAmfSet` of the NSSF: `MCC-MNC-Region-Set` (TS 29.531 Table 6.1.6.2.2-1).
    pub(crate) set: Option<&'a str>,
    /// It has to serve all of them.
    pub(crate) slices: &'a [SNssai],
    pub(crate) tai: &'a Tai5gs,
    /// Not one of these NF instances.
    pub(crate) passed_over: &'a [String],
}

impl Wanted<'_> {
    fn passes_over(&self, id: &str) -> bool {
        self.passed_over.iter().any(|p| same_nf_instance_id(p, id))
    }
}

/// How many candidates of the NSSF are looked up.
const MOST_CANDIDATES: usize = 4;

/// The AMF for a registration, and the `callbackUri` where it takes it: one of `plmns`, not
/// `own`, that has a default subscription for the 5GMM messages of such a registration. `None`:
/// the NRF at `nrf_uri` names none. An AMF of an earlier release has no such subscription.
pub(crate) async fn amf_for_registration(
    nrf_uri: &str,
    wanted: &Wanted<'_>,
    plmns: &[PlmnId],
    own: Option<&str>,
) -> Result<Option<(TargetAmf, String)>, String> {
    let fits = |p: &Value| takes_registration(p, wanted, plmns, own);
    let candidates = wanted.candidates.iter();
    let candidates = candidates.filter(|id| !wanted.passes_over(id));
    for id in candidates.take(MOST_CANDIDATES) {
        if let Some(found) = amf_profile(nrf_uri, id).await?.as_ref().and_then(fits) {
            return Ok(Some(found));
        }
    }
    let Some((plmn, region, set)) = wanted.set.and_then(amf_set) else {
        return Ok(None);
    };
    if !wanted.candidates.is_empty() || !plmns.contains(&plmn) {
        return Ok(None);
    }
    let query = format!("amf-region-id={region}&amf-set-id={set}");
    let mut profiles = amf_profiles(nrf_uri, &query).await?;
    profiles.retain(|p| {
        let is = |name: &str, id: &str| {
            let named = p["amfInfo"][name].as_str();
            named.is_some_and(|named| named.eq_ignore_ascii_case(id))
        };
        is("amfRegionId", region) && is("amfSetId", set)
    });
    profiles.sort_by_key(|p| p["priority"].as_u64().unwrap_or(u64::MAX));
    Ok(profiles.iter().find_map(fits))
}

/// The parts of an `MCC-MNC-Region-Set`.
fn amf_set(name: &str) -> Option<(PlmnId, &str, &str)> {
    let mut parts = name.split('-');
    let (mcc, mnc) = (parts.next()?, parts.next()?);
    let (region, set) = (parts.next()?, parts.next()?);
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    let is_whole = parts.next().is_none()
        && (mcc.len() == 3 && digits(mcc))
        && ((2..=3).contains(&mnc.len()) && digits(mnc))
        && (region.len() == 2 && hex(region))
        && (set.len() == 3 && hex(set));
    is_whole.then(|| (PlmnId::new(mcc, mnc), region, set))
}

fn takes_registration(
    profile: &Value,
    wanted: &Wanted<'_>,
    plmns: &[PlmnId],
    own: Option<&str>,
) -> Option<(TargetAmf, String)> {
    let id = profile["nfInstanceId"].as_str()?;
    let plmn = &wanted.tai.plmn_id;
    let (mcc, mnc) = (plmn.mcc(), plmn.mnc());
    let fits = profile["nfType"] == "AMF"
        && profile["nfStatus"] == "REGISTERED"
        && is_of_plmn(profile, plmns)
        && !own.is_some_and(|own| same_nf_instance_id(own, id))
        && !wanted.passes_over(id)
        && serves_slices(profile, plmn, wanted.slices)
        && crate::sbi_path::info_serves_tai(&profile["amfInfo"], (&mcc, &mnc), wanted.tai.tac);
    if !fits {
        return None;
    }
    let uri = registration_callback(profile)?;
    let (host, port, path) = crate::namf_server::parse_http_uri(uri)?;
    let nf_instance_id = id.to_string();
    let amf = TargetAmf {
        nf_instance_id,
        host,
        port,
    };
    Some((amf, path))
}

/// The `callbackUri` of the default subscription of an AMF, or of one of its services, for the
/// registrations that another AMF passes on (TS 29.510 Table 6.1.6.2.4-1).
fn registration_callback(profile: &Value) -> Option<&str> {
    let services = profile["nfServices"].as_array().into_iter().flatten();
    let map = profile["nfServiceList"].as_object();
    let map = map.into_iter().flat_map(|services| services.values());
    std::iter::once(profile)
        .chain(services)
        .chain(map)
        .filter_map(|holder| holder["defaultNotificationSubscriptions"].as_array())
        .flatten()
        .filter(|s| s["notificationType"] == "N1_MESSAGES" && s["n1MessageClass"] == "5GMM")
        .find_map(|s| s["callbackUri"].as_str())
}

/// Whether the NF of `profile` serves all of `slices` in `plmn`. One without a list serves any
/// (TS 29.510 Table 6.1.6.2.2-1).
fn serves_slices(profile: &Value, plmn: &PlmnId, slices: &[SNssai]) -> bool {
    let per_plmn = profile["perPlmnSnssaiList"].as_array();
    let of_plmn = per_plmn.into_iter().flatten().find(|entry| {
        let id = &entry["plmnId"];
        let (mcc, mnc) = (id["mcc"].as_str(), id["mnc"].as_str());
        mcc.zip(mnc)
            .is_some_and(|(mcc, mnc)| PlmnId::new(mcc, mnc) == *plmn)
    });
    let list = match (of_plmn, per_plmn, profile.get("sNssais")) {
        (Some(entry), ..) => &entry["sNssaiList"],
        (None, _, Some(list)) => list,
        (None, None, None) => return true,
        (None, Some(_), None) => return false,
    };
    let list = list.as_array().map(Vec::as_slice).unwrap_or_default();
    let serves = |s: &SNssai| {
        list.iter().any(|served| {
            let any_sd = served["wildcardSd"] == true && served["sst"] == s.sst;
            any_sd
                || crate::slice_selection::snssai_from_json(served)
                    .is_some_and(|served| served == crate::slice_selection::normal(s))
        })
    };
    slices.iter().all(serves)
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
    /// The NH and its NCC, which a UE in a handover has.
    next_hop: Option<([u8; 32], u8)>,
    tsc: u8,
    ksi: u8,
    ul_count: u32,
    dl_count: u32,
    nia: u8,
    nea: u8,
    capability: UeSecurityCapability,
    /// What the UE has for a move to EPS (TS 33.501 §6.7.2 NOTE 2a).
    eps_algorithms: Option<crate::context::EpsNasAlgorithms>,
    s1_capability: Option<crate::context::UeNetworkCapability>,
    /// The K_AMF was derived from the one that the UE has (`keyAmfHDerivationInd`).
    derived: bool,
    /// The NH is a K_gNB of the K_AMF, which no gNB has had (`keyAmfChangeInd`).
    new_as_key: bool,
    /// The NAS algorithms are others than the UE uses now.
    other_algorithms: bool,
}

/// What the target gNB of a handover gets for the NAS security context that
/// [`ReceivedSecurity::apply`] took into use. No `Debug`: it has a key.
pub(crate) struct ForTarget {
    /// The Intra N1 mode NAS transparent container, for the UE.
    pub(crate) nas_container: Option<[u8; NASC_LEN]>,
    /// The K_gNB of a K_AMF that no gNB has had, to go with NCC 0.
    pub(crate) new_as_key: Option<[u8; 32]>,
}

/// The value part of the Intra N1 mode NAS transparent container (TS 24.501 §9.11.2.6).
const NASC_LEN: usize = 7;

/// NAS COUNTs have 24 bits (TS 33.501 §6.4.3.1).
const NAS_COUNT_MAX: u64 = 0xFF_FFFF;

impl ReceivedSecurity {
    /// Reads the `ue_context` of a UE in a handover (TS 33.501 §6.9.2.3.3). `integrity` and
    /// `ciphering` are the algorithms allowed here. When those of the UE are not, others are
    /// selected. The reason of a refusal names no value.
    pub(crate) fn read(
        ue_context: &Value,
        integrity: &[u8],
        ciphering: &[u8],
    ) -> Result<Self, &'static str> {
        let mut read = Self::read_context(ue_context)?;
        let seaf = &ue_context["seafData"];
        let nh = key(&seaf["nh"]).ok_or("seafData.nh is missing or malformed")?;
        let ncc = seaf["ncc"].as_u64().filter(|ncc| *ncc <= 7);
        let ncc = ncc.ok_or("seafData.ncc is missing or malformed")?;
        if read.derived && !read.new_as_key {
            return Err("a derived K_AMF without keyAmfChangeInd");
        }
        if read.new_as_key && ncc != 0 {
            return Err("a changed K_AMF with an NCC that is not 0");
        }
        read.next_hop = Some((nh, ncc as u8));
        read.select_algorithms(integrity, ciphering)?;
        Ok(read)
    }

    /// Reads the `ue_context` of a UE that registers, whose gNB has no key yet: it gets the K_gNB
    /// of the K_AMF and the uplink NAS COUNT (TS 33.501 Annex A.9).
    ///
    /// Refused: a K_AMF that the UE does not have yet or that its gNB does not, and algorithms
    /// that are not allowed here. No handover command goes to this UE that could tell it.
    pub(crate) fn read_without_next_hop(
        ue_context: &Value,
        integrity: &[u8],
        ciphering: &[u8],
    ) -> Result<Self, &'static str> {
        let read = Self::read_context(ue_context)?;
        if read.derived || read.new_as_key {
            return Err("a derived or changed K_AMF is not supported in a registration");
        }
        if !integrity.contains(&read.nia) || !ciphering.contains(&read.nea) {
            return Err("the NAS algorithms of the UE are not allowed here");
        }
        Ok(read)
    }

    /// Replaces the algorithms that are not allowed here by those that a SECURITY MODE COMMAND
    /// would name.
    fn select_algorithms(
        &mut self,
        integrity: &[u8],
        ciphering: &[u8],
    ) -> Result<(), &'static str> {
        const NONE: &str = "the UE has no NAS algorithm that is allowed here";
        use crate::nas_security::{select_encryption_algorithm, select_integrity_algorithm};
        use crate::ngap_path::{algorithm_order_to_mask, wire_caps_to_mask};
        let before = (self.nia, self.nea);
        if !integrity.contains(&self.nia) {
            let of_ue = wire_caps_to_mask(self.capability.ia);
            self.nia = select_integrity_algorithm(of_ue, algorithm_order_to_mask(integrity, 0))
                .filter(|nia| *nia != 0)
                .ok_or(NONE)?;
        }
        if !ciphering.contains(&self.nea) {
            let of_ue = wire_caps_to_mask(self.capability.ea);
            let here = algorithm_order_to_mask(ciphering, 0);
            self.nea = select_encryption_algorithm(of_ue, here);
            if of_ue & here & (1 << self.nea) == 0 {
                return Err(NONE);
            }
        }
        self.other_algorithms = before != (self.nia, self.nea);
        Ok(())
    }

    fn read_context(ue_context: &Value) -> Result<Self, &'static str> {
        let seaf = &ue_context["seafData"];
        let is_set = |name: &str| match seaf.get(name) {
            None => Ok(false),
            Some(Value::Bool(set)) => Ok(*set),
            Some(_) => Err("an indication in seafData is no boolean"),
        };
        let derived = is_set("keyAmfHDerivationInd")?;
        let new_as_key = is_set("keyAmfChangeInd")?;
        if seaf["keyAmf"]["keyType"] != "KAMF" {
            return Err("seafData.keyAmf is no K_AMF");
        }
        let kamf = key(&seaf["keyAmf"]["keyVal"]).ok_or("seafData.keyAmf is no K_AMF")?;
        let up_to = |v: &Value, max: u64| v.as_u64().filter(|v| *v <= max);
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
        let capability = mm["ueSecurityCapability"].as_str();
        let capability = capability
            .and_then(|c| base64::engine::general_purpose::STANDARD.decode(c).ok())
            // The IE from its IEI on (TS 24.501 §9.11.3.54).
            .filter(|c| (4..=10).contains(&c.len()) && c[0] == 0x2E)
            .filter(|c| usize::from(c[1]) == c.len() - 2)
            .ok_or("ueSecurityCapability is missing or malformed")?;
        let octet = |i: usize| capability.get(i + 2).copied().unwrap_or(0);
        // What is not readable is as good as absent: the UE is told again.
        let eps = &mm["epsNasSecurityMode"];
        let eps_algorithms = algorithm(&eps["integrityAlgorithm"], "EIA")
            .zip(algorithm(&eps["cipheringAlgorithm"], "EEA"))
            .map(|(integrity, ciphering)| crate::context::EpsNasAlgorithms {
                integrity,
                ciphering,
            });
        let s1_capability = mm["s1UeNetworkCapability"]
            .as_str()
            .and_then(|c| base64::engine::general_purpose::STANDARD.decode(c).ok())
            .filter(|c| c.len() >= 4 && c[0] == 0x17 && usize::from(c[1]) == c.len() - 2)
            .and_then(|c| crate::context::UeNetworkCapability::read(&c[2..]));
        Ok(Self {
            kamf,
            next_hop: None,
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
            eps_algorithms,
            s1_capability,
            derived,
            new_as_key,
            other_algorithms: false,
        })
    }

    /// Puts the context in use for `ue`. {NH, NCC} stay as received: they go to the target gNB
    /// (TS 33.501 §6.9.2.3.3), with what is returned.
    pub(crate) fn apply(self, ue: &mut AmfUe) -> ForTarget {
        ue.replace_kamf(self.kamf);
        ue.as_kamf = None;
        if let Some((nh, ncc)) = self.next_hop {
            ue.nh = nh;
            ue.nhcc = ncc;
        }
        ue.nas_tsc = self.tsc;
        ue.nas_ksi = self.ksi;
        ue.ul_count = self.ul_count;
        ue.ul_count_established = true;
        ue.dl_count = self.dl_count;
        ue.selected_int_algorithm = self.nia;
        ue.selected_enc_algorithm = self.nea;
        ue.ue_security_capability = self.capability.clone();
        ue.eps_nas_algorithms = self.eps_algorithms;
        if let Some(capability) = self.s1_capability.clone() {
            ue.ue_network_capability = capability;
        }
        // TS 33.501 Annex A.8.
        let nas_key = |kind, algorithm| {
            nextgcore_crypt::kdf::nextgcore_kdf_nas_5gs(kind, algorithm, &self.kamf)
        };
        ue.knas_enc = nas_key(0x01, self.nea);
        ue.knas_int = nas_key(0x02, self.nia);
        let nas_container = (self.derived || self.other_algorithms).then(|| {
            let container = self.nas_container(&ue.knas_int);
            // TS 24.501 §4.4.2.3. The UE sets its COUNTs to zero too when K_AMF is new.
            if self.derived {
                (ue.ul_count, ue.ul_count_established) = (0, false);
                ue.dl_count = 0;
            }
            ue.dl_count += 1;
            container
        });
        let new_as_key = self.next_hop.filter(|_| self.new_as_key);
        ForTarget {
            nas_container,
            new_as_key: new_as_key.map(|(kgnb, _)| kgnb),
        }
    }

    /// The Intra N1 mode NAS transparent container (TS 24.501 §9.11.2.6). It has the downlink
    /// NAS COUNT as received, from which the UE derives a new K_AMF. The NAS MAC is over what
    /// follows it (§4.4.3.3 b)), with COUNT 2^32-1 (TS 33.501 §6.9.2.3.3).
    fn nas_container(&self, knas_int: &[u8; 16]) -> [u8; NASC_LEN] {
        const ACCESS_3GPP: u8 = 1;
        const DOWNLINK: u8 = 1;
        let content = [
            self.nea << 4 | self.nia,
            u8::from(self.derived) << 4 | self.tsc << 3 | self.ksi,
            self.dl_count as u8,
        ];
        let [a, b, c, d] = crate::nas_security::nas_mac_calculate(
            self.nia,
            knas_int,
            u32::MAX,
            ACCESS_3GPP,
            DOWNLINK,
            &content,
        );
        let [e, f, g] = content;
        [a, b, c, d, e, f, g]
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
