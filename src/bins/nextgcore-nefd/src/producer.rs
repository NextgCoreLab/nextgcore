//! Where the NEF finds the UDM of a subscriber, and the UDR of the UE ID mappings (#3548).
//!
//! A UDM can serve a part of the subscribers only: its profile at the NRF says which (TS 29.510
//! `UdmInfo`; TS 23.501 §6.3.8). The NEF takes the first of these that applies:
//!
//! 1. The address of the option (`--udm-uri`, `--udm-sdm-uri`, `--udr-uri`), for everybody.
//! 2. With `NEXTGCORE_SBI_SCP_DISCOVERY=scp`, the UDM that the SCP finds. The request names the
//!    subscriber to it.
//! 3. A UDM that the NRF lists and that serves the subscriber. The NEF compares the subscriber
//!    itself, so no URI has it. When none serves it, the NRF is asked again, but not often
//!    ([`SearchAgain`]).
//!
//! A subscription stays at the UDM where it was made, also when that one has another address after
//! a restart: another UDM does not know it.
//!
//! # The UDR of the UE ID mappings
//!
//! They are application data, also looked up by an Application Layer ID, which says nothing about
//! the subscriber. And only one UDR can see that each is 1:1. So all of them are at one UDR,
//! whoever the UE is ([`of_mappings`]):
//!
//! - One that has them: `supportedDataSets` has `APPLICATION` or its subset `A_ALIM`, "Application
//!   Layer Id Mappings" (TS 29.510 Table 6.1.6.3.8-1), or is absent, which means all data sets.
//! - The one with `anyUeInd`, if there is one: "Consumers of the UDR (UDM, PCF or NEF) processing
//!   requests targeted to any UE shall select a UDR that has registered udrInfo with "anyUeInd"
//!   set to true" (TS 29.510 Table 6.1.6.2.6-1 NOTE 3).
//! - When several UDR groups are left, nothing says which one it is. That is an error, and not a
//!   guess: the mappings would be spread. `--udr-uri` names it then.
//!
//! The NEF asks the NRF for this also when the SCP does the discovery, and names the UDR to the
//! SCP.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use nextgcore_sbi::client::{InstanceFilter, SbiClient};
use nextgcore_sbi::context::{global_context, search_result_validity, NfInstance, NfService};
use nextgcore_sbi::delegated::{delegates, Factor, Wanted};
use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::nf_addressing::{read_instance_addresses, read_service_addresses};
use nextgcore_sbi::owner_binding::same_nf_instance_id;
use nextgcore_sbi::search_again::SearchAgain;
use nextgcore_sbi::selection::Among;
use nextgcore_sbi::subscriber::{self, Subscriber};
use nextgcore_sbi::types::{NfType, SbiServiceType};
use nextgcore_sbi::uri_encode::{uri_authority, uri_base};
use serde_json::Value;

use crate::context::{nef_self, SouthboundProducer, SouthboundRef};

/// The longest that the NEF waits for the NRF.
const SEARCH_TIMEOUT: Duration = Duration::from_secs(3);

/// Where a request goes.
#[derive(Clone)]
pub(crate) enum Peer {
    /// To this URI, that of an option.
    At(String),
    /// To a producer that the NRF listed. When it cannot be reached, to one of `others`.
    Found {
        host: String,
        port: u16,
        others: InstanceFilter,
    },
    /// To the one that the SCP finds.
    Delegated(Wanted),
}

impl Peer {
    /// A client for requests to it, with the limits and the access token of
    /// [`crate::service_client`].
    pub(crate) fn client(&self, nf: NfType) -> Result<SbiClient, String> {
        Ok(match self {
            Self::At(uri) => {
                let at = crate::parse_host_port(uri);
                let (host, port) =
                    at.ok_or_else(|| format!("invalid {} URI '{uri}'", nf.to_str()))?;
                let nobody_else: InstanceFilter = Arc::new(|_| false);
                crate::service_client(&host, port, nf).with_failover_among(nobody_else)
            }
            Self::Found { host, port, others } => {
                crate::service_client(host, *port, nf).with_failover_among(others.clone())
            }
            Self::Delegated(wanted) => crate::delegated_client(wanted.clone()),
        })
    }

    /// The base URI of the producer that gave `response` to `client`. `None` when the SCP does
    /// not say which one it was.
    pub(crate) fn base_of(&self, client: &SbiClient, response: &SbiResponse) -> Option<String> {
        let scheme = client.config().scheme;
        let by_answer = || {
            let authority = response.header.authority.as_ref()?;
            Some(format!("{scheme}://{authority}"))
        };
        match self {
            Self::At(uri) => Some(uri.clone()),
            Self::Found { host, port, .. } => {
                by_answer().or_else(|| Some(uri_base(scheme, host, *port)))
            }
            Self::Delegated(_) => by_answer(),
        }
    }

    /// `leg`, which `response` to `client` says was made, with the producer that has it.
    pub(crate) async fn made_there(
        &self,
        leg: SouthboundRef,
        client: &SbiClient,
        response: &SbiResponse,
    ) -> SouthboundRef {
        let base = self.base_of(client, response);
        let producer_id = match (response.http.producer_nf_instance_id(), &base) {
            (Some(id), _) => Some(id),
            (None, Some(base)) if leg.producer == SouthboundProducer::Udm => udm_at(base).await,
            _ => None,
        };
        SouthboundRef {
            producer_base: base,
            producer_id,
            ..leg
        }
    }

    /// For the bounds of a sweep over many producers. `None` when the SCP chooses.
    pub(crate) fn key(&self) -> Option<String> {
        match self {
            Self::At(uri) => Some(uri.clone()),
            Self::Found { host, port, .. } => Some(uri_authority(host, *port)),
            Self::Delegated(_) => None,
        }
    }
}

/// Why there is no producer. The text names no subscriber.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Missing {
    /// None is known at all.
    NotKnown(String),
    /// Those that are known are not for this.
    NotServed(String),
}

impl std::fmt::Display for Missing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotKnown(why) | Self::NotServed(why) => f.write_str(why),
        }
    }
}

/// The UDM of the subscriber `ue_id`, a SUPI or a GPSI, for `service`.
pub(crate) async fn udm(service: SbiServiceType, ue_id: &str) -> Result<Peer, Missing> {
    let option = nef_self().read().ok().and_then(|c| match service {
        SbiServiceType::NudmEe => c.udm_uri(),
        _ => c.udm_sdm_uri(),
    });
    if let Some(uri) = option {
        return Ok(Peer::At(uri));
    }
    let subscriber = Subscriber::named(ue_id);
    if delegates() {
        let wanted = Wanted::new(NfType::Udm, service);
        return Ok(Peer::Delegated(subscriber.add_to(wanted)));
    }
    let udms = known_udms(service, subscriber).await;
    match udms.iter().find(|nf| serves(nf, service, subscriber)) {
        Some(udm) => found(udm, service, subscriber.instances()),
        None if udms.is_empty() => Err(Missing::NotKnown(format!(
            "the NRF knows no UDM with {}",
            service.to_name()
        ))),
        None => Err(Missing::NotServed(format!(
            "none of the {} known UDMs serves the subscriber",
            udms.len()
        ))),
    }
}

/// Whether `nf` has `service` for the subscriber.
fn serves(nf: &NfInstance, service: SbiServiceType, subscriber: Subscriber<'_>) -> bool {
    subscriber.is_served_at(nf) && nf.endpoint_for(service).is_some()
}

/// The UDMs that the NRF listed. When none of them serves the subscriber, the NRF is asked
/// again before.
async fn known_udms(service: SbiServiceType, subscriber: Subscriber<'_>) -> Vec<NfInstance> {
    static SEARCHES: SearchAgain = SearchAgain::new();
    let sbi = global_context();
    let known = || sbi.find_nf_instances_by_service(service);
    let serves = |nf: &NfInstance| serves(nf, service, subscriber);
    let search = || search(NfType::Udm);
    SEARCHES.unless_served(known, serves, search).await
}

/// The UDMs that the NRF lists for the events of `ue_id`: the instance ID and
/// the authority of each.
pub(crate) async fn udms_with_events_of(ue_id: &str) -> Vec<(String, String)> {
    let (service, subscriber) = (SbiServiceType::NudmEe, Subscriber::named(ue_id));
    let udms = known_udms(service, subscriber).await;
    let serving = udms.iter().filter(|nf| serves(nf, service, subscriber));
    let at = serving.filter_map(|nf| {
        let (host, port) = nf.endpoint_for(service)?;
        Some((nf.id.clone(), uri_authority(&host, port)))
    });
    at.collect()
}

/// The UDM with this instance ID, for the events of `ue_id`.
pub(crate) async fn udm_with_events(nf_instance_id: &str, ue_id: &str) -> Result<Peer, Missing> {
    let udm = global_context().get_nf_instance(nf_instance_id).await;
    let udm = udm.ok_or_else(|| Missing::NotKnown("the UDM is not listed".to_string()))?;
    let others = Subscriber::named(ue_id).instances();
    found(&udm, SbiServiceType::NudmEe, others)
}

fn found(
    nf: &NfInstance,
    service: SbiServiceType,
    others: InstanceFilter,
) -> Result<Peer, Missing> {
    let at = nf.endpoint_for(service);
    let (host, port) =
        at.ok_or_else(|| Missing::NotKnown(format!("no address of {}", service.to_name())))?;
    Ok(Peer::Found { host, port, others })
}

/// The UDR that has the UE ID mappings.
pub(crate) async fn of_mappings() -> Result<Peer, Missing> {
    let service = SbiServiceType::NudrDr;
    if let Some(uri) = nef_self().read().ok().and_then(|c| c.udr_uri()) {
        return Ok(Peer::At(uri));
    }
    static SEARCHES: SearchAgain = SearchAgain::new();
    let sbi = global_context();
    let known = || sbi.find_nf_instances_by_service_among(service, Among::Fixed);
    let has_them = |nf: &NfInstance| whose_application_data(nf).is_some();
    let udrs = SEARCHES
        .unless_served(known, has_them, || search(NfType::Udr))
        .await;
    let udr = holder(&udrs).inspect_err(|why| log::warn!("UE ID mappings: {why}"))?;
    if delegates() {
        let wanted = Wanted::new(NfType::Udr, service);
        let wanted = wanted.with(Factor::TargetNfInstanceId, udr.id.clone());
        return Ok(Peer::Delegated(wanted));
    }
    let of = whose_application_data(udr);
    found(
        udr,
        service,
        Arc::new(move |nf| whose_application_data(nf) == of),
    )
}

/// Whose application data a UDR has: whether it is that of any UE, and its groups or ranges.
type Whose = (bool, BTreeSet<String>);

fn whose_application_data(udr: &NfInstance) -> Option<Whose> {
    let infos = udr
        .subscriber_info
        .as_ref()
        .map(subscriber::subscriber_infos);
    let infos = infos.unwrap_or_default();
    let has_it = |info: &&Value| subscriber::has_data_set(info, "A_ALIM");
    let with: Vec<&Value> = infos.iter().copied().filter(has_it).collect();
    if with.is_empty() && !infos.is_empty() {
        return None;
    }
    let any_ue = with.iter().any(|info| info["anyUeInd"] == true);
    Some((any_ue, with.into_iter().flat_map(whose).collect()))
}

/// The group of an entry, or its ranges when it names none.
fn whose(info: &Value) -> Vec<String> {
    if let Some(group) = info["groupId"].as_str() {
        return vec![format!("group {group}")];
    }
    let names = subscriber::SUPI_RANGES
        .iter()
        .chain(&subscriber::GPSI_RANGES);
    let lists = names.filter_map(|name| Some((name, subscriber::list(info, name)?)));
    lists
        .flat_map(|(name, ranges)| {
            ranges.iter().map(move |range| {
                let of = |member: &str| range[member].as_str();
                format!("{name} {:?}", ["start", "end", "pattern"].map(of))
            })
        })
        .collect()
}

/// Of `udrs`, in their order, the one with the mappings.
fn holder(udrs: &[NfInstance]) -> Result<&NfInstance, Missing> {
    let with = udrs
        .iter()
        .filter_map(|udr| Some((udr, whose_application_data(udr)?)));
    let mut with: Vec<(&NfInstance, Whose)> = with.collect();
    if with.iter().any(|(_, (any_ue, _))| *any_ue) {
        with.retain(|(_, (any_ue, _))| *any_ue);
    }
    let Some((first, whose)) = with.first() else {
        return Err(Missing::NotKnown(
            "the NRF knows no UDR with application data".to_string(),
        ));
    };
    if with.iter().any(|(_, other)| other != whose) {
        return Err(Missing::NotServed(
            "the NRF knows several UDR groups, and not one of them alone has anyUeInd: \
             --udr-uri is to name the UDR of the UE ID mappings"
                .to_string(),
        ));
    }
    Ok(first)
}

/// Where to subscribe with a request to `path`: at the AMF of the option, or at the UDM of the
/// subscriber.
pub(crate) async fn of_new_leg(producer: SouthboundProducer, path: &str) -> Result<Peer, Missing> {
    match producer {
        SouthboundProducer::Udm => udm(SbiServiceType::NudmEe, ue_of(path)).await,
        SouthboundProducer::Amf => {
            let uri = crate::producer_uri(producer);
            uri.map(Peer::At)
                .ok_or_else(|| Missing::NotKnown("no --amf-uri".to_string()))
        }
    }
}

/// The client for the subscription `leg`, at the producer where it was made. One that does not
/// say where is looked for as for a new one.
///
/// That producer can have another address by now. The NRF says where its instance is, and when
/// a request does not reach it, the client looks for it again. It sends a request about a
/// subscription only to the same instance or to one of its NF set (TS 23.527 §6.5.3).
pub(crate) async fn client_of_leg(leg: &SouthboundRef) -> Result<SbiClient, String> {
    let nf = leg.producer.nf_type();
    let Some(uri) = &leg.producer_base else {
        let peer = of_new_leg(leg.producer, &leg.delete_path).await;
        return peer.map_err(|e| e.to_string())?.client(nf);
    };
    let listed = match &leg.producer_id {
        Some(id) if leg.producer == SouthboundProducer::Udm => address_of_udm(id).await,
        _ => None,
    };
    let at = listed.or_else(|| crate::parse_host_port(uri));
    let (host, port) = at.ok_or_else(|| format!("invalid {} URI '{uri}'", nf.to_str()))?;
    Ok(crate::service_client(&host, port, nf))
}

/// The ID of the UDM that the NRF listed at `base`.
async fn udm_at(base: &str) -> Option<String> {
    let service = SbiServiceType::NudmEe;
    let udms = global_context().find_nf_instances_by_service(service).await;
    let is_there = |nf: &&NfInstance| {
        let at = nf.endpoint_for(service);
        at.is_some_and(|(host, port)| base.ends_with(&format!("//{}", uri_authority(&host, port))))
    };
    Some(udms.iter().find(is_there)?.id.clone())
}

/// Where the UDM with this instance ID is for the event subscriptions. The NRF is asked, but not
/// often, when it is not listed.
async fn address_of_udm(id: &str) -> Option<(String, u16)> {
    static SEARCHES: SearchAgain = SearchAgain::new();
    let service = SbiServiceType::NudmEe;
    let sbi = global_context();
    let known = || sbi.find_nf_instances_by_service(service);
    let is_it = |nf: &NfInstance| same_nf_instance_id(&nf.id, id);
    let search = || async {
        search(NfType::Udm).await;
    };
    let udms = SEARCHES.unless_served_lately(known, is_it, search).await;
    udms.iter().find(|nf| is_it(nf))?.endpoint_for(service)
}

/// The key of the producer of `leg` for a sweep; `None` when it has none. A leg whose producer
/// is not known before it is looked for has a key of its own, so it does not hold up others.
pub(crate) fn key_of_leg(leg: &SouthboundRef) -> Option<String> {
    let made_at = leg.producer_base.clone();
    made_at
        .or_else(|| crate::producer_uri(leg.producer))
        .or_else(|| (leg.producer == SouthboundProducer::Udm).then(|| leg.delete_path.clone()))
}

/// The UE that `/nudm-ee/v1/{ueIdentity}/ee-subscriptions...` is about.
pub(crate) fn ue_of(path: &str) -> &str {
    path.split('/').nth(3).unwrap_or_default()
}

/// The NRF is asked again when a producer that it listed cannot be reached.
pub(crate) fn search_again_after_failures() {
    global_context().set_rediscovery_hook(Arc::new(|nf, _service| Box::pin(search(nf))));
}

/// Ask the NRF for the UDMs or the UDRs. No subscriber is named. Whether it answered.
pub(crate) async fn search(nf: NfType) -> bool {
    match tokio::time::timeout(SEARCH_TIMEOUT, discover(nf)).await {
        Ok(Ok(())) => return true,
        Ok(Err(why)) => log::warn!("{} discovery: {why}", nf.to_str()),
        Err(_) => log::warn!("{} discovery: no answer in {SEARCH_TIMEOUT:?}", nf.to_str()),
    }
    false
}

async fn discover(nf: NfType) -> Result<(), String> {
    // Both services of the UDM at once: an answer replaces all that is known of its NF type.
    let services = match nf {
        NfType::Udm => "nudm-ee,nudm-sdm",
        NfType::Udr => "nudr-dr",
        _ => return Ok(()),
    };
    let sbi = global_context();
    let nrf = sbi.get_nrf_uri().await.ok_or("no NRF")?;
    let (_, host, port) = nextgcore_sbi::nrf_tls::parse_nrf_uri(&nrf).ok_or("no usable NRF URI")?;
    let path = format!(
        "/nnrf-disc/v1/nf-instances?target-nf-type={}&requester-nf-type=NEF&service-names={services}",
        nf.to_str()
    );
    let nrf = sbi.get_client(&host, port).await;
    let answer = nrf.get(&path).await.map_err(|e| e.to_string())?;
    if answer.status != 200 {
        return Err(format!("the NRF answered {}", answer.status));
    }
    let body = answer.http.content.as_deref().unwrap_or_default();
    let found: Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    let profiles = found["nfInstances"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let of_type = profiles.iter().filter(|p| p["nfType"] == nf.to_str());
    let instances = of_type.filter_map(|p| instance_of(p, nf)).collect();
    let validity = search_result_validity(&found);
    sbi.replace_nf_instances(nf, instances, validity).await;
    Ok(())
}

fn instance_of(profile: &Value, nf: NfType) -> Option<NfInstance> {
    let mut instance = NfInstance::new(profile["nfInstanceId"].as_str()?, nf);
    read_instance_addresses(&mut instance, profile);
    instance.subscriber_info = subscriber::of_profile(profile);
    instance.nf_set_ids = NfInstance::set_ids_from_profile(profile);
    for json in nextgcore_sbi::service_list::services_of(profile) {
        let name = json["serviceName"].as_str().unwrap_or_default();
        if let Some(kind) = SbiServiceType::from_name(name) {
            let mut service = NfService::new(name, kind);
            read_service_addresses(&mut service, json);
            instance.add_service(service);
        }
    }
    Some(instance)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn udr(id: &str, info: Value) -> NfInstance {
        let mut profile = json!({"nfInstanceId": id, "nfType": "UDR",
            "ipv4Addresses": ["192.0.2.1"],
            "nfServices": [{"serviceName": "nudr-dr", "ipEndPoints": [{"port": 80}]}]});
        for (name, value) in info.as_object().expect("an object") {
            profile[name] = value.clone();
        }
        instance_of(&profile, NfType::Udr).expect("a profile")
    }

    /// #3548, TS 29.510 `UdrInfo`: all UE ID mappings are at one UDR, or there is an error.
    #[test]
    fn the_udr_of_the_mappings_is_one_or_none_3548() {
        let of = |info: Value| json!({ "udrInfo": info });
        let group = |id: &str| of(json!({ "groupId": id }));
        let any_ue = |id: &str| of(json!({"groupId": id, "anyUeInd": true}));
        let sets = |sets: &[&str]| of(json!({"groupId": "g1", "supportedDataSets": sets}));
        let range = |start: &str| of(json!({"supiRanges": [{"start": start, "end": "9"}]}));
        let two = json!({"udrInfoList": {
            "1": {"groupId": "g1", "supportedDataSets": ["POLICY"]},
            "2": {"groupId": "g2", "supportedDataSets": ["APPLICATION"]},
        }});
        for (infos, wanted) in [
            (vec![json!({})], Some(0)),
            (vec![json!({}), json!({})], Some(0)),
            (vec![of(json!({})), json!({})], Some(0)),
            (vec![group("g1"), group("g1")], Some(0)),
            (vec![sets(&["SUBSCRIPTION"]), group("g2")], Some(1)),
            (
                vec![sets(&["POLICY"]), sets(&["P_BDT", "APPLICATION"])],
                Some(1),
            ),
            (vec![sets(&["POLICY"]), two.clone(), group("g2")], Some(1)),
            (vec![sets(&["A_PFD"]), sets(&["A_ALIM"])], Some(1)),
            // The one for any UE comes first.
            (vec![group("g1"), any_ue("g2"), any_ue("g2")], Some(1)),
            (vec![json!({}), any_ue("g2")], Some(1)),
        ] {
            let udrs: Vec<_> = infos.iter().map(|info| udr("a", info.clone())).collect();
            let found = holder(&udrs).expect("one");
            let at = udrs.iter().position(|udr| std::ptr::eq(udr, found));
            assert_eq!(at, wanted, "{infos:?}");
        }
        for infos in [
            vec![group("g1"), group("g2")],
            vec![json!({}), group("g2")],
            vec![range("1"), range("5")],
            vec![any_ue("g1"), any_ue("g2")],
        ] {
            let udrs: Vec<_> = infos.iter().map(|info| udr("a", info.clone())).collect();
            let why = holder(&udrs).expect_err("nothing says which").to_string();
            assert!(why.contains("--udr-uri"), "{why}");
        }
        for infos in [vec![], vec![sets(&["SUBSCRIPTION"])]] {
            let udrs: Vec<_> = infos.into_iter().map(|info| udr("a", info)).collect();
            assert!(matches!(holder(&udrs), Err(Missing::NotKnown(_))));
        }
    }

    #[test]
    fn the_ue_of_a_subscription_is_in_its_path_3548() {
        let ue = "imsi-001010000000001";
        let made = format!("/nudm-ee/v1/{ue}/ee-subscriptions");
        assert_eq!(ue_of(&made), ue);
        assert_eq!(ue_of(&format!("{made}/1")), ue);
        assert_eq!(ue_of(""), "");
    }
}
