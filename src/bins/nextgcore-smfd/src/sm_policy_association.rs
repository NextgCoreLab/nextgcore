//! An SM policy association at its PCF, and where requests about it go (#2724).
//!
//! TS 29.512 §4.2.2.2: "The NF service consumer shall use the URI received in the
//! Location header in subsequent requests to the PCF to refer to the created
//! "Individual SM Policy" resource." When that PCF cannot be reached, another PCF of
//! its set has the association too (TS 23.501 §5.21.3.2); any other PCF does not, and
//! its 404 would say nothing about the association.

use nextgcore_sbi::constants::custom_header::{REQUEST_INFO, TARGET_NF_ID};
use nextgcore_sbi::error::SbiError;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::uri_encode::uri_authority;

use crate::policy::{
    normalized_instance_id, PcfEndpoint, PcfIdentity, PolicyDecision, PolicyError,
};

/// The collection the associations are created in, under the PCF's apiRoot.
pub const SM_POLICIES_PATH: &str = "/npcf-smpolicycontrol/v1/sm-policies";

/// How many redirects of one request are followed.
const MAX_REDIRECTS: usize = 2;

/// How many other PCFs one request is tried at when the association's own cannot be
/// reached. Each may cost a connect or request timeout, and a session waits for it.
const OTHERS_TRIED: usize = 2;

/// An SM policy association: its ID, its resource URI, and the PCF it was created at.
/// Part of the durable snapshot, whose older versions have the ID alone.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmPolicyAssociation {
    pub sm_policy_id: String,
    /// The absolute resource URI from the create's `Location` ([`resource_uri`]).
    #[serde(default)]
    pub sm_policy_uri: Option<String>,
    #[serde(default)]
    pub pcf: PcfIdentity,
    /// The usage its delete reports (#3157, TS 29.512 §4.2.5.3).
    #[serde(default)]
    pub usage: crate::usage_mon::UsageByLimit,
    /// The session (by the SMF's N4 SEID) whose last usage the delete waits for.
    #[serde(skip)]
    pub usage_of: Option<u64>,
}

/// The absolute URI of a created association: `location` as the PCF gave it, a relative
/// one (RFC 9110 §10.2.2) at `answered_by`, the PCF that answered. One that names no
/// resource (missing, or not a URI) gives the resource `id` of that PCF.
pub fn resource_uri(location: Option<&str>, id: &str, answered_by: (&str, u16)) -> String {
    let scheme =
        nextgcore_sbi::security::sbi_peer_client_config(answered_by.0, answered_by.1).scheme;
    let at_pcf = |path: &str| {
        let authority = uri_authority(answered_by.0, answered_by.1);
        format!("{}://{authority}{path}", scheme.as_str())
    };
    match location.map(|l| l.trim().trim_end_matches('/')) {
        Some(absolute) if parts(absolute).is_some() => absolute.to_string(),
        Some(path) if path.starts_with('/') && !path.starts_with("//") => at_pcf(path),
        _ => at_pcf(&format!("{SM_POLICIES_PATH}/{id}")),
    }
}

/// Host, port and path of an absolute http(s) `uri` with a path.
fn parts(uri: &str) -> Option<(String, u16, &str)> {
    let (_, rest) = uri.split_once("://")?;
    let path = &rest[rest.find('/')?..];
    let path = path.split(['?', '#']).next()?.trim_end_matches('/');
    if path.is_empty() {
        return None;
    }
    let (_, host, port) = nextgcore_sbi::nrf_tls::parse_nrf_uri(uri)?;
    Some((host, port, path))
}

/// What a request that is not idempotent carries so that the PCF knows it when it comes again
/// (TS 29.500 §5.2.8, §5.2.3.3.12).
#[derive(Debug)]
pub struct RequestInfo<'a> {
    pub idempotency_key: &'a str,
    /// It was sent and got no answer, so the PCF may have processed it: before the call for a
    /// repeat, and after it for the next one.
    pub sent: bool,
}

impl RequestInfo<'_> {
    fn header(&self) -> String {
        let again = if self.sent { "retrans=true; " } else { "" };
        format!("{again}idempotency-key={}", self.idempotency_key)
    }
}

impl SmPolicyAssociation {
    /// The association `decision` created at `pcf`; `None` for a config default, which
    /// no PCF gave.
    pub fn created(decision: &PolicyDecision, pcf: &PcfIdentity) -> Option<Self> {
        (!decision.is_config_default).then(|| Self {
            sm_policy_id: decision.sm_policy_id.clone(),
            sm_policy_uri: decision.sm_policy_uri.clone(),
            pcf: pcf.clone(),
            ..Default::default()
        })
    }

    /// The PCF its requests go to first, for a wait that is kept per peer.
    pub fn peer(&self) -> String {
        match self.sm_policy_uri.as_deref().and_then(parts) {
            Some((host, port, _)) => format!("pcf {}", uri_authority(&host, port)),
            None => "pcf".to_string(),
        }
    }

    /// POST `body` to the association's custom `operation` (`update`, `delete`): at its
    /// resource URI, and when no answer comes from there, at another PCF that has the
    /// association ([`Self::others`]). So whatever answers, a 404 is about this
    /// association.
    pub async fn post(
        &self,
        operation: &str,
        body: &serde_json::Value,
    ) -> Result<SbiResponse, PolicyError> {
        self.post_with(operation, body, None).await
    }

    /// [`Self::post`], with `info` about the request.
    pub async fn post_with(
        &self,
        operation: &str,
        body: &serde_json::Value,
        mut info: Option<&mut RequestInfo<'_>>,
    ) -> Result<SbiResponse, PolicyError> {
        let mut failed = None;
        // #2728: the answer of a PCF that is overloaded or fails, which stands when no
        // other one of its set does better.
        let mut unwell = None;
        let mut tried = None;
        if let Some((host, port, path)) = self.sm_policy_uri.as_deref().and_then(parts) {
            let own = PcfEndpoint {
                host,
                port,
                ..Default::default()
            };
            let path = format!("{path}/{operation}");
            match post_at(&own, &path, body, info.as_deref_mut()).await {
                Ok((response, moved)) => {
                    if response.is_success() {
                        self.moved(operation, moved);
                    }
                    // A request that must not be processed twice stays at its PCF.
                    let elsewhere = info.is_none() && !self.pcf.nf_set_ids.is_empty();
                    if !elsewhere || !matches!(response.status, 429 | 500 | 503) {
                        return Ok(response);
                    }
                    unwell = Some(response);
                }
                Err(e) => failed = Some(e),
            }
            tried = Some((own.host, own.port));
        }
        let known = crate::pcf_selection::known_pcfs().await;
        let path = format!("{SM_POLICIES_PATH}/{}/{operation}", self.sm_policy_id);
        for pcf in self
            .others(&known)
            .into_iter()
            .filter(|p| tried.as_ref() != Some(&(p.host.clone(), p.port)))
            .take(OTHERS_TRIED)
        {
            if failed.is_some() || unwell.is_some() {
                log::warn!(
                    "SM policy {}: its PCF {}; asking the PCF at {}",
                    self.sm_policy_id,
                    match (&unwell, &failed) {
                        (Some(answer), _) => format!("answers {}", answer.status),
                        (_, Some(e)) => format!("gave no answer ({e})"),
                        _ => String::new(),
                    },
                    uri_authority(&pcf.host, pcf.port)
                );
            }
            match post_at(pcf, &path, body, info.as_deref_mut()).await {
                Ok((response, _)) if unwell.is_some() && !response.is_success() => {}
                Ok((response, moved)) => {
                    if response.is_success() {
                        self.moved(operation, moved);
                    }
                    return Ok(response);
                }
                Err(e) => failed = Some(e),
            }
        }
        if let Some(response) = unwell {
            return Ok(response);
        }
        Err(failed.unwrap_or_else(|| {
            PolicyError::Transport("no PCF that has this SM policy association is known".into())
        }))
    }

    /// A redirect led to the PCF that has this association now, `to` and the path of
    /// `operation` there: its next requests go there at once (#2728).
    fn moved(&self, operation: &str, to: Option<(PcfEndpoint, String)>) {
        let Some((pcf, path)) = to else {
            return;
        };
        let Some(path) = path.strip_suffix(&format!("/{operation}")) else {
            return;
        };
        let Some(id) = path.rsplit('/').next().filter(|id| !id.is_empty()) else {
            return;
        };
        let uri = resource_uri(Some(path), id, (&pcf.host, pcf.port));
        let ctx = crate::context::smf_self();
        let Ok(ctx) = ctx.read() else {
            return;
        };
        let mut found = false;
        if let Ok(mut bindings) = ctx.policy_bindings.write() {
            let is_of_this = |_: &String, b: &crate::context::PolicyBinding| {
                b.sm_policy_id.as_ref() == Some(&self.sm_policy_id)
                    && b.sm_policy_uri == self.sm_policy_uri
            };
            bindings.change_each(is_of_this, |_, b| {
                b.sm_policy_id = Some(id.to_string());
                b.sm_policy_uri = Some(uri.clone());
                // One whose own ID the NRF does not give is not the PCF it was, either.
                b.sm_policy_pcf = pcf.identity();
                found = true;
            });
        }
        if found {
            log::info!("SM policy {} is at the PCF {uri} now", self.sm_policy_id);
            ctx.persist();
        }
    }

    /// Of the `known` PCFs, those that have this association: its own instance (it may
    /// have a new address) and then the members of its set. An association whose PCF
    /// was configured, not discovered, is at the configured one. One of an older
    /// snapshot that recorded neither a URI nor an instance is taken to be at the first,
    /// as it was then.
    fn others<'a>(&self, known: &'a [PcfEndpoint]) -> Vec<&'a PcfEndpoint> {
        let Some(own) = self
            .pcf
            .nf_instance_id
            .as_deref()
            .map(normalized_instance_id)
        else {
            return known
                .iter()
                .take(1)
                .filter(|p| self.sm_policy_uri.is_none() || p.nf_instance_id.is_none())
                .collect();
        };
        let is_own = |p: &&PcfEndpoint| {
            p.nf_instance_id.as_deref().map(normalized_instance_id) == Some(own.clone())
        };
        let in_set = |p: &&PcfEndpoint| {
            p.nf_set_ids.iter().any(|s| {
                self.pcf
                    .nf_set_ids
                    .iter()
                    .any(|o| o.eq_ignore_ascii_case(s))
            })
        };
        known
            .iter()
            .filter(is_own)
            .chain(known.iter().filter(|p| !is_own(p)).filter(in_set))
            .collect()
    }
}

/// Whether the PCF may have got a request that failed with `e`. Also when an SCP does not reach
/// the PCF: it does not say that no part of the request got there.
fn may_have_arrived(e: &SbiError) -> bool {
    !e.is_undelivered() && !matches!(e, SbiError::OverloadShed(_))
}

/// POST `body` to `path` at `pcf` ([`send`]). The client may send a request that was not
/// delivered to another PCF it knows; a 404 from there is no answer about the resource.
async fn post_at(
    pcf: &PcfEndpoint,
    path: &str,
    body: &serde_json::Value,
    info: Option<&mut RequestInfo<'_>>,
) -> Result<Answered, PolicyError> {
    let header = info.as_ref().map(|i| (REQUEST_INFO, i.header()));
    let (response, moved) = send(pcf, path, body, header).await.map_err(|failed| {
        if let Some(info) = info {
            info.sent |= failed.perhaps_processed;
        }
        failed.why
    })?;
    match &response.header.authority {
        Some(other) if response.status == 404 => Err(PolicyError::Transport(format!(
            "not reached; the PCF at {other} does not have the association"
        ))),
        _ => Ok((response, moved)),
    }
}

/// An answer, and the PCF and path of it when redirects led there.
pub type Answered = (SbiResponse, Option<(PcfEndpoint, String)>);

/// Why there is no answer.
pub struct Failed {
    pub why: PolicyError,
    /// The request was sent, so the PCF may have processed it.
    pub perhaps_processed: bool,
}

/// POST `body` to `path` at `pcf`, with `header`. A 307 or 308 is followed to the same PCF
/// or to one that the NRF lists; any other address gets nothing, neither the request nor the
/// access token (#2728, TS 29.500 §6.10.9.1).
pub async fn send(
    pcf: &PcfEndpoint,
    path: &str,
    body: &serde_json::Value,
    header: Option<(&'static str, String)>,
) -> Result<Answered, Failed> {
    let not_sent = |why: PolicyError| Failed {
        why,
        perhaps_processed: false,
    };
    let (mut to, mut path) = (pcf.clone(), path.to_string());
    let mut redirects = 0;
    loop {
        let mut request = SbiRequest::post(&path)
            .with_json_body(body)
            .map_err(|e| not_sent(PolicyError::Transport(e.to_string())))?;
        if let Some((name, value)) = &header {
            request = request.with_header(*name, value);
        }
        let response = to.client().send_request(request).await;
        let response = response.map_err(|e| Failed {
            perhaps_processed: may_have_arrived(&e),
            why: PolicyError::of_sending(&e),
        })?;
        if !matches!(response.status, 307 | 308) {
            let moved = (redirects > 0).then_some((to, path));
            return Ok((response, moved));
        }
        redirects += 1;
        let refused = |why: String| {
            log::warn!(
                "the PCF at {} redirects ({}): {why}",
                uri_authority(&to.host, to.port),
                response.status
            );
            not_sent(PolicyError::Transport(format!(
                "redirected ({}): {why}",
                response.status
            )))
        };
        if redirects > MAX_REDIRECTS {
            return Err(refused("too many redirects".into()));
        }
        (to, path) = match redirected(&to, &response).await {
            Ok(next) => next,
            Err(why) => return Err(refused(why)),
        };
    }
}

/// Where `response`, a redirect of the PCF `from`, leads: a PCF and a path there.
async fn redirected(
    from: &PcfEndpoint,
    response: &SbiResponse,
) -> Result<(PcfEndpoint, String), String> {
    let location = response.http.get_header("location").map(|l| l.trim());
    let location = location.ok_or("no Location")?;
    if location.starts_with('/') && !location.starts_with("//") {
        return Ok((from.clone(), location.to_string()));
    }
    let (host, port, path) = parts(location).ok_or("its Location is no absolute URI")?;
    if from.host.eq_ignore_ascii_case(&host) && from.port == port {
        return Ok((from.clone(), path.to_string()));
    }
    let id = response.http.get_header(TARGET_NF_ID).and_then(|v| {
        let named = |p: &str| {
            let (name, id) = p.split_once('=')?;
            let is_it = name.trim().eq_ignore_ascii_case("nfinst");
            is_it.then(|| id.trim().to_string())
        };
        v.split(';').find_map(named)
    });
    let to = crate::pcf_selection::listed_at(&host, port, id.as_deref()).await;
    let to = to.ok_or_else(|| {
        let there = uri_authority(&host, port);
        format!("not followed, as the NRF lists no such PCF at {there}")
    })?;
    Ok((to, path.to_string()))
}

#[cfg(test)]
impl SmPolicyAssociation {
    /// An association known by its ID alone, as an older snapshot has it.
    pub fn by_id(id: &str) -> Self {
        Self {
            sm_policy_id: id.to_string(),
            ..Default::default()
        }
    }

    /// The association `id` of `pcf`.
    pub fn at(pcf: &PcfEndpoint, id: &str) -> Self {
        Self {
            sm_policy_id: id.to_string(),
            sm_policy_uri: Some(resource_uri(None, id, (&pcf.host, pcf.port))),
            pcf: pcf.identity(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy;
    use crate::reconcile::{self, Cleanup};
    use nextgcore_sbi::context::global_context;
    use nextgcore_sbi::message::SbiRequest;
    use nextgcore_sbi::server::SbiServer;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    const A: &str = "27240000-0000-4000-8000-00000000000a";
    const B: &str = "27240000-0000-4000-8000-00000000000b";
    const SET: &str = "set2724.pcfset.5gc.mnc001.mcc001";

    /// The paths a PCF was asked for, in order.
    type Seen = Arc<Mutex<Vec<String>>>;

    fn take(seen: &Seen) -> Vec<String> {
        std::mem::take(&mut seen.lock().unwrap())
    }

    /// A PCF that knows only `/pfx/npcf-smpolicycontrol/v1/sm-policies/pol-2724` (when
    /// `prefixed`) or the same resource without a prefix, and gives 404 for any other.
    async fn pcf(prefixed: bool, has_it: bool) -> (SbiServer, u16, Seen) {
        let seen = Seen::default();
        let log = seen.clone();
        let port = Arc::new(AtomicUsize::new(0));
        let own_port = port.clone();
        let (server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |req: SbiRequest| {
                let (log, port) = (log.clone(), own_port.load(Ordering::SeqCst));
                async move {
                    let path = req.header.uri.split('?').next().unwrap_or("").to_string();
                    log.lock().unwrap().push(path.clone());
                    if path == SM_POLICIES_PATH {
                        let location = if prefixed {
                            format!("http://127.0.0.1:{port}/pfx{SM_POLICIES_PATH}/pol-2724")
                        } else {
                            format!("{SM_POLICIES_PATH}/pol-2724")
                        };
                        return SbiResponse::with_status(201)
                            .with_header("Location", location)
                            .with_json_body(&json!({}))
                            .unwrap();
                    }
                    let own = format!(
                        "{}{SM_POLICIES_PATH}/pol-2724/",
                        if prefixed { "/pfx" } else { "" }
                    );
                    match path.strip_prefix(&own) {
                        Some("update") if has_it => SbiResponse::with_status(200)
                            .with_json_body(&json!({}))
                            .unwrap(),
                        Some("delete") if has_it => SbiResponse::with_status(204),
                        _ => SbiResponse::with_status(404),
                    }
                }
            })
            .await;
        port.store(addr.port() as usize, Ordering::SeqCst);
        (server, addr.port(), seen)
    }

    /// The PCFs an NRF lists, the preferred one first: instance, port, sets. Changed by
    /// a test as it goes.
    type Listed = Arc<Mutex<Vec<(&'static str, u16, Vec<&'static str>)>>>;

    async fn nrf(listed: Listed) -> (SbiServer, u16) {
        let (server, addr) =
            nextgcore_sbi::test_support::sbi_server_on_free_port(move |_req: SbiRequest| {
                let instances: Vec<_> = listed
                    .lock()
                    .unwrap()
                    .iter()
                    .enumerate()
                    .map(|(priority, (id, port, sets))| {
                        json!({
                            "nfInstanceId": id, "nfType": "PCF", "nfStatus": "REGISTERED",
                            "priority": priority,
                            "nfSetIdList": sets, "ipv4Addresses": ["127.0.0.1"],
                            "nfServices": [{
                                "serviceInstanceId": "1", "serviceName": "npcf-smpolicycontrol",
                                "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
                            }],
                        })
                    })
                    .collect();
                async move {
                    SbiResponse::with_status(200)
                        .with_json_body(
                            &json!({ "validityPeriod": 3600, "nfInstances": instances }),
                        )
                        .unwrap()
                }
            })
            .await;
        (server, addr.port())
    }

    fn create_context() -> policy::SmPolicyCreateContext<'static> {
        policy::SmPolicyCreateContext {
            supi: "imsi-001010000002724",
            psi: 5,
            pdu_session_type: 1,
            dnn: "internet",
            sst: 1,
            sd: None,
            ue: [10, 45, 27, 24].into(),
            notification_uri: "http://127.0.0.1:9/cb",
            subscribed: None,
            origination_timestamp: None,
            ..Default::default()
        }
    }

    /// #2724: two PCFs, and the NRF gives them in the other order after the create.
    /// Update, both reports, delete and a parked delete reach the first PCF, at the URI
    /// it gave (absolute, with a prefix). Then it is gone: with the other PCF in its set
    /// the delete goes there; with the other PCF outside it nothing is sent, and the
    /// delete stays parked though that PCF would have answered 404.
    #[tokio::test]
    async fn an_association_is_reached_at_its_own_pcf_2724() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        std::env::remove_var("PCF_URI");
        reconcile::clear_for_test();
        let (first, first_port, at_first) = pcf(true, true).await;
        let (other, other_port, at_other) = pcf(false, false).await;
        let listed = Listed::default();
        *listed.lock().unwrap() = vec![(A, first_port, vec![SET]), (B, other_port, vec![])];
        let (nrf, nrf_port) = nrf(listed.clone()).await;
        global_context()
            .set_nrf_uri(format!("http://127.0.0.1:{nrf_port}"))
            .await;

        let chosen = crate::pcf_selection::known_pcfs().await.remove(0);
        let decision = policy::sm_policy_create(&chosen, &create_context())
            .await
            .expect("created");
        let association =
            SmPolicyAssociation::created(&decision, &chosen.identity()).expect("the PCF's");
        assert_eq!(association.sm_policy_id, "pol-2724");
        assert_eq!(association.pcf.nf_instance_id.as_deref(), Some(A));
        take(&at_first);

        listed.lock().unwrap().reverse();
        let next = crate::pcf_selection::known_pcfs().await.remove(0);
        assert_eq!(next.port, other_port, "the order changed");
        policy::sm_policy_update(&association, &["RES_MO_RE"], None, None)
            .await
            .expect("update");
        policy::post_sm_policy_update(&association, &policy::rule_report(&[], &["r1".to_string()]))
            .await
            .expect("rule report");
        policy::sm_policy_update_qos_mon_reports(&association, vec![json!({})])
            .await
            .expect("QoS monitoring report");
        policy::sm_policy_delete(&association)
            .await
            .expect("delete");
        reconcile::park(Cleanup::SmPolicyDelete(association.clone()));
        reconcile::reconcile_once().await;
        assert!(reconcile::snapshot().is_empty(), "delivered");
        let own = |operation: &str| format!("/pfx{SM_POLICIES_PATH}/pol-2724/{operation}");
        assert_eq!(
            take(&at_first),
            [
                own("update"),
                own("update"),
                own("update"),
                own("delete"),
                own("delete")
            ]
        );
        assert!(take(&at_other).is_empty(), "nothing went to the other PCF");

        // Its PCF is gone, and no PCF of its set is known.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), first.stop()).await;
        drop(first);
        reconcile::clear_for_test();
        reconcile::park(Cleanup::SmPolicyDelete(association.clone()));
        reconcile::reconcile_once().await;
        let left = reconcile::snapshot();
        assert!(take(&at_other).is_empty(), "it has no such association");
        assert_eq!(left, [Cleanup::SmPolicyDelete(association.clone())]);

        // Another PCF of the set is known.
        let (member, member_port, at_member) = pcf(false, true).await;
        listed.lock().unwrap().push((
            "27240000-0000-4000-8000-00000000000c",
            member_port,
            vec!["SET2724.pcfset.5gc.mnc001.mcc001"],
        ));
        policy::sm_policy_delete(&association)
            .await
            .expect("at the other member");
        assert_eq!(
            take(&at_member),
            [format!("{SM_POLICIES_PATH}/pol-2724/delete")]
        );
        assert!(take(&at_other).is_empty());

        reconcile::clear_for_test();
        global_context().clear_nrf_uri().await;
        for id in [A, B, "27240000-0000-4000-8000-00000000000c"] {
            global_context().remove_nf_instance(id).await;
        }
        for server in [other, member, nrf] {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), server.stop()).await;
        }
    }

    /// #2724: which PCFs have an association, of those known now.
    #[test]
    fn the_pcfs_that_have_an_association_2724() {
        let known = |id: Option<&str>, port: u16, sets: &[&str]| PcfEndpoint {
            host: "h".into(),
            port,
            nf_instance_id: id.map(str::to_string),
            nf_set_ids: sets.iter().map(|s| s.to_string()).collect(),
        };
        let ports = |a: &SmPolicyAssociation, k: &[PcfEndpoint]| {
            a.others(k).iter().map(|p| p.port).collect::<Vec<_>>()
        };
        let discovered = [
            known(Some("other"), 1, &["s2"]),
            known(Some("member"), 2, &["S1"]),
            known(Some("urn:uuid:OWN"), 3, &["s1"]),
        ];
        let configured = [known(None, 9, &[])];
        let mut a = SmPolicyAssociation::by_id("p");
        assert_eq!(ports(&a, &discovered), [1], "an older snapshot");
        assert_eq!(ports(&a, &[]), [0u16; 0]);
        a.sm_policy_uri = Some("http://h:8/x/p".into());
        assert_eq!(ports(&a, &configured), [9], "created at the configured one");
        assert_eq!(ports(&a, &discovered), [0u16; 0], "none is known to be it");
        a.pcf.nf_instance_id = Some("own".into());
        assert_eq!(ports(&a, &discovered), [3], "its own, without a set");
        assert_eq!(ports(&a, &configured), [0u16; 0]);
        a.pcf.nf_set_ids = vec!["s1".into()];
        assert_eq!(ports(&a, &discovered), [3, 2], "its own first");
    }

    /// #2724: the resource URI of each form of `Location`.
    #[test]
    fn a_location_gives_the_resource_uri_2724() {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let of = |location: Option<&str>| resource_uri(location, "p1", ("fd00::1", 7777));
        let default = "http://[fd00::1]:7777/npcf-smpolicycontrol/v1/sm-policies/p1";
        for absolute in [
            "https://pcf.example/a/npcf-smpolicycontrol/v1/sm-policies/p1",
            "http://[fd00::2]:80/npcf-smpolicycontrol/v1/sm-policies/p1",
        ] {
            assert_eq!(of(Some(absolute)), absolute);
            assert_eq!(of(Some(&format!(" {absolute}/ "))), absolute);
        }
        assert_eq!(
            of(Some("/a/npcf-smpolicycontrol/v1/sm-policies/p1")),
            "http://[fd00::1]:7777/a/npcf-smpolicycontrol/v1/sm-policies/p1"
        );
        for none in [
            None,
            Some(""),
            Some("p1"),
            Some("//elsewhere/p1"),
            Some("http://"),
            Some("http://pcf.example"),
            Some("http://:80/p1"),
            Some("http://pcf.example:port/p1"),
        ] {
            assert_eq!(of(none), default, "{none:?}");
        }
        assert_eq!(
            parts("https://pcf.example/a/p1?x=1#f"),
            Some(("pcf.example".to_string(), 443, "/a/p1"))
        );
        let mut a = SmPolicyAssociation::by_id("p1");
        assert_eq!(a.peer(), "pcf");
        a.sm_policy_uri = Some(default.to_string());
        assert_eq!(a.peer(), "pcf [fd00::1]:7777");
    }

    /// Forwards TCP connections on `listener` to `to`, counting them; they end with
    /// the returned task.
    fn counting_proxy(
        listener: tokio::net::TcpListener,
        to: u16,
        accepted: Arc<AtomicUsize>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut forwards = tokio::task::JoinSet::new();
            while let Ok((mut from, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                forwards.spawn(async move {
                    if let Ok(mut to) = tokio::net::TcpStream::connect(("127.0.0.1", to)).await {
                        let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
                    }
                });
            }
        })
    }

    /// #3266: 100 creates to one PCF, and an update and a delete, use no more
    /// connections than one client's pool has. When the PCF goes away and comes back at
    /// its address, requests reach it again.
    #[tokio::test]
    async fn requests_to_a_pcf_share_its_connections_3266() {
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        std::env::remove_var("PCF_URI");
        let (server, pcf_port, _) = pcf(false, true).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let proxy = counting_proxy(listener, pcf_port, accepted.clone());
        let at_proxy = PcfEndpoint {
            host: "127.0.0.1".into(),
            port: address.port(),
            ..Default::default()
        };

        let mut creates = tokio::task::JoinSet::new();
        for _ in 0..100 {
            let pcf = at_proxy.clone();
            creates.spawn(async move { policy::sm_policy_create(&pcf, &create_context()).await });
        }
        while let Some(created) = creates.join_next().await {
            created.unwrap().expect("created");
        }
        let association = SmPolicyAssociation::at(&at_proxy, "pol-2724");
        policy::sm_policy_update(&association, &["RES_MO_RE"], None, None)
            .await
            .expect("update");
        policy::sm_policy_delete(&association)
            .await
            .expect("delete");
        let pool = at_proxy.client().config().pool_size;
        let used = accepted.load(Ordering::SeqCst);
        assert!(used <= pool, "{used} connections, the pool has {pool}");

        proxy.abort();
        let _ = proxy.await;
        assert!(
            policy::sm_policy_delete(&association).await.is_err(),
            "gone"
        );
        let listener = tokio::net::TcpListener::bind(address).await.unwrap();
        let proxy = counting_proxy(listener, pcf_port, accepted);
        for _ in 0..pool {
            policy::sm_policy_delete(&association)
                .await
                .expect("reached again");
        }
        proxy.abort();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), server.stop()).await;
    }

    /// A connection that ends behind the request leaves open whether it was processed; one
    /// that is refused does not.
    #[tokio::test]
    async fn a_request_that_got_no_answer_is_told_from_one_not_sent_3157() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
        let _ambient = crate::context::AmbientRestore::new(&_state);
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        std::env::remove_var("PCF_URI");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            // An empty SETTINGS frame, and then all of the request is read.
            let settings = [0, 0, 0, 4, 0, 0, 0, 0, 0];
            stream.write_all(&settings).await.unwrap();
            let mut got = Vec::new();
            while !got.windows(4).any(|w| w == b"US_R") {
                assert!(stream.read_buf(&mut got).await.unwrap() > 0);
            }
        });
        // Held, so that no server of another test gets the port and answers.
        let down = nextgcore_sbi::test_support::down_port();
        let mut sent = Vec::new();
        for port in [port, down.port()] {
            let association = SmPolicyAssociation {
                sm_policy_uri: Some(resource_uri(None, "pol", ("127.0.0.1", port))),
                ..SmPolicyAssociation::by_id("pol")
            };
            let mut info = RequestInfo {
                idempotency_key: "k",
                sent: false,
            };
            let body = json!({ "repPolicyCtrlReqTriggers": ["US_RE"] });
            let answer = policy::post_usage_report(&association, &body, &mut info).await;
            sent.push(match answer {
                Err(PolicyError::Transport(_)) => info.sent,
                // Not even connected.
                Err(PolicyError::Unreachable(_)) if !info.sent => false,
                other => panic!("{other:?}"),
            });
        }
        assert_eq!(sent, [true, false]);
        let scp = || "scp".to_string();
        assert!(!may_have_arrived(&SbiError::ScpUnreachable(scp())));
        assert!(!may_have_arrived(&SbiError::OverloadShed(scp())));
        assert!(may_have_arrived(&SbiError::TargetNotReached(scp())));
        assert!(may_have_arrived(&SbiError::Timeout));
        peer.await.unwrap();
    }
}
