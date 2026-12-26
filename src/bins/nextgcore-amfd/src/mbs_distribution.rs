//! Shared delivery of multicast MBS sessions (#3412, TS 23.247 §7.2.1.4, §7.2.2.4). An
//! NG-RAN node starts it with DISTRIBUTION SETUP REQUEST and ends it with DISTRIBUTION
//! RELEASE REQUEST (TS 38.413 §8.18.1, §8.18.2). The AMF gives the node's container to the
//! MB-SMF of the session with Nmbsmf_MBSSession_ContextUpdate (TS 29.532 §5.3.2.5), and
//! the MB-SMF's container to the node. It stores which nodes have the shared delivery.
//!
//! The NGAP task hands a request over with [`NgapMcastContext::distribution_request`] and
//! sends what [`DistributionState::take_answers`] returns. The requests for one session are
//! served one after the other: which node is the last one depends on those before it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use nextgcore_ngap_gen::generated as ngap_gen;
use nextgcore_sbi::message::{SbiPart, SbiRequest, SbiResponse};
use nextgcore_sbi::types::NfType;
use serde_json::{json, Value};

use crate::context::PlmnId;
use crate::mbs_broadcast::RanNode;
use crate::ngap_mcast::{generated_mbs_session_id, tmgi_from_generated, NgapMcastContext, Tmgi};

const SERVICE: &str = "nmbsmf-mbssession";
const CONTENT_ID: &str = "n2";

/// The most requests that wait for an MB-SMF.
const MAX_WAITING: usize = 1024;

/// A session, or one area session of a location dependent one.
type Key = (Tmgi, Option<u16>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Procedure {
    Setup,
    Release,
}

/// A decoded DISTRIBUTION SETUP or RELEASE REQUEST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributionRequest {
    pub procedure: Procedure,
    pub tmgi: Tmgi,
    pub area_session_id: Option<u16>,
    /// For the MB-SMF; "transparent to the AMF" (TS 38.413 §9.3.5.7, §9.3.5.10).
    pub transfer: Vec<u8>,
}

/// Decode the request of an NG-RAN node. `None` when it is another message, or when it
/// cannot be read or lacks a mandatory IE.
pub fn decode_request(data: &[u8]) -> Option<DistributionRequest> {
    macro_rules! request {
        ($procedure:expr, $msg:expr, $ie:ident, $transfer:ident) => {{
            let (mut session, mut area_session_id, mut transfer) = (None, None, None);
            for e in $msg.protocol_i_es.0 {
                match e.value {
                    ngap_gen::$ie::Id_MBS_SessionID(id) => session = tmgi_from_generated(&id),
                    ngap_gen::$ie::Id_MBS_AreaSessionID(id) => area_session_id = Some(id.0),
                    ngap_gen::$ie::$transfer(t) => transfer = Some(t.0),
                    #[allow(unreachable_patterns)]
                    _ => {}
                }
            }
            Some(DistributionRequest {
                procedure: $procedure,
                tmgi: session?,
                area_session_id,
                transfer: transfer?,
            })
        }};
    }
    let (pdu, _) = nextgcore_ngap_gen::decode_with_unknown_ies(data)
        .map_err(|e| log::warn!("Failed to decode a Distribution request: {e:?}"))
        .ok()?;
    let ngap_gen::NGAP_PDU::InitiatingMessage(m) = pdu else {
        return None;
    };
    match m.value {
        ngap_gen::InitiatingMessageValue::Id_DistributionSetup(r) => request!(
            Procedure::Setup,
            r,
            DistributionSetupRequestProtocolIEs_EntryValue,
            Id_MBS_DistributionSetupRequestTransfer
        ),
        ngap_gen::InitiatingMessageValue::Id_DistributionRelease(r) => request!(
            Procedure::Release,
            r,
            DistributionReleaseRequestProtocolIEs_EntryValue,
            Id_MBS_DistributionReleaseRequestTransfer
        ),
        _ => None,
    }
}

/// An MB-SMF: where it serves [`SERVICE`].
type MbSmf = (String, u16);

/// What the AMF stores about the shared delivery of a session.
#[derive(Debug, Default)]
struct Shared {
    /// The MB-SMF that has the session.
    mbsmf: Option<MbSmf>,
    /// The nodes that have the shared delivery, with their associations.
    nodes: Vec<(u64, RanNode)>,
}

#[derive(Debug)]
struct Job {
    association_id: u64,
    node: RanNode,
    request: DistributionRequest,
}

#[derive(Debug, Default)]
struct Inner {
    shared: HashMap<Key, Shared>,
    /// The requests that wait. A session has an entry while [`serve`] works on it.
    jobs: HashMap<Key, VecDeque<Job>>,
    /// The messages for the nodes, by association.
    answers: Vec<(u64, Vec<u8>)>,
}

#[derive(Debug, Default)]
pub struct DistributionState {
    inner: Mutex<Inner>,
    /// The NRF of a test, in place of the AMF's.
    nrf: Mutex<Option<String>>,
}

impl DistributionState {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The messages to send to the nodes now.
    pub fn take_answers(&self) -> Vec<(u64, Vec<u8>)> {
        std::mem::take(&mut self.lock().answers)
    }

    /// Whether [`Self::keep_only`] has something to look at.
    pub fn has_nodes(&self) -> bool {
        !self.lock().shared.is_empty()
    }

    /// Forget the nodes whose association is not one of `live`. The MB-SMF finds out about
    /// the loss of a node by itself (TS 23.527 §8.3.4, §8.4.1.2).
    pub fn keep_only(&self, live: &HashSet<u64>) {
        self.retain(|association_id| live.contains(&association_id));
    }

    /// The node of `association_id` started, and has no shared delivery any more.
    pub fn node_started(&self, association_id: u64) {
        self.retain(|a| a != association_id);
    }

    fn retain(&self, keep: impl Fn(u64) -> bool) {
        self.lock().shared.retain(|(tmgi, _), shared| {
            shared.nodes.retain(|(association_id, node)| {
                let kept = keep(*association_id);
                if !kept {
                    log::warn!(
                        "Multicast MBS session tmgi_svc={:#x}: NG-RAN node {:#x} was lost or \
                         restarted, and has no shared delivery any more",
                        tmgi.service_id_u32(),
                        node.gnb_id
                    );
                }
                kept
            });
            !shared.nodes.is_empty()
        });
    }

    /// The nodes with shared delivery of the session `tmgi`: of all its area sessions, or
    /// of one.
    pub fn nodes(&self, tmgi: &Tmgi, area_session_id: Option<u16>) -> Vec<RanNode> {
        let inner = self.lock();
        let mut nodes: Vec<RanNode> = Vec::new();
        for ((t, area), shared) in &inner.shared {
            if t == tmgi && (area_session_id.is_none() || *area == area_session_id) {
                for (_, node) in &shared.nodes {
                    if !nodes.contains(node) {
                        nodes.push(node.clone());
                    }
                }
            }
        }
        nodes
    }

    #[doc(hidden)]
    pub fn use_nrf_for_test(&self, uri: &str) {
        *self.nrf.lock().unwrap_or_else(|e| e.into_inner()) = Some(uri.to_string());
    }

    #[doc(hidden)]
    pub fn forget_all_for_test(&self) {
        *self.lock() = Inner::default();
    }

    /// Take the next request for `key`. After the last one [`serve`] ends.
    fn next(&self, key: &Key) -> Option<Job> {
        let mut inner = self.lock();
        let job = inner.jobs.get_mut(key)?.pop_front();
        if job.is_none() {
            inner.jobs.remove(key);
        }
        job
    }

    fn answer(&self, association_id: u64, pdu: Option<Vec<u8>>) {
        let answer = pdu.map(|pdu| (association_id, pdu));
        self.lock().answers.extend(answer);
    }
}

impl NgapMcastContext {
    /// Serve the request of `node`. The answer is one of [`DistributionState::take_answers`].
    pub fn distribution_request(
        self: &Arc<Self>,
        association_id: u64,
        node: RanNode,
        request: DistributionRequest,
    ) {
        let key = (request.tmgi.clone(), request.area_session_id);
        let mut inner = self.distribution.lock();
        if inner.jobs.values().map(VecDeque::len).sum::<usize>() >= MAX_WAITING {
            log::error!("A Distribution request is refused: {MAX_WAITING} wait for an MB-SMF");
            let overload = ngap_gen::CauseMisc::CONTROL_PROCESSING_OVERLOAD;
            let pdu = match request.procedure {
                Procedure::Setup => setup_failure(
                    &key,
                    None,
                    ngap_gen::Cause::Misc(ngap_gen::CauseMisc(overload)),
                ),
                Procedure::Release => release_response(&key),
            };
            inner.answers.extend(pdu.map(|pdu| (association_id, pdu)));
            return;
        }
        let job = Job {
            association_id,
            node,
            request,
        };
        if let Some(waiting) = inner.jobs.get_mut(&key) {
            waiting.push_back(job);
            return;
        }
        inner.jobs.insert(key.clone(), VecDeque::from([job]));
        tokio::spawn(serve(Arc::clone(self), key));
    }
}

/// Serve the requests for one session, until none waits.
async fn serve(mcast: Arc<NgapMcastContext>, key: Key) {
    let state = &mcast.distribution;
    while let Some(job) = state.next(&key) {
        let pdu = match job.request.procedure {
            Procedure::Setup => set_up(state, &key, &job).await,
            Procedure::Release => release(state, &key, &job).await,
        };
        state.answer(job.association_id, pdu);
    }
}

async fn set_up(state: &DistributionState, key: &Key, job: &Job) -> Option<Vec<u8>> {
    let gnb = job.node.gnb_id;
    let svc = key.0.service_id_u32();
    let known = state.lock().shared.get(key).and_then(|s| s.mbsmf.clone());
    let refused = match ask(state, key, job, known, false).await {
        Ok((mbsmf, response)) => match container(&response) {
            Some(("MBS_DIS_SETUP_RSP", transfer)) => {
                let mut inner = state.lock();
                let shared = inner.shared.entry(key.clone()).or_default();
                shared.mbsmf = Some(mbsmf);
                shared.nodes.retain(|(a, _)| *a != job.association_id);
                shared.nodes.push((job.association_id, job.node.clone()));
                log::info!(
                    "Multicast MBS session tmgi_svc={svc:#x}: NG-RAN node {gnb:#x} has shared \
                     delivery, one of {}",
                    shared.nodes.len()
                );
                return setup_response(key, transfer);
            }
            Some(("MBS_DIS_SETUP_FAIL", transfer)) => {
                let cause = nextgcore_ngap_gen::decode_contained::<
                    ngap_gen::MBS_DistributionSetupUnsuccessfulTransfer,
                >(&transfer);
                cause.ok().map(|t| (Some(transfer), t.cause))
            }
            _ => None,
        },
        Err(cause) => Some((None, cause)),
    };
    // An answer that cannot be used is one of a failed MB-SMF.
    let (transfer, cause) = refused.unwrap_or_else(|| (None, no_transport()));
    log::warn!(
        "Multicast MBS session tmgi_svc={svc:#x}: no shared delivery for NG-RAN node \
         {gnb:#x}, cause {cause:?}"
    );
    setup_failure(key, transfer, cause)
}

/// The node is not stored any more whatever the MB-SMF says, and the NGAP procedure has no
/// failure: the node has stopped to use the shared delivery.
async fn release(state: &DistributionState, key: &Key, job: &Job) -> Option<Vec<u8>> {
    let (known, last) = {
        let mut inner = state.lock();
        let shared = inner.shared.entry(key.clone()).or_default();
        shared.nodes.retain(|(a, _)| *a != job.association_id);
        let known = shared.mbsmf.clone();
        let last = shared.nodes.is_empty();
        if last {
            inner.shared.remove(key);
        }
        (known, last)
    };
    if let Err(cause) = ask(state, key, job, known, last).await {
        log::error!(
            "Multicast MBS session tmgi_svc={:#x}: the MB-SMF does not know that NG-RAN node \
             {:#x} ended its shared delivery: {cause:?}",
            key.0.service_id_u32(),
            job.node.gnb_id
        );
    }
    release_response(key)
}

/// Send the ContextUpdate for `job` to the MB-SMF that has the session: the one that is
/// `known`, else the first that does not answer 404. Returns it and its answer, or the
/// cause for the node.
async fn ask(
    state: &DistributionState,
    key: &Key,
    job: &Job,
    known: Option<MbSmf>,
    leave: bool,
) -> Result<(MbSmf, SbiResponse), ngap_gen::Cause> {
    let body = update_body(key, job, leave);
    let mut cause = ngap_gen::Cause::RadioNetwork(ngap_gen::CauseRadioNetwork(
        ngap_gen::CauseRadioNetwork::UNKNOWN_MBS_SESSION_ID,
    ));
    let mut asked = Vec::new();
    // The known one may have been replaced since.
    for discover in [false, true] {
        let candidates = if discover {
            mbsmfs(state, &key.0).await
        } else {
            known.iter().cloned().collect()
        };
        for mbsmf in candidates {
            if asked.contains(&mbsmf) {
                continue;
            }
            match send(&mbsmf, &body, &job.request.transfer).await {
                Ok(response) if response.is_success() => return Ok((mbsmf, response)),
                Ok(response) if response.status == 404 => {}
                Ok(response) => {
                    log::error!(
                        "MB-SMF {}:{} answered a ContextUpdate with {}",
                        mbsmf.0,
                        mbsmf.1,
                        response.status
                    );
                    cause = no_transport();
                }
                Err(e) => {
                    log::error!("MB-SMF {}:{} not reached: {e}", mbsmf.0, mbsmf.1);
                    cause = no_transport();
                }
            }
            asked.push(mbsmf);
        }
    }
    if asked.is_empty() {
        log::error!("No MB-SMF is known for a multicast MBS session");
        cause = no_transport();
    }
    Err(cause)
}

/// `ContextUpdateReqData` of an AMF (TS 29.532 Table 6.2.6.2.5-1).
fn update_body(key: &Key, job: &Job, leave: bool) -> Value {
    let kind = match job.request.procedure {
        Procedure::Setup => "MBS_DIS_SETUP_REQ",
        Procedure::Release => "MBS_DIS_REL_REQ",
    };
    let mut body = json!({
        "nfcInstanceId": nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Amf),
        "mbsSessionId": session_json(&key.0),
        "ranNodeId": job.node.json(),
        "n2MbsSmInfo": { "ngapIeType": kind, "ngapData": { "contentId": CONTENT_ID } },
    });
    if let Some(area) = key.1 {
        body["areaSessionId"] = json!(area);
    }
    if leave {
        body["leaveInd"] = json!(true);
    }
    body
}

/// `MbsSessionId` (TS 29.571).
fn session_json(tmgi: &Tmgi) -> Value {
    let [a, b, c] = tmgi.plmn_id;
    let plmn = PlmnId {
        mcc1: a & 0x0F,
        mcc2: a >> 4,
        mcc3: b & 0x0F,
        mnc1: c & 0x0F,
        mnc2: c >> 4,
        mnc3: b >> 4,
    };
    json!({ "tmgi": {
        "mbsServiceId": format!("{:06X}", tmgi.service_id_u32()),
        "plmnId": { "mcc": plmn.mcc(), "mnc": plmn.mnc() },
    } })
}

async fn send((host, port): &MbSmf, body: &Value, transfer: &[u8]) -> Result<SbiResponse, String> {
    let request = SbiRequest::post(format!("/{SERVICE}/v1/mbs-sessions/contexts/update"))
        .with_json_body(body)
        .map_err(|e| e.to_string())?
        .with_part(SbiPart::with_content(
            CONTENT_ID,
            nextgcore_sbi::constants::content_type::APPLICATION_NGAP,
            bytes::Bytes::copy_from_slice(transfer),
        ));
    crate::sbi_path::peer_client(NfType::Mbsmf, host, *port)
        .send_request(request)
        .await
        .map_err(|e| e.to_string())
}

/// The type and the content of the container in a `ContextUpdateRspData`.
fn container(response: &SbiResponse) -> Option<(&'static str, Vec<u8>)> {
    let body: Value = serde_json::from_str(response.http.content.as_deref()?).ok()?;
    let info = &body["n2MbsSmInfo"];
    let kind = ["MBS_DIS_SETUP_RSP", "MBS_DIS_SETUP_FAIL"]
        .into_iter()
        .find(|kind| info["ngapIeType"] == *kind)?;
    let id = info["ngapData"]["contentId"].as_str()?;
    let mut parts = response.http.parts.iter();
    let part = parts.find(|p| p.content_id.as_deref() == Some(id))?;
    (!part.data.is_empty()).then(|| (kind, part.data.to_vec()))
}

/// The MB-SMFs that may have the session `tmgi`, in the order to ask them (TS 23.247
/// §7.2.1.4 step 3). An NRF that does not know which one has it returns them all. The SCP does
/// not choose here (#2931): one MB-SMF has the session, and to find it several may be asked.
async fn mbsmfs(state: &DistributionState, tmgi: &Tmgi) -> Vec<MbSmf> {
    use nextgcore_sbi::nf_addressing::{service_host, service_port};
    use nextgcore_sbi::selection::{order_profiles, Among};
    let of_test = state.nrf.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let nrf = match of_test {
        Some(uri) => Some(uri),
        None => nextgcore_sbi::context::global_context().get_nrf_uri().await,
    };
    let client = nrf.and_then(|uri| {
        crate::sbi_path::capped_nrf_client(&uri, crate::sbi_path::MAX_NRF_RESPONSE_BODY)
    });
    let Some(client) = client else {
        return Vec::new();
    };
    let sessions = json!([session_json(tmgi)]).to_string();
    let path = format!(
        "/nnrf-disc/v1/nf-instances?target-nf-type=MB_SMF&requester-nf-type=AMF\
         &service-names={SERVICE}&mbs-session-id-list={}",
        nextgcore_sbi::uri_encode::encode_query_value(&sessions)
    );
    let found = match client.get(&path).await {
        Ok(rsp) if rsp.status == 200 => rsp.http.content,
        Ok(rsp) => {
            log::warn!(
                "The discovery of an MB-SMF was answered with {}",
                rsp.status
            );
            None
        }
        Err(e) => {
            log::warn!("The discovery of an MB-SMF failed: {e}");
            None
        }
    };
    let found: Value = found
        .and_then(|body| serde_json::from_str(&body).ok())
        .unwrap_or_default();
    let profiles = found["nfInstances"].as_array().cloned().unwrap_or_default();
    // The one that has the session is stored.
    order_profiles(&profiles, SERVICE, Among::ByCapacity)
        .into_iter()
        .filter_map(|profile| {
            let services = profile["nfServices"].as_array()?;
            let service = services.iter().find(|s| {
                let name = s["serviceName"].as_str();
                name.is_some_and(|n| n.eq_ignore_ascii_case(SERVICE))
            })?;
            let host = service_host(profile, Some(service))?;
            Some((host, service_port(Some(service)).unwrap_or(7777)))
        })
        .collect()
}

fn no_transport() -> ngap_gen::Cause {
    let unavailable = ngap_gen::CauseTransport::TRANSPORT_RESOURCE_UNAVAILABLE;
    ngap_gen::Cause::Transport(ngap_gen::CauseTransport(unavailable))
}

const REJECT: ngap_gen::Criticality = ngap_gen::Criticality(ngap_gen::Criticality::REJECT);
const IGNORE: ngap_gen::Criticality = ngap_gen::Criticality(ngap_gen::Criticality::IGNORE);

/// The entries of a message: the session, the area session when there is one, and `more`.
macro_rules! entries {
    ($entry:ident, $ie:ident, $key:expr, [$(($id:expr, $criticality:expr, $value:expr)),*]) => {{
        let entry = |id, criticality, value| ngap_gen::$entry {
            id: ngap_gen::ProtocolIE_ID(id),
            criticality,
            value,
        };
        let session = ngap_gen::$ie::Id_MBS_SessionID(generated_mbs_session_id(&$key.0));
        let mut all = vec![entry(ngap_gen::ID_MBS_SESSION_ID, REJECT, session)];
        if let Some(area) = $key.1 {
            let area = ngap_gen::$ie::Id_MBS_AreaSessionID(ngap_gen::MBS_AreaSessionID(area));
            all.push(entry(ngap_gen::ID_MBS_AREA_SESSION_ID, REJECT, area));
        }
        $(all.push(entry($id, $criticality, $value));)*
        all
    }};
}

fn encode(pdu: &ngap_gen::NGAP_PDU, message: &str) -> Option<Vec<u8>> {
    nextgcore_ngap_gen::encode(pdu)
        .map_err(|e| log::error!("failed to encode {message}: {e:?}"))
        .ok()
}

fn successful(
    procedure_code: u8,
    value: ngap_gen::SuccessfulOutcomeValue,
    message: &str,
) -> Option<Vec<u8>> {
    let pdu = ngap_gen::NGAP_PDU::SuccessfulOutcome(ngap_gen::SuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(procedure_code),
        criticality: REJECT,
        value,
    });
    encode(&pdu, message)
}

/// DISTRIBUTION SETUP RESPONSE (TS 38.413 §9.2.17.2).
fn setup_response(key: &Key, transfer: Vec<u8>) -> Option<Vec<u8>> {
    use ngap_gen::DistributionSetupResponseProtocolIEs_EntryValue as Ie;
    let transfer = Ie::Id_MBS_DistributionSetupResponseTransfer(
        ngap_gen::Id_MBS_DistributionSetupResponseTransfer(transfer),
    );
    let ies = entries!(
        DistributionSetupResponseProtocolIEs_Entry,
        DistributionSetupResponseProtocolIEs_EntryValue,
        key,
        [(
            ngap_gen::ID_MBS_DISTRIBUTION_SETUP_RESPONSE_TRANSFER,
            REJECT,
            transfer
        )]
    );
    let value = ngap_gen::SuccessfulOutcomeValue::Id_DistributionSetup(
        ngap_gen::DistributionSetupResponse {
            protocol_i_es: ngap_gen::DistributionSetupResponseProtocolIEs(ies),
        },
    );
    successful(
        ngap_gen::ID_DISTRIBUTION_SETUP,
        value,
        "DistributionSetupResponse",
    )
}

/// DISTRIBUTION SETUP FAILURE (TS 38.413 §9.2.17.3), with the MB-SMF's `transfer` or, when
/// there is none, one that says `cause`.
fn setup_failure(key: &Key, transfer: Option<Vec<u8>>, cause: ngap_gen::Cause) -> Option<Vec<u8>> {
    use ngap_gen::DistributionSetupFailureProtocolIEs_EntryValue as Ie;
    let own = || {
        nextgcore_ngap_gen::encode_contained(&ngap_gen::MBS_DistributionSetupUnsuccessfulTransfer {
            mbs_session_id: generated_mbs_session_id(&key.0),
            mbs_area_session_id: key.1.map(ngap_gen::MBS_AreaSessionID),
            cause: cause.clone(),
            criticality_diagnostics: None,
            ie_extensions: None,
        })
        .map_err(|e| log::error!("failed to encode a Setup Unsuccessful Transfer: {e:?}"))
        .ok()
    };
    let transfer = Ie::Id_MBS_DistributionSetupUnsuccessfulTransfer(
        ngap_gen::Id_MBS_DistributionSetupUnsuccessfulTransfer(transfer.or_else(own)?),
    );
    let ies = entries!(
        DistributionSetupFailureProtocolIEs_Entry,
        DistributionSetupFailureProtocolIEs_EntryValue,
        key,
        [
            (
                ngap_gen::ID_MBS_DISTRIBUTION_SETUP_UNSUCCESSFUL_TRANSFER,
                IGNORE,
                transfer
            ),
            (ngap_gen::ID_CAUSE, IGNORE, Ie::Id_Cause(cause))
        ]
    );
    let pdu = ngap_gen::NGAP_PDU::UnsuccessfulOutcome(ngap_gen::UnsuccessfulOutcome {
        procedure_code: ngap_gen::ProcedureCode(ngap_gen::ID_DISTRIBUTION_SETUP),
        criticality: REJECT,
        value: ngap_gen::UnsuccessfulOutcomeValue::Id_DistributionSetup(
            ngap_gen::DistributionSetupFailure {
                protocol_i_es: ngap_gen::DistributionSetupFailureProtocolIEs(ies),
            },
        ),
    });
    encode(&pdu, "DistributionSetupFailure")
}

/// DISTRIBUTION RELEASE RESPONSE (TS 38.413 §9.2.17.5).
fn release_response(key: &Key) -> Option<Vec<u8>> {
    let ies = entries!(
        DistributionReleaseResponseProtocolIEs_Entry,
        DistributionReleaseResponseProtocolIEs_EntryValue,
        key,
        []
    );
    let value = ngap_gen::SuccessfulOutcomeValue::Id_DistributionRelease(
        ngap_gen::DistributionReleaseResponse {
            protocol_i_es: ngap_gen::DistributionReleaseResponseProtocolIEs(ies),
        },
    );
    successful(
        ngap_gen::ID_DISTRIBUTION_RELEASE,
        value,
        "DistributionReleaseResponse",
    )
}
