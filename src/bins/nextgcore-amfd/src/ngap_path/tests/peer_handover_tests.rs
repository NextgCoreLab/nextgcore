//! #2839: a handover from another AMF, from its CreateUEContext to the UE's registration here.
//! The gNB's side is real NGAP; the SMFs, the UDM, the PCF, the NRF and the other AMF are HTTP
//! servers.

use super::context_transfer_tests::{bodies, peers, session, Calls, FLAKY_AT_UDM};
use super::handler_tests::{
    decode_sent, forget_amf_sessions, registration_accept_of, registration_accept_of_plain,
    update_registration_request, uplink_nas_transport, Sent,
};
use super::integrity_failure_tests::{protect_uplink, PcfEnv};
use super::nsac_area_tests::AreaNsacf;
use super::slice_selection_tests::{stand_in, update_request, NssfEnv, Serves};
use super::*;
use crate::namf_server::inter_amf_handover::create_ue_context_in;
use nextgcore_ngap_gen::generated as g;
use nextgcore_sbi::message::{SbiPart, SbiRequest, SbiResponse};
use serde_json::{json, Value};

const SOURCE_AMF: &str = "3fa85f64-5717-4562-b3fc-2c9632839011";
const OTHER_AMF: &str = "3fa85f64-5717-4562-b3fc-2c9632839012";
const TARGET: u64 = 28_390;
const GNB: u32 = 0x2_8390;
/// The RAN UE NGAP ID that the target gNB gives.
const RAN: u32 = 502;
const KAMF: [u8; 32] = [0xA1; 32];
const NH: [u8; 32] = [0xB2; 32];
const PREPARED_CAUSE: u64 = CauseRadioNetwork::HoTargetNotAllowed as u64;

use crate::ngap_types::CauseRadioNetwork;

struct Rig {
    server: NgapServer,
    smf_port: u16,
    steps: Arc<std::sync::Mutex<Vec<HoStep>>>,
    peers_port: u16,
    calls: Calls,
    nrf_uri: String,
    tais: Vec<crate::context::ServedTai>,
    _servers: [nextgcore_sbi::server::SbiServer; 3],
    _slices: Serves,
    _guamis: ServedGuamiGuard,
    _pcf: PcfEnv,
    _env: super::SmfEnvGuard,
    _ctx: tokio::sync::MutexGuard<'static, ()>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        ctx.served_tai = std::mem::take(&mut self.tais);
    }
}

/// An NRF that knows both AMFs.
async fn nrf() -> (nextgcore_sbi::server::SbiServer, String) {
    let handler = |request: SbiRequest| async move {
        let asked = request.http.params.get("target-nf-instance-id").cloned();
        let body = json!({
            "validityPeriod": 60,
            "nfInstances": [{ "nfInstanceId": asked, "nfType": "AMF" }],
        });
        SbiResponse::ok().with_json_body(&body).expect("json")
    };
    let (server, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(handler).await;
    (server, format!("http://127.0.0.1:{}", addr.port()))
}

async fn rig() -> Rig {
    let ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let _ = crate::namf_server::inter_amf_handover::take_asked();
    let (smf, smf_port, steps) = handover_smf().await;
    let (peers, peers_port, calls) = peers(false).await;
    let (nrf, nrf_uri) = nrf().await;
    let env = super::SmfEnvGuard::acquire(smf_port).await;
    let served = crate::context::ServedTai {
        list0: crate::context::Tai0List {
            plmn_id: PlmnId::new("001", "01"),
            tac: vec![1],
        },
        ..Default::default()
    };
    let tais = {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        std::mem::replace(&mut ctx.served_tai, vec![served])
    };
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), peers_port));
    server.ho_preparation_wait = Duration::from_secs(30);
    server.ho_command_wait = Duration::from_secs(30);
    seed_gnb_session_with_id(&server, TARGET, GNB).await;
    Rig {
        server,
        smf_port,
        steps,
        peers_port,
        calls,
        nrf_uri,
        tais,
        _servers: [smf, peers, nrf],
        _slices: Serves::set(&[SNssai { sst: 1, sd: None }]),
        _guamis: serve_only_local_guami(),
        _pcf: PcfEnv::set(peers_port),
        _env: env,
        _ctx: ctx,
    }
}

/// A RANStatusTransfer-TransparentContainer.
pub(super) fn ran_status() -> Vec<u8> {
    let count = g::COUNTValueForPDCP_SN12 {
        pdcp_sn12: g::COUNTValueForPDCP_SN12PDCP_SN12(17),
        hfn_pdcp_sn12: g::COUNTValueForPDCP_SN12HFN_PDCP_SN12(3),
        ie_extensions: None,
    };
    let container = g::RANStatusTransfer_TransparentContainer {
        dr_bs_subject_to_status_transfer_list: g::DRBsSubjectToStatusTransferList(vec![
            g::DRBsSubjectToStatusTransferItem {
                drb_id: g::DRB_ID(1),
                drb_status_ul: g::DRBStatusUL::DRBStatusUL12(g::DRBStatusUL12 {
                    ul_count_value: count.clone(),
                    receive_status_of_ul_pdcp_sd_us: None,
                    ie_extension: None,
                }),
                drb_status_dl: g::DRBStatusDL::DRBStatusDL12(g::DRBStatusDL12 {
                    dl_count_value: count,
                    ie_extension: None,
                }),
                ie_extension: None,
            },
        ]),
        ie_extensions: None,
    };
    nextgcore_ngap_gen::encode_contained(&container).expect("encodes")
}

fn supi(n: u64) -> String {
    format!("imsi-00101{n:010}")
}

/// The NGAP content `id`, as `N2InfoContent`.
fn part(id: &str) -> Value {
    json!({ "ngapIeType": "X", "ngapData": { "contentId": id } })
}

impl Rig {
    /// A `UeContextCreateData` for UE `n` with the PDU sessions `refs`, from PSI 1 on.
    fn body(&self, n: u64, refs: &[&str]) -> Value {
        let numbered = || (1u8..).zip(refs.iter());
        let contexts: Vec<Value> = numbered()
            .map(|(psi, sm_ref)| session(self.smf_port, psi, sm_ref, 1))
            .collect();
        let offered: Vec<Value> = numbered()
            .map(|(psi, _)| json!({ "pduSessionId": psi, "n2InfoContent": part("sm") }))
            .collect();
        json!({
            "ueContext": {
                "supi": supi(n),
                "pei": "imeisv-0000000028390001",
                "subUeAmbr": { "uplink": "100 Mbps", "downlink": "200 Mbps" },
                "pcfAmPolicyUri": format!(
                    "http://127.0.0.1:{}/npcf-am-policy-control/v1/policies/pol-{n}",
                    self.peers_port
                ),
                "seafData": {
                    "ngKsi": { "tsc": "NATIVE", "ksi": 3 },
                    "keyAmf": { "keyType": "KAMF", "keyVal": "a1".repeat(32) },
                    "nh": "b2".repeat(32),
                    "ncc": 5,
                },
                "mmContextList": [{
                    "accessType": "3GPP_ACCESS",
                    "nasSecurityMode":
                        { "integrityAlgorithm": "NIA2", "cipheringAlgorithm": "NEA0" },
                    "nasDownlinkCount": 7,
                    "nasUplinkCount": 4,
                    // NEA0 alone, so that the test can read the NAS messages.
                    "ueSecurityCapability": "LgSA4BAg",
                    "allowedNssai": [{ "sst": 1 }, { "sst": 9 }],
                }],
                "sessionContextList": contexts,
            },
            "targetId": {
                "ranNodeId": { "plmnId": { "mcc": "001", "mnc": "01" },
                               "gNbId": { "bitLength": 22, "gNBValue": format!("{GNB:06x}") } },
                "tai": { "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000001" },
            },
            "sourceToTargetData": part("container"),
            "pduSessionList": offered,
            "n2NotifyUri": format!("http://127.0.0.1:{}/n2-notify/token-{n}", self.peers_port),
            "ngapCause": { "group": 0, "value": 16 },
        })
    }

    /// `body` as a CreateUEContext of `amf`, answered while the NGAP task runs. The answer, if
    /// there is one before the target gNB has got a HANDOVER REQUEST, or that request.
    async fn ask(&mut self, amf: &str, body: &Value) -> Asked {
        let id = body["ueContext"]["supi"].as_str().unwrap_or("none");
        let binary = |id: &str, data: &'static [u8]| {
            let kind = nextgcore_sbi::constants::content_type::APPLICATION_NGAP;
            SbiPart::with_content(id, kind, bytes::Bytes::from_static(data))
        };
        let mut request = SbiRequest::put(format!("/namf-comm/v1/ue-contexts/{id}"))
            .with_json_body(body)
            .expect("json")
            .with_part(binary("container", b"\x01\x02"))
            .with_part(binary("sm", b"\x03\x04"));
        request.oauth2_subject = Some(amf.to_string());
        let (id, nrf_uri) = (id.to_string(), self.nrf_uri.clone());
        let answer = tokio::spawn(async move {
            create_ue_context_in(&id, &request, Some(&nrf_uri), false).await
        });
        let mut sent = Vec::new();
        for _ in 0..500 {
            self.turn().await;
            sent.extend(take_sent_ngap(&mut self.server));
            let request = sent.iter().find_map(|(at, pdu)| {
                let request = handover_request(pdu)?;
                assert_eq!(*at, TARGET);
                Some(request)
            });
            if request.is_some() || answer.is_finished() {
                return Asked {
                    answer,
                    request,
                    sent,
                };
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("neither an answer nor a HANDOVER REQUEST");
    }

    async fn turn(&mut self) {
        self.server.process_peer_handovers().await;
        drive_sbi(&mut self.server).await;
    }

    async fn turns_until(&mut self, what: &str, so: impl Fn(&Rig) -> bool) {
        for _ in 0..500 {
            self.turn().await;
            if so(self) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("never: {what}");
    }

    /// A handover of UE `n` with `refs` that the gNB admits as a whole: its AMF UE NGAP ID.
    async fn prepared(&mut self, n: u64, refs: &[&str]) -> u64 {
        let body = self.body(n, refs);
        let asked = self.ask(SOURCE_AMF, &body).await;
        let id = asked.request.as_ref().expect("a HANDOVER REQUEST").ue;
        let admitted: Vec<_> = (1u8..=refs.len() as u8).map(|p| (p, vec![0xAA])).collect();
        self.gnb_admits(id, &admitted).await;
        assert_eq!(asked.answer().await.status, 201);
        id
    }

    async fn gnb_admits(&mut self, id: u64, admitted: &[(u8, Vec<u8>)]) {
        let ack = handover_ack_pdu(id, RAN, admitted);
        let handled = self
            .server
            .handle_handover_request_acknowledge(TARGET, &ack);
        handled.await.expect("handled");
        self.turn().await;
    }

    async fn arrives(&mut self, id: u64) {
        let notify = handover_notify_pdu(id, RAN);
        let handled = self.server.handle_handover_notify(TARGET, &notify).await;
        handled.expect("handled");
        self.turn().await;
    }

    /// ReleaseUEContext for UE `n` from `amf`: status and cause.
    async fn release(&mut self, amf: Option<&str>, n: u64) -> (u16, String) {
        let body = json!({ "ngapCause": { "group": 0, "value": 5 } });
        self.post(amf, n, "release", &body, Vec::new()).await
    }

    /// The RAN status `container` for UE `n` from `amf`: status and cause.
    async fn status(&mut self, amf: Option<&str>, n: u64, container: &[u8]) -> (u16, String) {
        let mut content = part("status");
        content["ngapIeType"] = json!("RAN_STATUS_TRANS_CONTAINER");
        let body = json!({ "n2InfoContainer": {
            "n2InformationClass": "RAN",
            "ranInfo": { "n2InfoContent": content },
        }});
        let container = container.to_vec();
        self.post(amf, n, "n1-n2-messages", &body, container).await
    }

    async fn post(
        &mut self,
        amf: Option<&str>,
        n: u64,
        what: &str,
        body: &Value,
        binary: Vec<u8>,
    ) -> (u16, String) {
        let path = format!("/namf-comm/v1/ue-contexts/{}/{what}", supi(n));
        let kind = nextgcore_sbi::constants::content_type::APPLICATION_NGAP;
        let mut request = SbiRequest::post(path)
            .with_json_body(body)
            .expect("json")
            .with_part(SbiPart::with_content("status", kind, binary.into()));
        request.oauth2_subject = amf.map(str::to_string);
        let answer = tokio::spawn(crate::namf_server::namf_request_handler(request));
        while !answer.is_finished() {
            self.turn().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let answer = answer.await.expect("answered");
        let cause = json_of(&answer)["cause"].as_str().unwrap_or("").to_string();
        (answer.status, cause)
    }

    fn steps(&self, state: &str) -> Vec<(String, String)> {
        let steps = ho_steps_in(&self.steps.lock().expect("steps"), state);
        steps.into_iter().map(|(r, _, cause)| (r, cause)).collect()
    }

    /// Nothing of UE `id` is left, and the target gNB was told so when it knew the UE.
    fn is_gone(&mut self, id: u64, what: &str) {
        assert!(!self.server.ue_auth_state.contains(id), "{what}");
        assert!(self.server.peer_handovers.is_empty(), "{what}");
        assert!(!self.server.sm_context_refs.keys().any(|(ue, _)| *ue == id));
        assert!(!self.server.handover_target_assoc.contains_key(&id));
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        assert!(ctx.sess_list_for_ue(id).is_empty(), "{what}");
    }

    fn end(&mut self, id: u64) {
        self.server.forget_ue(id);
        forget_amf_sessions(id);
    }
}

struct Asked {
    answer: tokio::task::JoinHandle<SbiResponse>,
    request: Option<Request>,
    sent: Vec<(u64, Vec<u8>)>,
}

impl Asked {
    async fn answer(self) -> SbiResponse {
        let answer = tokio::time::timeout(Duration::from_secs(5), self.answer).await;
        answer.expect("answered").expect("no panic")
    }

    /// The NGAP cause of the 403 it is answered with.
    async fn refusal(self, what: &str) -> u64 {
        let answer = self.answer().await;
        assert_eq!(answer.status, 403, "{what}");
        let body = json_of(&answer);
        assert_eq!(body["error"]["cause"], "HANDOVER_FAILURE", "{what}: {body}");
        assert_eq!(body["ngapCause"]["group"], 0, "{what}: {body}");
        assert_eq!(body.get("targetToSourceFailureData"), None, "{what}");
        assert!(answer.http.parts.is_empty(), "{what}");
        body["ngapCause"]["value"].as_u64().expect("a cause")
    }
}

fn json_of(answer: &SbiResponse) -> Value {
    let content = answer.http.content.as_deref().unwrap_or("null");
    serde_json::from_str(content).expect("json")
}

/// What a HANDOVER REQUEST has.
struct Request {
    ue: u64,
    ncc: u8,
    nh: Vec<u8>,
    /// The New Security Context Indicator.
    is_new: bool,
    nas_container: Option<Vec<u8>>,
    container: Vec<u8>,
    slices: usize,
    sessions: Vec<(u8, Vec<u8>)>,
}

fn handover_request(pdu: &[u8]) -> Option<Request> {
    let g::NGAP_PDU::InitiatingMessage(m) = nextgcore_ngap_gen::decode(pdu).ok()? else {
        return None;
    };
    let g::InitiatingMessageValue::Id_HandoverResourceAllocation(request) = m.value else {
        return None;
    };
    let mut got = Request {
        ue: 0,
        ncc: 0,
        nh: Vec::new(),
        is_new: false,
        nas_container: None,
        container: Vec::new(),
        slices: 0,
        sessions: decoded_handover_request_transfers(pdu).unwrap_or_default(),
    };
    use g::HandoverRequestProtocolIEs_EntryValue as Ie;
    for ie in request.protocol_i_es.0 {
        match ie.value {
            Ie::Id_AMF_UE_NGAP_ID(id) => got.ue = id.0,
            Ie::Id_SecurityContext(c) => {
                got.ncc = c.next_hop_chaining_count.0;
                got.nh = c.next_hop_nh.0.into_vec();
            }
            Ie::Id_SourceToTarget_TransparentContainer(c) => got.container = c.0,
            Ie::Id_NewSecurityContextInd(_) => got.is_new = true,
            Ie::Id_NASC(c) => got.nas_container = Some(c.0),
            Ie::Id_AllowedNSSAI(l) => got.slices = l.0.len(),
            _ => {}
        }
    }
    Some(got)
}

/// `nas` with the uplink NAS COUNT `count`, protected by the UE with the keys of [`KAMF`].
fn protected(nas: &[u8], count: u8) -> Vec<u8> {
    protected_with(&KAMF, nas, count)
}

/// The same with the keys of `kamf`.
fn protected_with(kamf: &[u8; 32], nas: &[u8], count: u8) -> Vec<u8> {
    let key = nextgcore_crypt::kdf::nextgcore_kdf_nas_5gs(2, 2, kamf);
    let mut data = vec![count];
    data.extend_from_slice(nas);
    let up = nas_security::direction::UPLINK;
    let mac =
        nas_security::nas_mac_calculate(2, &key, u32::from(count), ACCESS_TYPE_3GPP, up, &data);
    let mut out = vec![0x7E, security_header::INTEGRITY_PROTECTED];
    out.extend_from_slice(&mac);
    out.extend_from_slice(&data);
    out
}

/// The NAS messages for UE `id` among what was sent.
fn nas_for(server: &mut NgapServer, id: u64) -> Vec<Vec<u8>> {
    let sent = take_sent_ngap(server);
    let nas = sent.iter().filter_map(|(_, pdu)| match decode_sent(pdu) {
        Sent::DownlinkNas {
            amf_ue_ngap_id,
            nas_pdu,
        } if amf_ue_ngap_id == id => Some(nas_pdu),
        _ => None,
    });
    nas.collect()
}

/// The whole way: the gNB gets the {NH, NCC} of the other AMF, the other AMF the transfers of the
/// SMFs, and with the HANDOVER NOTIFY everybody learns who serves the UE. Its registration update
/// is accepted under the context it came with.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_comes_from_another_amf_2839() {
    let mut rig = rig().await;
    let n = 28_390_001;
    let mut body = rig.body(n, &["keep-1", "keep-2"]);
    body["ueContext"]["eventSubscriptionList"] = json!([{
        "eventList": [{ "type": "LOCATION_REPORT" }],
        "eventNotifyUri": "http://127.0.0.1:9/notify/2839",
        "notifyCorrelationId": "corr-2839",
        "nfId": "3fa85f64-5717-4562-b3fc-2c9632839099",
        "supi": supi(n),
    }]);
    let subscriptions = || {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.event_subscriptions_targeting_ue(crate::event_targets::EventUe::by_supi(Some(&supi(n))))
            .len()
    };
    let asked = rig.ask(SOURCE_AMF, &body).await;
    let request = asked.request.as_ref().expect("a HANDOVER REQUEST");
    let id = request.ue;
    assert_eq!((request.ncc, &request.nh[..]), (5, &NH[..]), "as received");
    assert!(!request.is_new && request.nas_container.is_none());
    assert_eq!(request.container, [1, 2]);
    assert_eq!(request.slices, 1, "SST 9 is not served here");
    let of = |psi: u8| (psi, ho_request_transfer_for(&format!("keep-{psi}")));
    assert_eq!(request.sessions, [of(1), of(2)]);
    let kept = &rig.server.peer_handovers[&id].ue_context;
    assert!(kept["supi"].is_string() && kept.get("seafData").is_none());
    // TS 29.502 §5.2.2.3.4.2: the SMFs learn to which AMF the UE goes.
    let me = amf_instance_id();
    let preparing = [("keep-1", &me), ("keep-2", &me)].map(|(r, me)| (r.to_string(), me.clone()));
    assert_eq!(rig.steps("PREPARING"), preparing);
    // The other AMF serves the UE: nothing finds it here, and nobody was told.
    assert!(rig.server.ue_auth_state.find_by_supi(&supi(n)).is_none());
    assert_eq!(
        (rig.calls.lock().expect("calls").len(), subscriptions()),
        (0, 0)
    );

    rig.gnb_admits(id, &[(1, vec![0xAA]), (2, vec![0xAB])])
        .await;
    let answer = asked.answer().await;
    assert_eq!(answer.status, 201);
    let location = format!("/namf-comm/v1/ue-contexts/{}", supi(n));
    assert_eq!(answer.http.get_header("location"), Some(&location));
    let created = json_of(&answer);
    assert_eq!(created["ueContext"], json!({ "supi": supi(n) }), "no keys");
    assert!(created.get("failedSessionList").is_none());
    let data = |content: &Value| {
        let id = content["ngapData"]["contentId"].as_str().expect("an ID");
        let mut parts = answer.http.parts.iter();
        let part = parts.find(|p| p.content_id.as_deref() == Some(id));
        part.expect("the part").data.to_vec()
    };
    assert_eq!(data(&created["targetToSourceData"]), [0xC0, 0xFE]);
    for psi in [1, 2] {
        let item = &created["pduSessionList"][psi - 1];
        assert_eq!(item["pduSessionId"], psi);
        assert_eq!(item["n2InfoContent"]["ngapIeType"], "HANDOVER_CMD");
        let wanted = ho_command_transfer_for(&format!("keep-{psi}"));
        assert_eq!(data(&item["n2InfoContent"]), wanted);
    }
    assert!(rig.server.ue_auth_state.find_by_supi(&supi(n)).is_none());
    // #3567: the UDM has the registration of the other AMF.
    let turn = |rig: &Rig| {
        let turn = super::udm_restoration::turn_of;
        rig.server.ue_auth_state.with_mut(id, |ue| turn(ue))
    };
    use super::udm_restoration::Turn;
    assert_eq!(turn(&rig), Some(Turn::Never));

    rig.server.handover_source_hold = Duration::from_secs(5);
    rig.arrives(id).await;
    let (found, ue) = rig
        .server
        .ue_auth_state
        .find_by_supi(&supi(n))
        .expect("here");
    assert_eq!(
        (found, ue.association_id, ue.ran_ue_ngap_id),
        (id, TARGET, RAN)
    );
    assert!(ue.registered && ue.secure_exchange && ue.amf_ue.security_context_available);
    let releases = rig.server.pending_source_releases.len();
    assert_eq!(releases, 0, "the source gNB is the other AMF's");
    assert_eq!(subscriptions(), 1);
    let completed: Vec<_> = rig.steps("COMPLETED").into_iter().map(|(r, _)| r).collect();
    assert_eq!(completed, ["keep-1", "keep-2"]);
    // Each SMF is told of this AMF before it is told that the handover is complete.
    for sm_ref in ["keep-1", "keep-2"] {
        let steps = rig.steps.lock().expect("steps");
        let of_it = steps.iter().filter(|s| s.0 == sm_ref).map(|s| s.1.as_str());
        let of_it: Vec<&str> = of_it.collect();
        assert_eq!(
            of_it,
            ["PREPARING", "PREPARED", "", "COMPLETED"],
            "{sm_ref}"
        );
    }
    let told = bodies(&rig.calls, &format!("/n2-notify/token-{n}"));
    assert_eq!(
        told,
        [json!({ "n2NotifySubscriptionId": supi(n), "notifyReason": "HANDOVER_COMPLETED" })]
    );
    let at_udm = bodies(&rig.calls, "/registrations/amf-3gpp-access");
    assert_eq!(at_udm.len(), 1);
    assert_eq!(at_udm[0]["amfInstanceId"], json!(amf_instance_id()));
    // #3567: from now on it is a registration of this AMF, with its time.
    assert_eq!(turn(&rig), Some(Turn::Now));
    assert!(ue_of(&rig, id).udm_synchronization.at.is_some());
    assert_eq!(
        bodies(&rig.calls, &format!("/policies/pol-{n}/update")).len(),
        1
    );
    let am_data = ue_of(&rig, id).am_data.clone().expect("read at the UDM");
    assert!(am_data["nssai"].is_object());

    // A second HANDOVER NOTIFY changes nothing.
    take_sent_ngap(&mut rig.server);
    rig.arrives(id).await;
    let sent = take_sent_ngap(&mut rig.server);
    assert!(matches!(
        decode_sent(&sent[0].1),
        Sent::ErrorIndication { .. }
    ));
    assert_eq!(
        bodies(&rig.calls, &format!("/n2-notify/token-{n}")).len(),
        1
    );

    // The 5G-GUTI in it is of the other AMF.
    let update = crate::gmm_build::registration_type::MOBILITY_UPDATING;
    let update = protected(&update_registration_request(update, None, None), 5);
    let uplink = uplink_nas_transport(id, RAN, &update);
    let handled = rig
        .server
        .handle_uplink_nas_transport(TARGET, &uplink)
        .await;
    handled.expect("handled");
    rig.server.settle_steps().await;
    drive_sbi(&mut rig.server).await;
    let nas = nas_for(&mut rig.server, id);
    assert_eq!(nas.len(), 1, "the Accept, and no authentication: {nas:x?}");
    let accept = registration_accept_of(&nas[0]);
    assert!(accept.guti.is_some(), "a 5G-GUTI of this AMF");
    assert!(accept.tai_list.is_some());
    assert_eq!(
        ue_of(&rig, id).next_guti.amf_set_id,
        local_guami().amf_id.set
    );
    // So no configuration update follows.
    rig.server.clock_override = Some(Instant::now() + Duration::from_secs(6));
    rig.turn().await;
    assert_eq!(nas_for(&mut rig.server, id).len(), 0);
    rig.end(id);
}

fn ue_of(rig: &Rig, id: u64) -> AmfUe {
    rig.server.ue_auth_state.get(id).expect("the UE").amf_ue
}

/// The new cell can be in the registration area that the UE has: it does not register then, and
/// gets a 5G-GUTI and a registration area of this AMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_does_not_register_gets_a_guti_2839() {
    use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
    let mut rig = rig().await;
    let id = rig.prepared(28_390_010, &["keep-1"]).await;
    rig.arrives(id).await;
    assert!(nas_for(&mut rig.server, id).is_empty(), "it has its time");
    rig.server.clock_override = Some(Instant::now() + Duration::from_secs(6));
    rig.turn().await;
    let nas = nas_for(&mut rig.server, id);
    assert_eq!(nas.len(), 1);
    assert_eq!(nas[0][6], 7, "the downlink NAS COUNT goes on");
    let command = parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&nas[0][7..]));
    let Ok(FiveGmmMessage::ConfigurationUpdateCommand(command)) = command else {
        panic!("a CONFIGURATION UPDATE COMMAND: {command:?}");
    };
    assert!(command.guti.is_some() && command.tai_list.is_some());
    rig.turn().await;
    assert!(nas_for(&mut rig.server, id).is_empty(), "once");
    rig.end(id);
}

/// The command for a UE that does not register stays due until it was sent: another NAS
/// message can wait for its answer, and the gNB's association can fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_guti_of_an_arrived_ue_stays_due_2839() {
    let mut rig = rig().await;
    let start = Instant::now();
    let at = |rig: &mut Rig, ms: u64| {
        rig.server.clock_override = Some(start + Duration::from_millis(ms));
    };
    let id = rig.prepared(28_390_011, &["keep-1"]).await;
    rig.arrives(id).await;
    let waits = NasRetx {
        timer: NasProcTimer::T3560,
        deadline: start + Duration::from_secs(600),
        retries: 0,
        ngap_pdu: vec![0x00],
        nas: RetxNas::Plain,
    };
    let set = |rig: &Rig, retx| rig.server.ue_auth_state.with_mut(id, |s| s.retx = retx);
    set(&rig, Some(waits));
    at(&mut rig, 6_000);
    rig.turn().await;
    assert!(nas_for(&mut rig.server, id).is_empty(), "not into another");
    set(&rig, None);

    rig.server.fail_next_sends = 1;
    rig.turn().await;
    assert_eq!(rig.server.fail_next_sends, 0, "tried");
    assert!(nas_for(&mut rig.server, id).is_empty());
    at(&mut rig, 6_900);
    rig.turn().await;
    assert!(nas_for(&mut rig.server, id).is_empty(), "not at once");
    at(&mut rig, 7_100);
    rig.turn().await;
    assert_eq!(nas_for(&mut rig.server, id).len(), 1);
    assert!(ue_of(&rig, id).next_guti.tmsi != 0);
    at(&mut rig, 9_000);
    rig.turn().await;
    assert!(nas_for(&mut rig.server, id).is_empty(), "once");
    assert!(rig.server.peer_handovers.is_empty());
    rig.end(id);
}

/// A restriction in the subscription data counts also for a UE that does not register, so a
/// UDM that fails once is asked again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_subscription_of_an_arrived_ue_is_read_again_2839() {
    let mut rig = rig().await;
    let n: u64 = FLAKY_AT_UDM.parse().expect("a number");
    let id = rig.prepared(n, &["keep-1"]).await;
    rig.arrives(id).await;
    rig.turns_until("the subscription data", |rig| {
        let ue = ue_of(rig, id);
        ue.am_data.is_some() && ue.smf_select_data.is_some()
    })
    .await;
    let reads = bodies(&rig.calls, &format!("/{}/am-data", supi(n)));
    assert_eq!(reads.len(), 2);
    rig.end(id);
}

/// Between its arrival and its first 5G-GUTI of this AMF a UE cannot be paged: the 5G-S-TMSI
/// would be 0. The SMF is told so, and the UE is not looked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_without_a_guti_of_this_amf_is_not_paged_2839() {
    let mut rig = rig().await;
    let _map = crate::context::PAGING_MAP_TEST_LOCK.lock().await;
    let _strategy = crate::test_support::PAGING_STRATEGY_LOCK.lock().await;
    let n = 28_390_013;
    let id = rig.prepared(n, &["keep-1"]).await;
    rig.arrives(id).await;
    let page = || {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.paging_find(id)
    };
    let transfer = |skip: bool| {
        let body = json!({
            "pduSessionId": 1,
            "skipInd": skip,
            "n2InfoContainer": {
                "n2InformationClass": "SM",
                "smInfo": {
                    "pduSessionId": 1,
                    "n2InfoContent": {
                        "ngapIeType": if skip { "PDU_RES_REL_CMD" } else { "PDU_RES_SETUP_REQ" },
                        "ngapData": { "contentId": "sm" },
                    },
                },
            },
        });
        let kind = nextgcore_sbi::constants::content_type::APPLICATION_NGAP;
        let path = format!("/namf-comm/v1/ue-contexts/{}/n1-n2-messages", supi(n));
        let request = SbiRequest::post(path)
            .with_json_body(&body)
            .expect("json")
            .with_part(SbiPart::with_content(
                "sm",
                kind,
                bytes::Bytes::from_static(&[0x00, 0x1D, 0x00, 0x03]),
            ));
        crate::namf_server::namf_request_handler(request)
    };
    rig.server.ue_auth_state.with_mut(id, |s| s.cm_idle = true);
    assert_eq!(ue_of(&rig, id).current_guti.tmsi, 0);
    assert!(!crate::namf_server::ue_pageable(&ue_of(&rig, id)));
    let answer = transfer(false).await;
    let cause = json_of(&answer)["error"]["cause"].clone();
    assert_eq!((answer.status, cause), (504, json!("UE_NOT_REACHABLE")));
    // A release that needs no page is accepted as for every idle UE.
    let answer = transfer(true).await;
    let cause = json_of(&answer)["cause"].clone();
    assert_eq!(
        (answer.status, cause),
        (200, json!("N1_MSG_NOT_TRANSFERRED"))
    );
    assert!(page().is_none());

    // A transfer that was accepted while the UE was connected.
    let ue = ue_of(&rig, id);
    let told = crate::namf_server::failure_notifications_on_this_thread();
    rig.server.page_for_queued_downlink(
        &ue,
        crate::context::PendingConnectedDownlink {
            amf_ue_ngap_id: id,
            pdu_session_id: 1,
            n1: None,
            n2: crate::context::ConnectedN2::Setup(None),
            failure_notify_uri: Some("http://127.0.0.1:9/failed".to_string()),
            n1_only: false,
        },
    );
    assert!(page().is_none());
    let told_now = crate::namf_server::failure_notifications_on_this_thread();
    assert_eq!(told_now, told + 1);

    // It is not in connection: the command for it is given up.
    rig.server.clock_override = Some(Instant::now() + Duration::from_secs(6));
    rig.turn().await;
    assert!(nas_for(&mut rig.server, id).is_empty());

    // With a command under way the 5G-GUTI in it names the UE.
    rig.server.ue_auth_state.with_mut(id, |s| {
        s.amf_ue.next_guti = super::guti_from(&super::local_guami(), 0x2839_0013);
    });
    assert_eq!(transfer(false).await.status, 202);
    assert_eq!(page().expect("a page").tmsi, 0x2839_0013);
    {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.paging_remove(id);
    }

    // Nor is it paged to be deregistered: that is done here.
    rig.server
        .ue_auth_state
        .with_mut(id, |s| s.amf_ue.next_guti = Default::default());
    rig.server.hold_deregistration(id, false, None);
    rig.server.process_held_deregistrations().await;
    assert!(page().is_none());
    assert!(!rig.server.ue_auth_state.contains(id));
    rig.end(id);
}

/// Refused before the target gNB is asked, with the cause for the source gNB. Nothing stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_this_amf_cannot_take_is_refused_2839() {
    let mut rig = rig().await;
    let n = 28_390_020;
    // The same UE is connected here.
    let connected = 28_390_021;
    let mut state = UeNasContext::new(connected, 9, TARGET, false);
    state.amf_ue.supi = Some(supi(connected));
    state.registered = true;
    rig.server.ue_auth_state.insert(connected, state);
    let unknown_target = CauseRadioNetwork::UnknownTargetId as u64;
    let slice = CauseRadioNetwork::SliceNotSupported as u64;
    let failed = CauseRadioNetwork::HoFailureInTarget5gcNgranNodeOrTargetSystem as u64;
    for (what, refs, member, value, cause) in [
        (
            "another gNB",
            "keep-1",
            "/targetId/ranNodeId/gNbId/gNBValue",
            json!("028391"),
            unknown_target,
        ),
        (
            "another TAI",
            "keep-1",
            "/targetId/tai/tac",
            json!("000002"),
            PREPARED_CAUSE,
        ),
        (
            "a changed K_AMF whose NCC is not 0",
            "keep-1",
            "/ueContext/seafData/keyAmfChangeInd",
            json!(true),
            PREPARED_CAUSE,
        ),
        (
            "a derived K_AMF without a new AS key",
            "keep-1",
            "/ueContext/seafData/keyAmfHDerivationInd",
            json!(true),
            PREPARED_CAUSE,
        ),
        (
            "a UE with NIA0 only",
            "keep-1",
            "/ueContext/mmContextList",
            json!([{
                "accessType": "3GPP_ACCESS",
                "nasSecurityMode":
                    { "integrityAlgorithm": "NIA0", "cipheringAlgorithm": "NEA0" },
                "nasDownlinkCount": 7,
                "nasUplinkCount": 4,
                "ueSecurityCapability": "LgSAgAAA",
                "allowedNssai": [{ "sst": 1 }],
            }]),
            PREPARED_CAUSE,
        ),
        (
            "no slice",
            "keep-1",
            "/ueContext/mmContextList/0/allowedNssai",
            json!([{ "sst": 9 }]),
            slice,
        ),
        (
            "the slice of its session",
            "keep-1",
            "/ueContext/sessionContextList/0/sNssai",
            json!({ "sst": 9 }),
            slice,
        ),
        (
            "no SUPI",
            "keep-1",
            "/ueContext/supi",
            Value::Null,
            PREPARED_CAUSE,
        ),
        (
            "a connected UE",
            "keep-1",
            "/ueContext/supi",
            json!(supi(connected)),
            PREPARED_CAUSE,
        ),
        ("its SMF", "noprep-1", "/ngapCause/value", json!(1), failed),
    ] {
        let mut body = rig.body(n, &[refs]);
        let (parent, name) = member.rsplit_once('/').expect("a pointer");
        body.pointer_mut(parent).expect("there")[name] = value;
        let asked = rig.ask(SOURCE_AMF, &body).await;
        assert!(asked.request.is_none(), "{what}: the gNB is not asked");
        assert!(asked.sent.is_empty(), "{what}");
        assert_eq!(asked.refusal(what).await, cause, "{what}");
        assert!(rig.server.peer_handovers.is_empty(), "{what}");
        let ours = |s: &UeNasContext| {
            s.from_amf == peer_handover::FromAmf::Prepared
                && [n, connected]
                    .map(supi)
                    .contains(s.amf_ue.supi.as_ref().expect("a SUPI"))
        };
        let left = rig.server.ue_auth_state.count_matching(ours);
        assert_eq!(left, 0, "{what}");
        assert!(rig.server.sm_context_refs.is_empty(), "{what}");
    }
    // Neither of the two that a caller without an identity could name.
    for (id, tls) in [(None, false), (Some(SOURCE_AMF), true)] {
        let mut request = SbiRequest::put("/namf-comm/v1/ue-contexts/x");
        request.http.content = Some("{".to_string());
        request.oauth2_subject = id.map(str::to_string);
        let answer = create_ue_context_in("x", &request, Some(&rig.nrf_uri), tls).await;
        assert_eq!(answer.status, 403, "before the body is read");
    }
    assert!(
        rig.calls.lock().expect("calls").is_empty(),
        "nobody else is told"
    );
    rig.end(connected);
}

/// The sessions that do not come along: each is named with its transfer, and the ones that this
/// AMF cannot serve are the other AMF's to release.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn some_sessions_stay_behind_2839() {
    let mut rig = rig().await;
    let n = 28_390_030;
    let refs = ["keep-1", "refuse-2", "nocmd-3", "slice-4", "keep-5"];
    let mut body = rig.body(n, &refs);
    body["ueContext"]["sessionContextList"][3]["sNssai"] = json!({ "sst": 9 });
    let sessions = body["pduSessionList"].as_array_mut().expect("a list");
    sessions.push(json!({ "pduSessionId": 6, "n2InfoContent": part("sm") }));
    let asked = rig.ask(SOURCE_AMF, &body).await;
    let request = asked.request.as_ref().expect("a HANDOVER REQUEST");
    let id = request.ue;
    let offered: Vec<u8> = request.sessions.iter().map(|(psi, _)| *psi).collect();
    assert_eq!(offered, [1, 3, 5]);
    // The gNB has no room for PSI 5.
    rig.gnb_admits(id, &[(1, vec![0xAA]), (3, vec![0xAC])])
        .await;
    let answer = asked.answer().await;
    assert_eq!(answer.status, 201);
    let created = json_of(&answer);
    let ids = |list: &Value| -> Vec<u64> {
        let list = list.as_array().expect("a list").iter();
        list.map(|s| s["pduSessionId"].as_u64().expect("an ID"))
            .collect()
    };
    assert_eq!(ids(&created["pduSessionList"]), [1]);
    assert_eq!(ids(&created["failedSessionList"]), [2, 3, 4, 5, 6]);
    for failed in created["failedSessionList"].as_array().expect("a list") {
        assert_eq!(failed["n2InfoContent"]["ngapIeType"], "HANDOVER_PREP_FAIL");
    }
    rig.arrives(id).await;
    let told = bodies(&rig.calls, &format!("/n2-notify/token-{n}"));
    assert_eq!(told[0]["toReleaseSessionList"], json!([4, 6]));
    assert_eq!(
        rig.steps("up:DEACTIVATED").len(),
        3,
        "2, 3 and 5 stay, without a user plane"
    );
    // The UE hears with its registration that 4 and 6 are gone (#4089).
    let update = crate::gmm_build::registration_type::MOBILITY_UPDATING;
    let update = update_registration_request(update, None, None);
    let nas = rig.sends(id, &update, 5).await;
    let status = registration_accept_of(&nas[0]).pdu_session_status;
    assert_eq!(
        status.map(|s| s.psi),
        Some(1 << 1 | 1 << 2 | 1 << 3 | 1 << 5)
    );
    rig.end(id);
}

/// The target gNB refuses: its cause goes to the other AMF, and the SMFs are told. The idle record
/// that this AMF has of the UE stays, and is replaced when the UE does arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_of_the_gnb_is_passed_on_2839() {
    let mut rig = rig().await;
    let n = 28_390_040;
    let mut idle = UeNasContext::new(n, 9, TARGET, false);
    idle.amf_ue.supi = Some(supi(n));
    (idle.registered, idle.cm_idle) = (true, true);
    rig.server.ue_auth_state.insert(n, idle);
    let body = rig.body(n, &["keep-1"]);
    let asked = rig.ask(SOURCE_AMF, &body).await;
    let id = asked.request.as_ref().expect("a HANDOVER REQUEST").ue;
    let cause = CauseRadioNetwork::NoRadioResourcesAvailableInTargetCell;
    let failure = crate::gnb_pdus::handover_failure(&crate::ngap_types::HandoverFailure {
        amf_ue_ngap_id: id,
        cause: crate::ngap_types::Cause::RadioNetwork(cause),
        failure_container: Some(vec![0xC1, 0, 0xFE]),
        criticality_diagnostics: None,
    });
    let handled = rig.server.handle_handover_failure(TARGET, &failure).await;
    handled.expect("handled");
    rig.turn().await;
    let answer = asked.answer().await;
    let body = json_of(&answer);
    assert_eq!(body["ngapCause"]["value"], cause as u64);
    // TS 29.518 Table 6.1.6.2.43-1: what the gNB has for the other one goes along (#2692).
    let given = &body["targetToSourceFailureData"];
    assert_eq!(given["ngapIeType"], "TAR_TO_SRC_FAIL_CONTAINER");
    let parts = &answer.http.parts;
    assert_eq!(parts.len(), 1);
    assert_eq!(
        given["ngapData"]["contentId"].as_str(),
        parts[0].content_id.as_deref()
    );
    assert_eq!(parts[0].data[..], [0xC1, 0, 0xFE]);
    let told = ("keep-1".to_string(), "HO_FAILURE".to_string());
    assert_eq!(rig.steps("CANCELLED"), [told]);
    rig.is_gone(id, "refused");
    assert_eq!(
        rig.server.ue_auth_state.find_by_supi(&supi(n)).map(|f| f.0),
        Some(n)
    );

    let id = rig.prepared(n, &["keep-1"]).await;
    rig.arrives(id).await;
    let held = rig.server.ue_auth_state.find_all_by_supi(&supi(n));
    assert_eq!(held.iter().map(|(id, _)| *id).collect::<Vec<_>>(), [id]);
    rig.end(id);
}

/// A context with which no HANDOVER REQUEST can be made: the SMFs are told, and the other AMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_cannot_be_made_ends_the_handover_2839() {
    let mut rig = rig().await;
    let n = 28_390_045;
    let mut body = rig.body(n, &["keep-1"]);
    // More than a BitRate of TS 38.413 §9.3.1.4 can be.
    body["ueContext"]["subUeAmbr"] = json!({ "uplink": "9000 Tbps", "downlink": "9000 Tbps" });
    let asked = rig.ask(SOURCE_AMF, &body).await;
    assert!(asked.request.is_none());
    assert_eq!(asked.answer().await.status, 403);
    drive_sbi(&mut rig.server).await;
    let told = ("keep-1".to_string(), "HO_FAILURE".to_string());
    assert_eq!(rig.steps("CANCELLED"), [told]);
    assert!(rig.server.peer_handovers.is_empty());
}

/// The UE Context Release Command for UE `id` that the target gNB got.
fn released_at_gnb(rig: &mut Rig, id: u64) -> bool {
    let sent = take_sent_ngap(&mut rig.server);
    sent.iter()
        .any(|(at, pdu)| *at == TARGET && decoded_release_command(pdu).is_some_and(|c| c.0 == id))
}

/// The other AMF gives the handover up, before its request is answered and after. Nobody else
/// can, and not when the UE is here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_source_amf_gives_the_handover_up_2839() {
    let mut rig = rig().await;
    let n = 28_390_050;
    assert_eq!(
        rig.release(Some(SOURCE_AMF), n).await,
        (404, "CONTEXT_NOT_FOUND".into())
    );

    let body = rig.body(n, &["keep-1"]);
    let asked = rig.ask(SOURCE_AMF, &body).await;
    let id = asked.request.as_ref().expect("a HANDOVER REQUEST").ue;
    assert_eq!(rig.release(Some(SOURCE_AMF), n).await.0, 204);
    let cancelled = CauseRadioNetwork::HandoverCancelled as u64;
    assert_eq!(asked.refusal("released").await, cancelled);
    assert!(released_at_gnb(&mut rig, id));
    rig.is_gone(id, "released before the answer");
    // The answer of the gNB crosses that.
    rig.gnb_admits(id, &[(1, vec![0xAA])]).await;
    rig.is_gone(id, "and a late one");

    let id = rig.prepared(n, &["keep-1"]).await;
    for amf in [Some(OTHER_AMF), None] {
        assert_eq!(rig.release(amf, n).await, (403, "UNSPECIFIED".into()));
    }
    assert!(rig.server.ue_auth_state.contains(id));
    rig.steps.lock().expect("steps").clear();
    assert_eq!(rig.release(Some(SOURCE_AMF), n).await.0, 204);
    rig.turn().await;
    let told = ("keep-1".to_string(), "HO_CANCEL".to_string());
    assert_eq!(rig.steps("CANCELLED"), [told]);
    assert!(released_at_gnb(&mut rig, id));
    rig.is_gone(id, "released after the answer");
    rig.arrives(id).await;
    rig.is_gone(id, "a late HANDOVER NOTIFY");
    assert!(rig.calls.lock().expect("calls").is_empty());

    let id = rig.prepared(n, &["keep-1"]).await;
    rig.arrives(id).await;
    let release = rig.release(Some(SOURCE_AMF), n).await;
    assert_eq!(release, (403, "UNSPECIFIED".into()), "it is in service");
    assert!(rig.server.ue_auth_state.contains(id));
    rig.end(id);
}

/// A gNB that does not answer, and a UE that does not arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handover_from_another_amf_has_an_end_2839() {
    let mut rig = rig().await;
    let n = 28_390_060;
    let start = Instant::now();
    rig.server.clock_override = Some(start);
    let body = rig.body(n, &["keep-1"]);
    let asked = rig.ask(SOURCE_AMF, &body).await;
    let id = asked.request.as_ref().expect("a HANDOVER REQUEST").ue;
    rig.server.clock_override = Some(start + Duration::from_millis(3900));
    rig.turn().await;
    assert!(!asked.answer.is_finished());
    rig.server.clock_override = Some(start + Duration::from_secs(4));
    rig.turn().await;
    let expiry = CauseRadioNetwork::TngrelocprepExpiry as u64;
    assert_eq!(asked.refusal("no answer").await, expiry);
    assert!(released_at_gnb(&mut rig, id));
    rig.is_gone(id, "the gNB does not answer");

    rig.server.clock_override = Some(start);
    let id = rig.prepared(n, &["keep-1"]).await;
    rig.server.clock_override = Some(start + Duration::from_secs(19));
    rig.turn().await;
    assert!(rig.server.ue_auth_state.contains(id));
    rig.server.clock_override = Some(start + Duration::from_secs(20));
    rig.turn().await;
    assert!(released_at_gnb(&mut rig, id));
    rig.is_gone(id, "the UE does not arrive");

    // The requester does not wait any more.
    let asked = rig.ask(SOURCE_AMF, &body).await;
    let id = asked.request.as_ref().expect("a HANDOVER REQUEST").ue;
    asked.answer.abort();
    let gone = move |rig: &Rig| !rig.server.ue_auth_state.contains(id);
    rig.turns_until("given up", gone).await;
    rig.is_gone(id, "nobody waits");
}

/// The same AMF asks again: only the new handover counts. Another AMF cannot take it over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_request_for_the_ue_2839() {
    let mut rig = rig().await;
    let n = 28_390_070;
    let body = rig.body(n, &["keep-1"]);
    let first = rig.prepared(n, &["keep-1"]).await;
    let other = rig.ask(OTHER_AMF, &body).await;
    assert_eq!(other.refusal("another AMF").await, PREPARED_CAUSE);
    assert!(rig.server.ue_auth_state.contains(first));

    let again = rig.ask(SOURCE_AMF, &body).await;
    let second = again.request.as_ref().expect("a HANDOVER REQUEST").ue;
    assert_ne!(first, second);
    let releases = |(_, pdu): &(u64, Vec<u8>)| decoded_release_command(pdu).map(|c| c.0);
    assert_eq!(again.sent.iter().find_map(releases), Some(first));
    assert!(!rig.server.ue_auth_state.contains(first));
    rig.gnb_admits(second, &[(1, vec![0xAA])]).await;
    assert_eq!(again.answer().await.status, 201);
    rig.arrives(second).await;
    assert!(rig.server.ue_auth_state.find_by_supi(&supi(n)).is_some());
    rig.end(second);
}

/// The PDCP status of the source gNB goes on to the target gNB, under the ID the target gave.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ran_status_goes_to_the_target_gnb_2839() {
    let mut rig = rig().await;
    let n = 28_390_080;
    let status = ran_status();
    let source = Some(SOURCE_AMF);
    assert_eq!(rig.status(source, n, &status).await.0, 404, "no such UE");
    let id = rig.prepared(n, &["keep-1"]).await;
    take_sent_ngap(&mut rig.server);
    assert_eq!(rig.status(Some(OTHER_AMF), n, &status).await.0, 403);
    assert_eq!(rig.status(source, n, b"").await.0, 400);
    assert_eq!(
        rig.status(source, n, &[0xFF]).await.0,
        404,
        "no such container"
    );
    assert!(take_sent_ngap(&mut rig.server).is_empty());
    let initiated = (200, "N1_N2_TRANSFER_INITIATED".to_string());
    assert_eq!(rig.status(source, n, &status).await, initiated);
    let wanted = crate::amf_pdus::handover::downlink_ran_status_transfer(id, RAN, &status);
    assert_eq!(take_sent_ngap(&mut rig.server), [(TARGET, wanted)]);
    rig.end(id);
}

/// With `amf.inter_amf_handover` off nobody hands a UE over to this AMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_switch_is_off_2839() {
    let mut rig = rig().await;
    let set = |on: bool| {
        let ctx = crate::context::amf_self();
        ctx.write()
            .unwrap_or_else(|e| e.into_inner())
            .inter_amf_handover = on;
    };
    set(false);
    let body = rig.body(28_390_090, &["keep-1"]);
    let asked = rig.ask(SOURCE_AMF, &body).await;
    set(true);
    assert!(asked.request.is_none());
    let answer = asked.answer().await;
    assert_eq!(answer.status, 403);
    assert_eq!(json_of(&answer)["error"]["cause"], "HANDOVER_FAILURE");
}

/// #3578: a UE comes with a derived K_AMF, with a new K_AMF that its gNB has no key of, or with
/// NAS algorithms that are not allowed here. The target gNB gets what the UE needs, and both
/// sides go on with the same keys and NAS COUNTs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_comes_with_another_nas_security_context_3578() {
    use nextgcore_crypt::kdf;
    let mut rig = rig().await;
    // The K_AMF that the UE has, and its downlink NAS COUNT at the other AMF.
    let (of_ue, count) = ([0xA0u8; 32], 7u8);
    let hex = |key: &[u8]| key.iter().map(|o| format!("{o:02x}")).collect::<String>();
    for (n, derived, new_as_key, nia) in [
        (28_390_070u64, true, true, "NIA2"),
        (28_390_071, true, true, "NIA0"),
        (28_390_072, false, true, "NIA2"),
        (28_390_073, false, true, "NIA0"),
        (28_390_074, false, false, "NIA0"),
    ] {
        let what = format!("derived {derived}, new AS key {new_as_key}, {nia}");
        // The other AMF.
        let kamf = match derived {
            true => kdf::nextgcore_kdf_kamf_prime(&of_ue, 1, u32::from(count)),
            false => of_ue,
        };
        let kgnb = kdf::nextgcore_kdf_kgnb_and_kn3iwf(&kamf, u32::MAX, 1);
        let mut body = rig.body(n, &["keep-1"]);
        let context = &mut body["ueContext"];
        context["seafData"]["keyAmf"]["keyVal"] = json!(hex(&kamf));
        context["mmContextList"][0]["nasSecurityMode"]["integrityAlgorithm"] = json!(nia);
        if new_as_key {
            context["seafData"]["nh"] = json!(hex(&kgnb));
            context["seafData"]["ncc"] = json!(0);
            context["seafData"]["keyAmfChangeInd"] = json!(true);
        }
        if derived {
            context["seafData"]["keyAmfHDerivationInd"] = json!(true);
        }
        let asked = rig.ask(SOURCE_AMF, &body).await;
        let request = asked.request.as_ref().expect("a HANDOVER REQUEST");
        let id = request.ue;
        assert_eq!(request.is_new, new_as_key, "{what}");
        let pair = match new_as_key {
            true => (0, &kgnb),
            false => (5, &NH),
        };
        assert_eq!((request.ncc, &request.nh[..]), (pair.0, &pair.1[..]));

        // The UE reads the container.
        let changed = derived || nia == "NIA0";
        assert_eq!(request.nas_container.is_some(), changed, "{what}");
        let key = kdf::nextgcore_kdf_nas_5gs(2, 2, &kamf);
        let down = nas_security::direction::DOWNLINK;
        if let Some(container) = &request.nas_container {
            let content = [0x02, u8::from(derived) << 4 | 3, count];
            let mac = nas_security::nas_mac_calculate(2, &key, u32::MAX, 1, down, &content);
            assert_eq!(container[..], [&mac[..], &content[..]].concat(), "{what}");
        }
        let (up_count, down_count) = match (derived, changed) {
            (true, _) => (0, 1),
            (false, true) => (5, count + 1),
            (false, false) => (5, count),
        };

        rig.gnb_admits(id, &[(1, vec![0xAA])]).await;
        assert_eq!(asked.answer().await.status, 201, "{what}");
        rig.arrives(id).await;
        let ue = ue_of(&rig, id);
        assert_eq!((ue.kamf, ue.as_kamf), (kamf, None), "{what}");
        let stored = match new_as_key {
            true => (1, kdf::nextgcore_kdf_nh_gnb(&kamf, &kgnb)),
            false => (5, NH),
        };
        assert_eq!((ue.nhcc, ue.nh), stored, "{what}");

        // Its first messages in both directions.
        take_sent_ngap(&mut rig.server);
        let update = crate::gmm_build::registration_type::MOBILITY_UPDATING;
        let update = update_registration_request(update, None, None);
        let uplink = uplink_nas_transport(id, RAN, &protected_with(&kamf, &update, up_count));
        let handled = rig.server.handle_uplink_nas_transport(TARGET, &uplink);
        handled.await.expect("handled");
        rig.server.settle_steps().await;
        drive_sbi(&mut rig.server).await;
        let nas = nas_for(&mut rig.server, id);
        assert_eq!(nas.len(), 1, "{what}: {nas:x?}");
        assert!(registration_accept_of(&nas[0]).guti.is_some(), "{what}");
        assert_eq!(nas[0][6], down_count, "{what}");
        let count = u32::from(down_count);
        let mac = nas_security::nas_mac_calculate(2, &key, count, 1, down, &nas[0][6..]);
        assert_eq!(nas[0][2..6], mac, "{what}");
        rig.end(id);
    }
}

/// #3985, TS 33.501 §6.7.1.2, §6.9.2.3.3: a UE that comes with NIA1 and NEA1 gets the first
/// algorithms of this AMF. The NAS container names them, and the first message after the handover
/// is under their keys. The gNB gets its keys as they came: they do not depend on NAS algorithms.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_algorithms_change_with_the_handover_3985() {
    let mut rig = rig().await;
    let (up_count, down_count) = (5u32, 8u32);
    // The capability of the UE, and what it uses after the handover.
    for (n, capability, nea) in [
        (28_390_085u64, "LgTg4BAg", 2u8),
        // It has NEA0 alone, which it used before.
        (28_390_086, "LgSA4BAg", 0),
    ] {
        let mut body = rig.body(n, &["keep-1"]);
        let mm = &mut body["ueContext"]["mmContextList"][0];
        let before = if nea == 0 { "NEA0" } else { "NEA1" };
        mm["nasSecurityMode"] =
            json!({ "integrityAlgorithm": "NIA1", "cipheringAlgorithm": before });
        mm["ueSecurityCapability"] = json!(capability);
        let asked = rig.ask(SOURCE_AMF, &body).await;
        let request = asked.request.as_ref().expect("a HANDOVER REQUEST");
        let id = request.ue;
        assert!(!request.is_new);
        assert_eq!((request.ncc, &request.nh[..]), (5, &NH[..]));

        // The UE has its own K_AMF, and learns the algorithms from the container.
        let container = request.nas_container.as_deref().expect("a NAS container");
        let mut ue = AmfUe::new(1, 1);
        ue.access_type = ACCESS_TYPE_3GPP;
        ue.selected_enc_algorithm = container[4] >> 4;
        ue.selected_int_algorithm = container[4] & 0x0F;
        assert_eq!(
            (ue.selected_int_algorithm, ue.selected_enc_algorithm),
            (2, nea)
        );
        let key =
            |kind, algorithm| nextgcore_crypt::kdf::nextgcore_kdf_nas_5gs(kind, algorithm, &KAMF);
        ue.knas_int = key(2, 2);
        ue.knas_enc = key(1, nea);
        let down = nas_security::direction::DOWNLINK;
        let mac = |count, data: &[u8]| {
            nas_security::nas_mac_calculate(2, &key(2, 2), count, ACCESS_TYPE_3GPP, down, data)
        };
        assert_eq!(container[..4], mac(u32::MAX, &container[4..]));

        rig.gnb_admits(id, &[(1, vec![0xAA])]).await;
        assert_eq!(asked.answer().await.status, 201);
        rig.arrives(id).await;
        take_sent_ngap(&mut rig.server);

        let update = crate::gmm_build::registration_type::MOBILITY_UPDATING;
        let update = update_registration_request(update, None, None);
        let ciphered = security_header::INTEGRITY_PROTECTED_AND_CIPHERED;
        // A message under the algorithms from before is not taken.
        let mut old = ue.clone();
        old.selected_int_algorithm = 1;
        old.knas_int = key(2, 1);
        let status = vec![0x7E, 0x00, message_type::GMM_STATUS, 0x6F];
        for (sender, message, is_taken) in [(&old, status, false), (&ue, update, true)] {
            let nas = protect_uplink(sender, &message, ciphered, up_count);
            let uplink = uplink_nas_transport(id, RAN, &nas);
            let handled = rig.server.handle_uplink_nas_transport(TARGET, &uplink);
            handled.await.expect("handled");
            rig.server.settle_steps().await;
            drive_sbi(&mut rig.server).await;
            let count = ue_of(&rig, id).ul_count;
            assert_eq!(count == up_count, is_taken, "uplink NAS COUNT {count}");
        }
        let nas = nas_for(&mut rig.server, id);
        let accept = nas.last().expect("an answer");
        assert_eq!(accept[1], ciphered);
        assert_eq!(accept[2..6], mac(down_count, &accept[6..]));
        let mut plain = accept[7..].to_vec();
        nas_security::nas_encrypt(
            nea,
            &ue.knas_enc,
            down_count,
            ACCESS_TYPE_3GPP,
            down,
            &mut plain,
        );
        assert!(registration_accept_of_plain(&plain).guti.is_some());
        rig.end(id);
    }
}

/// #3578: the gNB refuses a UE with a new K_AMF. Nothing of it is left, and it can come again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_ue_leaves_no_new_key_3578() {
    let mut rig = rig().await;
    let n = 28_390_075;
    let mut body = rig.body(n, &["keep-1"]);
    body["ueContext"]["seafData"]["ncc"] = json!(0);
    body["ueContext"]["seafData"]["keyAmfChangeInd"] = json!(true);
    body["ueContext"]["seafData"]["keyAmfHDerivationInd"] = json!(true);
    let asked = rig.ask(SOURCE_AMF, &body).await;
    let id = asked.request.as_ref().expect("a HANDOVER REQUEST").ue;
    assert_eq!(rig.release(Some(SOURCE_AMF), n).await.0, 204);
    rig.is_gone(id, "released");
    asked.answer.abort();
    // Now without.
    let asked = rig.ask(SOURCE_AMF, &rig.body(n, &["keep-1"])).await;
    let request = asked.request.as_ref().expect("a HANDOVER REQUEST");
    assert!(!request.is_new && request.nas_container.is_none());
    assert_eq!((request.ncc, &request.nh[..]), (5, &NH[..]));
    let id = request.ue;
    assert_eq!(rig.release(Some(SOURCE_AMF), n).await.0, 204);
    rig.is_gone(id, "released");
}

/// #3008, TS 23.502 §4.2.11.2a: the first registration of the UE here tells the NSACF of the
/// area that it had the slice at the other AMF. The next one does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nsacf_learns_that_the_ue_had_the_slice_3008() {
    let mut rig = rig().await;
    let s2 = SNssai { sst: 2, sd: None };
    let _both = Serves::set(&[SNssai { sst: 1, sd: None }, s2.clone()]);
    let nsacf = AreaNsacf::start().await;
    let n = 28_393_008;
    let id = rig.prepared(n, &["area-1"]).await;
    rig.arrives(id).await;
    assert_eq!(nsacf.increases(), []);
    rig.server.ue_auth_state.with_mut(id, |ue| {
        let subscribed = json!([{ "sst": 1 }, { "sst": 2 }]);
        ue.amf_ue.am_data = Some(json!({ "nssai": { "defaultSingleNssais": subscribed } }));
    });
    let mobility = crate::gmm_build::registration_type::MOBILITY_UPDATING;
    let s1 = SNssai { sst: 1, sd: None };
    for (count, requested, expected) in [
        (5, vec![s1.clone(), s2], vec![(1, true), (2, false)]),
        (7, vec![s1], vec![(1, false)]),
    ] {
        let update = update_request(mobility, Some(&requested), None, None);
        let uplink = uplink_nas_transport(id, RAN, &protected(&update, count));
        let handled = rig.server.handle_uplink_nas_transport(TARGET, &uplink);
        handled.await.expect("handled");
        rig.server.settle_steps().await;
        drive_sbi(&mut rig.server).await;
        assert_eq!(nsacf.increases(), expected, "NAS COUNT {count}");

        let complete = [0x7E, 0, message_type::REGISTRATION_COMPLETE];
        let uplink = uplink_nas_transport(id, RAN, &protected(&complete, count + 1));
        let handled = rig.server.handle_uplink_nas_transport(TARGET, &uplink);
        handled.await.expect("handled");
        // The update names this 5G-GUTI.
        let guti = parse_registration_request_pdu(&update).and_then(|r| r.guti);
        rig.server.ue_auth_state.with_mut(id, |ue| {
            ue.amf_ue.current_guti = guti.expect("a 5G-GUTI");
        });
    }
    rig.end(id);
}

/// The CONFIGURATION UPDATE COMMAND in `nas`.
fn command_of(nas: &[u8]) -> nextgcore_nas::fiveg::message::ConfigurationUpdateCommand {
    use nextgcore_nas::fiveg::message::{parse_5gmm_message, FiveGmmMessage};
    match parse_5gmm_message(&mut bytes::Bytes::copy_from_slice(&nas[7..])) {
        Ok(FiveGmmMessage::ConfigurationUpdateCommand(command)) => command,
        other => panic!("a CONFIGURATION UPDATE COMMAND: {other:?}"),
    }
}

const BOTH: [SNssai; 2] = [SNssai { sst: 1, sd: None }, SNssai { sst: 2, sd: None }];

impl Rig {
    /// UE `n` has arrived with both slices and a session on each, and its subscription is read.
    async fn arrives_with_both_slices(&mut self, n: u64) -> u64 {
        self.arrives_with_both_slices_as(n, supi(n), [1, 2]).await
    }

    async fn arrives_with_both_slices_as(
        &mut self,
        n: u64,
        supi: String,
        [one, two]: [u8; 2],
    ) -> u64 {
        assert!(supi.contains(super::context_transfer_tests::CHANGED_AT_UDM));
        let mut body = self.body(n, &["keep-1", "keep-2"]);
        let context = &mut body["ueContext"];
        context["supi"] = supi.into();
        context["mmContextList"][0]["allowedNssai"] = json!([{ "sst": one }, { "sst": two }]);
        context["sessionContextList"][0]["sNssai"] = json!({ "sst": one });
        context["sessionContextList"][1]["sNssai"] = json!({ "sst": two });
        let asked = self.ask(SOURCE_AMF, &body).await;
        let id = asked.request.as_ref().expect("a HANDOVER REQUEST").ue;
        let admitted = [(1, vec![0xAA]), (2, vec![0xAB])];
        self.gnb_admits(id, &admitted).await;
        assert_eq!(asked.answer().await.status, 201);
        self.arrives(id).await;
        let is_read = |rig: &Rig| ue_of(rig, id).am_data.is_some();
        self.turns_until("the subscription data", is_read).await;
        self.go_on(id).await;
        id
    }

    /// What UE `id` gets for the change of its slices.
    async fn go_on(&mut self, id: u64) -> Vec<Vec<u8>> {
        for _ in 0..4 {
            self.server.process_slice_changes().await;
            self.turn().await;
        }
        nas_for(&mut self.server, id)
    }

    async fn sends(&mut self, id: u64, nas: &[u8], count: u8) -> Vec<Vec<u8>> {
        let uplink = uplink_nas_transport(id, RAN, &protected(nas, count));
        let handled = self.server.handle_uplink_nas_transport(TARGET, &uplink);
        handled.await.expect("handled");
        self.server.settle_steps().await;
        self.turn().await;
        nas_for(&mut self.server, id)
    }

    fn acknowledgements(&self, n: u64) -> Vec<Value> {
        bodies(
            &self.calls,
            &format!("/{}/am-data/subscribed-snssais-ack", supi(n)),
        )
    }
}

fn sessions_of(id: u64) -> Vec<u8> {
    let ctx = crate::context::amf_self();
    let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
    let mut sessions: Vec<u8> = ctx.sess_list_for_ue(id).iter().map(|s| s.psi).collect();
    sessions.sort_unstable();
    sessions
}

/// #3960: a UE that does not register is told of a change that the UDM still marks, in the
/// command with its 5G-GUTI. It keeps the slices that it had at the other AMF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_arrived_ue_is_told_of_the_change_of_its_slices_3960() {
    let mut rig = rig().await;
    let _both = Serves::set(&BOTH);
    let n = 28_390_600;
    let id = rig.arrives_with_both_slices(n).await;
    assert!(nas_for(&mut rig.server, id).is_empty(), "it has its time");
    rig.server.clock_override = Some(Instant::now() + Duration::from_secs(6));
    let nas = rig.go_on(id).await;
    assert_eq!(nas.len(), 1, "one command: {nas:02x?}");
    let command = command_of(&nas[0]);
    assert!(command.guti.is_some() && command.tai_list.is_some());
    assert_eq!(command.network_slicing_indication, Some(1));
    let configured = command.configured_nssai.expect("configured");
    assert_eq!(configured.s_nssai_list.len(), 2);
    assert_eq!(command.rejected_nssai, None);
    assert_eq!(ue_of(&rig, id).allowed_nssai, BOTH);
    assert!(rig.acknowledgements(n).is_empty(), "not answered yet");

    let complete = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMPLETE];
    assert!(rig.sends(id, &complete, 5).await.is_empty());
    let is_acknowledged = |rig: &Rig| !rig.acknowledgements(n).is_empty();
    rig.turns_until("the acknowledgement", is_acknowledged)
        .await;
    let time = json!({ "provisioningTime": "2026-12-30T08:00:01Z" });
    assert_eq!(rig.acknowledgements(n), [time]);
    assert!(rig.go_on(id).await.is_empty(), "once");
    assert_eq!(sessions_of(id), [1, 2]);
    rig.end(id);
}

/// Without a mark, a slice that the UE has and that is not subscribed is a change. The UE loses
/// it, and its session on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_arrived_ue_loses_a_slice_that_is_gone_3960() {
    let mut rig = rig().await;
    let _both = Serves::set(&BOTH);
    let n = 28_390_601;
    let id = rig.arrives_with_both_slices(n).await;
    rig.server.clock_override = Some(Instant::now() + Duration::from_secs(6));
    let nas = rig.go_on(id).await;
    assert_eq!(nas.len(), 1, "one command: {nas:02x?}");
    let command = command_of(&nas[0]);
    assert_eq!(command.network_slicing_indication, Some(1));
    assert_eq!(command.rejected_nssai, Some(vec![0x10, 2]));
    assert_eq!(ue_of(&rig, id).allowed_nssai, BOTH[..1]);
    let released = |rig: &Rig| {
        let mut steps = rig.steps("");
        steps.retain(|(_, cause)| cause == "REL_DUE_TO_SUBSCRIPTION_CHANGE");
        steps
    };
    assert_eq!(released(&rig), [], "until it has answered");
    let complete = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMPLETE];
    rig.sends(id, &complete, 5).await;
    rig.go_on(id).await;
    let of_gone = ("keep-2".into(), "REL_DUE_TO_SUBSCRIPTION_CHANGE".into());
    assert_eq!(released(&rig), [of_gone]);
    assert!(rig.acknowledgements(n).is_empty(), "the UDM has no mark");
    rig.end(id);
}

/// A UE of another PLMN keeps a slice that its subscription does not name: it is allowed the
/// slices of this PLMN, which the NSSF can have mapped to those of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_arrived_roamer_keeps_its_mapped_slices_3960() {
    let mut rig = rig().await;
    let _both = Serves::set(&BOTH);
    let n = 28_390_601;
    let roamer = format!("imsi-99970{n:010}");
    let id = rig.arrives_with_both_slices_as(n, roamer, [1, 2]).await;
    rig.server.clock_override = Some(Instant::now() + Duration::from_secs(6));
    let nas = rig.go_on(id).await;
    assert_eq!(nas.len(), 1, "only its 5G-GUTI: {nas:02x?}");
    let command = command_of(&nas[0]);
    assert_eq!(command.network_slicing_indication, None);
    assert_eq!(command.rejected_nssai, None);
    let complete = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMPLETE];
    rig.sends(id, &complete, 5).await;
    rig.go_on(id).await;
    assert_eq!(ue_of(&rig, id).allowed_nssai, BOTH);
    assert_eq!(sessions_of(id), [1, 2]);
    rig.end(id);
}

/// #4003: a UE of another PLMN whose slices the UDM marks gets the command with its mapped
/// slices, by the answer of the NSSF. It keeps them and its sessions, and the UDM gets the
/// acknowledgement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_arrived_roamer_is_told_of_a_change_with_its_mapped_slices_4003() {
    let mut rig = rig().await;
    let mapped = [5, 6].map(|sst| SNssai { sst, sd: None });
    let _served = Serves::set(&mapped);
    let allowed =
        |sst, home| json!({ "allowedSnssai": { "sst": sst }, "mappedHomeSnssai": { "sst": home } });
    let answer = json!({ "allowedNssaiList": [{
        "allowedSnssaiList": [allowed(5, 1), allowed(6, 2)], "accessType": "3GPP_ACCESS",
    }]});
    let (_nssf, port, asked) = stand_in(Value::Null, Some(answer)).await;
    let _nssf_env = NssfEnv::set(port);
    let n = 28_390_603;
    let roamer = format!("imsi-99970{n:010}");
    let id = rig
        .arrives_with_both_slices_as(n, roamer.clone(), [5, 6])
        .await;
    rig.server.clock_override = Some(Instant::now() + Duration::from_secs(6));
    let nas = rig.go_on(id).await;
    assert_eq!(nas.len(), 1, "one command: {nas:02x?}");
    let command = command_of(&nas[0]);
    assert_eq!(command.network_slicing_indication, Some(1));
    assert_eq!(command.rejected_nssai, None);
    let configured = command.configured_nssai.expect("a Configured NSSAI");
    let configured = configured.s_nssai_list.iter();
    let configured: Vec<_> = configured.map(|s| (s.sst, s.mapped_hplmn_sst)).collect();
    assert_eq!(configured, [(5, Some(1)), (6, Some(2))]);
    let selections = std::mem::take(&mut asked.lock().expect("asked").selections);
    let home = json!({ "mcc": "999", "mnc": "70" });
    assert_eq!(selections[0].get("home-plmn-id"), Some(&home));

    let complete = [0x7E, 0, message_type::CONFIGURATION_UPDATE_COMPLETE];
    rig.sends(id, &complete, 5).await;
    rig.go_on(id).await;
    assert_eq!(ue_of(&rig, id).allowed_nssai, mapped);
    assert_eq!(sessions_of(id), [1, 2]);
    let ack = format!("/{roamer}/am-data/subscribed-snssais-ack");
    let is_told = |rig: &Rig| !bodies(&rig.calls, &ack).is_empty();
    rig.turns_until("the acknowledgement", is_told).await;
    rig.end(id);
}

/// #4011: the other AMF says which slices of the home PLMN those of a roamer stand for. So one
/// that is gone from its subscription is a change, and the question to the NSSF has the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_arrived_roamer_has_its_mapping_4011() {
    let mut rig = rig().await;
    let mapped = [5, 6].map(|sst| SNssai { sst, sd: None });
    let _served = Serves::set(&mapped);
    let n = 28_390_604;
    let mut body = rig.body(n, &["keep-1"]);
    let context = &mut body["ueContext"];
    context["supi"] = format!("imsi-99970{n:010}").into();
    let mm = &mut context["mmContextList"][0];
    mm["allowedNssai"] = json!([{ "sst": 5 }, { "sst": 6 }]);
    mm["nssaiMappingList"] = json!([
        { "mappedSnssai": { "sst": 5 }, "hSnssai": { "sst": 1 } },
        { "mappedSnssai": { "sst": 6 }, "hSnssai": { "sst": 2, "sd": "00000A" } },
    ]);
    context["sessionContextList"][0]["sNssai"] = json!({ "sst": 5 });
    let asked = rig.ask(SOURCE_AMF, &body).await;
    let id = asked.request.as_ref().expect("a HANDOVER REQUEST").ue;
    rig.gnb_admits(id, &[(1, vec![0xAA])]).await;
    assert_eq!(asked.answer().await.status, 201);
    let ue = ue_of(&rig, id);
    let home = mapped
        .each_ref()
        .map(|s| crate::slice_mapping::home_slice(&ue, s));
    let second = SNssai {
        sst: 2,
        sd: Some(0xA),
    };
    assert_eq!(home, [Some(SNssai { sst: 1, sd: None }), Some(second)]);

    let data = |list: Value| json!({ "nssai": { "defaultSingleNssais": list } });
    for (list, is_change) in [
        (json!([{ "sst": 1 }, { "sst": 2, "sd": "00000A" }]), false),
        (json!([{ "sst": 1 }]), true),
    ] {
        let mut state = rig.server.ue_auth_state.get(id).expect("the UE");
        state.amf_ue.am_data = Some(data(list));
        assert_eq!(state.arrived_with_a_slice_change(), is_change);
    }
    rig.end(id);
}

/// A UE that registers in its time gets no command before that, and is told once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_arrived_ue_that_registers_is_told_once_3960() {
    let mut rig = rig().await;
    let _both = Serves::set(&BOTH);
    let n = 28_390_602;
    let id = rig.arrives_with_both_slices(n).await;
    let update = crate::gmm_build::registration_type::MOBILITY_UPDATING;
    let update = update_registration_request(update, None, None);
    let mut nas = rig.sends(id, &update, 5).await;
    assert_eq!(nas.len(), 1, "the Accept");
    let accept = registration_accept_of(&nas.remove(0));
    assert!(accept.pdu_session_status.is_none(), "all came along");
    let complete = [0x7E, 0, message_type::REGISTRATION_COMPLETE];
    nas.extend(rig.sends(id, &complete, 6).await);
    rig.server.clock_override = Some(Instant::now() + Duration::from_secs(6));
    nas.extend(rig.go_on(id).await);
    let told = nas.iter().map(|nas| command_of(nas));
    let told = told.map(|command| command.network_slicing_indication);
    let mut told: Vec<_> = told.collect();
    told.push(accept.network_slicing_indication);
    told.retain(Option::is_some);
    assert_eq!(told, [Some(1)]);
    rig.end(id);
}

/// What is a change at the arrival, and that nothing else is.
#[test]
fn when_an_arrived_ue_has_a_slice_change_3960() {
    let time = "2026-12-30T08:00:01Z";
    let subscribed = json!([{ "sst": 1 }, { "sst": 2 }]);
    let one = &BOTH[..1];
    let (own, other) = ("imsi-001010000000001", "imsi-999700000000001");
    let only_one = json!({ "defaultSingleNssais": [{ "sst": 1 }] });
    for (supi, nssai, allowed, is_change) in [
        (
            own,
            json!({ "defaultSingleNssais": subscribed }),
            &BOTH[..],
            false,
        ),
        // Of another PLMN: its slices can be mapped ones.
        (other, only_one.clone(), &BOTH, false),
        (
            other,
            json!({ "defaultSingleNssais": [{ "sst": 1 }], "provisioningTime": time }),
            &BOTH,
            true,
        ),
        // The NSSF, the area or the NSACF took one.
        (
            own,
            json!({ "defaultSingleNssais": subscribed }),
            one,
            false,
        ),
        (
            own,
            json!({ "defaultSingleNssais": subscribed, "provisioningTime": time }),
            one,
            true,
        ),
        (own, only_one, &BOTH, true),
        (own, Value::Null, &BOTH, false),
    ] {
        let mut state = UeNasContext::new(3_960_001, 1, TARGET, false);
        state.amf_ue.am_data = Some(json!({ "nssai": nssai }));
        state.amf_ue.allowed_nssai = allowed.to_vec();
        state.amf_ue.supi = Some(supi.to_string());
        state.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        assert_eq!(state.arrived_with_a_slice_change(), is_change, "{nssai}");
        assert_eq!(state.slice_change.due, is_change, "{nssai}");
        let requested = if is_change { allowed } else { &[] };
        assert_eq!(state.amf_ue.requested_nssai, requested, "{nssai}");
    }
}
