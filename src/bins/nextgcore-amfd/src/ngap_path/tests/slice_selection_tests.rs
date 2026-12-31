//! The slices of a registration and of its PDU sessions, through the handlers: what the UE
//! asks for, what the UDM and the NSSF say, and what the SMF, the NSSF and the UE get.

use super::handler_tests::{
    decode_ics, dl_nas_message_type, hold_session, holds_session, registered_ue_with_guti,
    registration_accept_of, registration_accept_of_plain, secured_registered_ue, sent_to,
    settle_establishments, transfer_for, ue_protect, uplink_nas_transport, Sent, ASSOC,
};
use super::integrity_failure_tests::PcfEnv;
use super::*;
use base64::Engine as _;

/// The query parameters of an NSSF request, those that are JSON as such.
pub(super) type Query = std::collections::HashMap<String, serde_json::Value>;

/// What a [`stand_in`] was asked: each slice selection, the `sNssai` of each SM context, each
/// released one with its cause, and each count at the NSACF as `updateFlag` and SST. Of each
/// SM context the `dnn` too, and of each SDM subscription its body. Of each Get of the Access
/// and Mobility data the features.
#[derive(Default)]
pub(super) struct Asked {
    pub(super) selections: Vec<Query>,
    pub(super) session_slices: Vec<serde_json::Value>,
    pub(super) session_dnns: Vec<Option<String>>,
    /// Their `hplmnSnssai`.
    pub(super) session_homes: Vec<Option<serde_json::Value>>,
    pub(super) subscriptions: Vec<serde_json::Value>,
    pub(super) am_data_features: Vec<Option<String>>,
    pub(super) released: Vec<(String, String)>,
    pub(super) counts: Vec<(String, u64)>,
    /// The acknowledgements that the slices arrived, as path and body.
    pub(super) acknowledged: Vec<(String, serde_json::Value)>,
    /// The answer to them, 204 with none.
    pub(super) acknowledgement_status: Option<u16>,
}

/// The Access and Mobility Subscription data with the subscribed slices `nssai`, and what
/// `nssai` has as `amData`.
fn am_data_of(nssai: &serde_json::Value) -> serde_json::Value {
    let mut nssai = nssai.clone();
    let more = nssai.as_object_mut().and_then(|n| n.remove("amData"));
    let mut data = more.unwrap_or_else(|| serde_json::json!({}));
    data["nssai"] = nssai;
    data
}

/// A stand-in for every NF a registration and a session need. Its UDM answers `nssai` as the
/// subscribed slices, and its NSSF `nssf`, or 503 with none.
pub(super) async fn stand_in(
    nssai: serde_json::Value,
    nssf: Option<serde_json::Value>,
) -> (
    nextgcore_sbi::server::SbiServer,
    u16,
    Arc<std::sync::Mutex<Asked>>,
) {
    stand_in_with(nssai, nssf, None).await
}

/// [`stand_in`] whose UDM has the SMF Selection Subscription data `smf_select`, or answers
/// 404 with none.
async fn stand_in_with(
    nssai: serde_json::Value,
    nssf: Option<serde_json::Value>,
    smf_select: Option<serde_json::Value>,
) -> (
    nextgcore_sbi::server::SbiServer,
    u16,
    Arc<std::sync::Mutex<Asked>>,
) {
    use nextgcore_sbi::message::{SbiRequest as SReq, SbiResponse as SResp};
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let asked: Arc<std::sync::Mutex<Asked>> = Arc::default();
    let sink = Arc::clone(&asked);
    let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let server = nextgcore_sbi::server::SbiServer::on_listener(
        nextgcore_sbi::server::SbiServerConfig::new(addr),
        listener,
    );
    server
        .start(move |req: SReq| {
            let (sink, nssai, nssf) = (Arc::clone(&sink), nssai.clone(), nssf.clone());
            let smf_select = smf_select.clone();
            async move {
                let (method, uri) = (req.header.method.to_string(), req.header.uri.clone());
                let json = |status, body: serde_json::Value| {
                    SResp::with_status(status).with_body(body.to_string(), "application/json")
                };
                if uri.starts_with("/nnssf-nsselection/v2/network-slice-information") {
                    let query = req.http.params.iter().map(|(k, v)| {
                        let v = serde_json::from_str(v).unwrap_or_else(|_| v.as_str().into());
                        (k.clone(), v)
                    });
                    sink.lock().expect("sink").selections.push(query.collect());
                    return nssf.map_or_else(|| SResp::with_status(503), |body| json(200, body));
                }
                let body: serde_json::Value = req
                    .http
                    .content
                    .as_deref()
                    .and_then(|c| serde_json::from_str(c).ok())
                    .unwrap_or_default();
                if let Some(sm_ref) = uri
                    .strip_suffix("/release")
                    .and_then(|u| u.rsplit('/').next())
                {
                    let cause = body["cause"].as_str().unwrap_or_default().to_string();
                    let mut sink = sink.lock().expect("sink");
                    sink.released.push((sm_ref.to_string(), cause));
                    return SResp::no_content();
                }
                if body["upCnxState"] == "ACTIVATING" {
                    let transfer =
                        base64::engine::general_purpose::STANDARD.encode(transfer_for("slice-1"));
                    let up = serde_json::json!({
                        "upCnxState": "ACTIVATING",
                        "n2SmInfoType": "PDU_RES_SETUP_REQ",
                        "n2SmInfo": transfer,
                    });
                    return json(200, up);
                }
                if uri.ends_with("/slices/ues") {
                    let ac = &body["ueACRequestInfo"][0]["acuOperationList"][0];
                    let flag = ac["updateFlag"].as_str().unwrap_or_default().to_string();
                    let sst = ac["snssai"]["sst"].as_u64().unwrap_or_default();
                    sink.lock().expect("sink").counts.push((flag, sst));
                    return SResp::no_content();
                }
                if uri.ends_with("/am-data") {
                    let features = req.http.params.get("supported-features").cloned();
                    sink.lock().expect("sink").am_data_features.push(features);
                    return json(200, am_data_of(&nssai));
                }
                if uri.ends_with("/subscribed-snssais-ack") {
                    assert_eq!(method, "PUT");
                    let mut sink = sink.lock().expect("sink");
                    sink.acknowledged.push((uri, body));
                    return SResp::with_status(sink.acknowledgement_status.unwrap_or(204));
                }
                if uri.ends_with("/smf-select-data") {
                    return smf_select
                        .map_or_else(|| SResp::with_status(404), |body| json(200, body));
                }
                if uri.ends_with("/sdm-subscriptions") {
                    sink.lock().expect("sink").subscriptions.push(body.clone());
                }
                if uri.ends_with("/nsmf-pdusession/v1/sm-contexts") {
                    let mut sink = sink.lock().expect("sink");
                    let dnn = body["dnn"].as_str().map(str::to_string);
                    sink.session_dnns.push(dnn);
                    sink.session_slices.push(body["sNssai"].clone());
                    sink.session_homes.push(body.get("hplmnSnssai").cloned());
                    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
                    return json(
                        201,
                        serde_json::json!({
                            "smContextRef": "slice-1",
                            "n1SmMsg": b64(&[0x2E, 0x05, 0x01, 0xC2]),
                            "n2SmInfo": b64(&transfer_for("slice-1")),
                        }),
                    );
                }
                match method.as_str() {
                    "POST" => SResp::with_status(201).with_header("Location", format!("{uri}/new")),
                    "PUT" => SResp::with_status(201),
                    _ => SResp::no_content(),
                }
            }
        })
        .await
        .expect("stand-in starts");
    (server, addr.port(), asked)
}

/// Points the AMF's NSSF and NSACF calls at a stand-in while held, under `SmfEnvGuard`.
pub(super) struct NssfEnv;

impl NssfEnv {
    pub(super) fn set(port: u16) -> Self {
        std::env::set_var("NSSF_SBI_ADDR", "127.0.0.1");
        std::env::set_var("NSSF_SBI_PORT", port.to_string());
        std::env::set_var("NSACF_SBI_ADDR", "127.0.0.1");
        std::env::set_var("NSACF_SBI_PORT", port.to_string());
        Self
    }
}

impl Drop for NssfEnv {
    fn drop(&mut self) {
        std::env::remove_var("NSSF_SBI_ADDR");
        std::env::remove_var("NSSF_SBI_PORT");
        std::env::remove_var("NSACF_SBI_ADDR");
        std::env::remove_var("NSACF_SBI_PORT");
    }
}

/// The slices this AMF serves while held, under `CONTEXT_GUARD`.
pub(super) struct Serves(Vec<crate::context::PlmnSupport>);

tokio::task_local! {
    /// `amf.ask_nssf` is `always` in here. For an [`update`], what its NSSF answers, 503 with
    /// none, and what the UE has from it before.
    static ALWAYS_ASKED: UpdateNssf;
}

type UpdateNssf = (
    Option<serde_json::Value>,
    Option<Box<crate::slice_information::SliceInformation>>,
);

impl Serves {
    pub(super) fn set(slices: &[SNssai]) -> Self {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        let ours = vec![crate::context::PlmnSupport {
            plmn_id: PlmnId::new("001", "01"),
            num_of_s_nssai: slices.len(),
            s_nssai: slices.to_vec(),
        }];
        ctx.num_of_plmn_support = 1;
        ctx.always_ask_nssf = ALWAYS_ASKED.try_with(|_| ()).is_ok();
        Self(std::mem::replace(&mut ctx.plmn_support, ours))
    }
}

impl Drop for Serves {
    fn drop(&mut self) {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        ctx.plmn_support = std::mem::take(&mut self.0);
        ctx.always_ask_nssf = false;
        ctx.num_of_plmn_support = ctx.plmn_support.len();
    }
}

fn s(sst: u8) -> SNssai {
    SNssai { sst, sd: None }
}

const S2A: SNssai = SNssai {
    sst: 2,
    sd: Some(0xA),
};

/// SST 1 is the default subscribed slice; SST 2 SD 00000A and SST 3 are subscribed too.
fn subscription() -> serde_json::Value {
    serde_json::json!({
        "defaultSingleNssais": [{ "sst": 1 }],
        "singleNssais": [{ "sst": 2, "sd": "00000A" }, { "sst": 3 }],
    })
}

/// A registration of a UE that requests `requested`, at an AMF that serves SST 1 and SST 2
/// SD 00000A. Returns the UE's Allowed NSSAI (`None`: its record is gone), the octets sent to
/// it, and the slice selections the NSSF was asked for.
async fn register(
    id: u64,
    requested: &[SNssai],
    nssai: serde_json::Value,
    nssf: Option<serde_json::Value>,
) -> (Option<Vec<SNssai>>, Vec<u8>, Vec<Query>) {
    register_as(
        crate::gmm_build::registration_type::INITIAL,
        id,
        requested,
        nssai,
        nssf,
    )
    .await
}

/// [`register`] with a registration type (TS 24.501 §9.11.3.7).
pub(super) async fn register_as(
    registration_type: u8,
    id: u64,
    requested: &[SNssai],
    nssai: serde_json::Value,
    nssf: Option<serde_json::Value>,
) -> (Option<Vec<SNssai>>, Vec<u8>, Vec<Query>) {
    register_a_ue(true, registration_type, id, requested, nssai, nssf).await
}

/// [`register_as`] of a UE that the AMF still has as registered, or of a new one.
pub(super) async fn register_a_ue(
    is_registered: bool,
    registration_type: u8,
    id: u64,
    requested: &[SNssai],
    nssai: serde_json::Value,
    nssf: Option<serde_json::Value>,
) -> (Option<Vec<SNssai>>, Vec<u8>, Vec<Query>) {
    let kind = registration_type;
    let (allowed, sent, selections) =
        messages_to_a_ue(is_registered, kind, id, requested, nssai, nssf).await;
    (allowed, sent.concat(), selections)
}

/// [`register_a_ue`] with the messages apart.
pub(super) async fn messages_to_a_ue(
    is_registered: bool,
    registration_type: u8,
    id: u64,
    requested: &[SNssai],
    nssai: serde_json::Value,
    nssf: Option<serde_json::Value>,
) -> (Option<Vec<SNssai>>, Vec<Vec<u8>>, Vec<Query>) {
    let kind = registration_type;
    messages_to_the_ue(is_registered, kind, id, requested, nssai, nssf, |_| {}).await
}

/// [`messages_to_a_ue`] whose record is as `setup` makes it.
async fn messages_to_the_ue(
    is_registered: bool,
    registration_type: u8,
    id: u64,
    requested: &[SNssai],
    nssai: serde_json::Value,
    nssf: Option<serde_json::Value>,
    setup: impl Fn(&mut crate::context::AmfUe),
) -> (Option<Vec<SNssai>>, Vec<Vec<u8>>, Vec<Query>) {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_nf, port, asked) = stand_in(nssai, nssf).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let (_pcf, _nssf) = (PcfEnv::set(port), NssfEnv::set(port));
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let _serves = Serves::set(&[s(1), S2A]);
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    secured_registered_ue(&mut server, id, 61);
    server.ue_auth_state.with_mut(id, |state| {
        state.registered = is_registered;
        state.amf_ue.supi = Some(format!("imsi-00101000{id}"));
        state.amf_ue.registration_type = registration_type;
        state.amf_ue.requested_nssai = requested.to_vec();
        state.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        state.amf_ue.nr_tai.tac = 1;
        setup(&mut state.amf_ue);
    });

    let _ = server.complete_registration(ASSOC, id, 61).await;
    server.settle_steps().await;

    let allowed = server
        .ue_auth_state
        .get(id)
        .map(|state| state.amf_ue.allowed_nssai.clone());
    let sent = take_sent_ngap(&mut server)
        .into_iter()
        .map(|(_, pdu)| pdu)
        .collect();
    server.forget_ue(id);
    let selections = asked.lock().expect("asked").selections.clone();
    (allowed, sent, selections)
}

fn has(octets: &[u8], part: &[u8]) -> bool {
    octets.windows(part.len()).any(|w| w == part)
}

/// **#2794 / #2815.** The requested slice that is subscribed and not default is the Allowed
/// NSSAI, a requested one that is not subscribed is rejected for the PLMN, and the NSSF is
/// not asked, because this AMF serves what is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_allows_what_was_requested_and_subscribed() {
    let (allowed, sent, selections) = register(7_279_401, &[S2A, s(9)], subscription(), None).await;
    assert_eq!(allowed, Some(vec![S2A]));
    assert!(
        has(&sent, &[0x15, 5, 4, 2, 0, 0, 0xA]),
        "the Allowed NSSAI is SST 2 SD 00000A: {sent:02x?}"
    );
    assert!(
        has(&sent, &[0x11, 2, 0x10, 9]),
        "SST 9 is rejected for the current PLMN: {sent:02x?}"
    );
    assert_eq!(selections, vec![]);
}

/// **#2794.** A UE none of whose slices this AMF serves is refused with 5GMM #62, and is told
/// about the ones it asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_without_a_served_slice_is_refused() {
    let nssai = serde_json::json!({ "defaultSingleNssais": [{ "sst": 3 }] });
    let (_, sent, _) = register(7_279_402, &[s(3), s(9)], nssai, None).await;
    assert!(
        has(&sent, &[0x7E, 0, 0x44, 62, 0x69, 4, 0x10, 9, 0x11, 3]),
        "a REGISTRATION REJECT #62 with SST 9 for the PLMN and SST 3 for the area: {sent:02x?}"
    );
}

/// #3974: a UE whose list of subscribed slices is empty gets no slice, whatever it asks for.
/// One without a list gets those of the PLMN.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_list_of_slices_allows_none_3974() {
    let empty = serde_json::json!({ "defaultSingleNssais": [] });
    let (_, sent, _) = register(3_974_101, &[s(1)], empty.clone(), None).await;
    let refused = [0x7E, 0, 0x44, 62];
    assert!(
        has(&sent, &[0x7E, 0, 0x44, 62, 0x69, 2, 0x10, 1]),
        "a REGISTRATION REJECT #62 with SST 1 for the PLMN: {sent:02x?}"
    );
    let (_, sent, _) = register(3_974_102, &[], empty.clone(), None).await;
    assert!(has(&sent, &refused), "{sent:02x?}");
    // The NSSF is not asked for it, also with `amf.ask_nssf: always`.
    let nssf = Some(nssf_with(nsag_7()));
    let requested = [s(1)];
    let run = register(3_974_104, &requested, empty, nssf);
    let (_, sent, selections) = ALWAYS_ASKED.scope((None, None), run).await;
    assert!(has(&sent, &refused), "{sent:02x?}");
    assert_eq!(selections, vec![]);

    let (allowed, sent, _) = register(3_974_103, &[s(1)], serde_json::json!({}), None).await;
    assert_eq!(allowed, Some(vec![s(1)]));
    assert!(!has(&sent, &refused), "{sent:02x?}");
}

/// An Emergency Registration is not refused for want of a subscribed slice (TS 23.502
/// §4.12.2.3): it gets the emergency S-NSSAI, here the AMF's first one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_registration_is_not_refused_for_its_slices() {
    let nssai = serde_json::json!({ "defaultSingleNssais": [{ "sst": 3 }] });
    let emergency = crate::gmm_build::registration_type::EMERGENCY;
    let (allowed, _, _) = register_as(emergency, 7_279_403, &[], nssai, None).await;
    assert_eq!(allowed, Some(vec![s(1)]));
}

/// **#2815.** A requested and subscribed slice this AMF does not serve is asked about at the
/// NSSF, with the UE's Requested and Subscribed NSSAI and its TAI, and the answer is applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slice_not_served_here_is_asked_about_at_the_nssf() {
    let answer = serde_json::json!({
        "allowedNssaiList": [{
            "allowedSnssaiList": [{ "allowedSnssai": { "sst": 1 } }],
            "accessType": "3GPP_ACCESS",
        }],
        "rejectedNssaiInPlmn": [{ "sst": 3 }],
    });
    let (allowed, sent, selections) =
        register(7_281_501, &[s(1), s(3)], subscription(), Some(answer)).await;
    assert_eq!(allowed, Some(vec![s(1)]));
    assert!(
        has(&sent, &[0x11, 2, 0x10, 3]),
        "SST 3 is rejected for the PLMN, as the NSSF said: {sent:02x?}"
    );
    let query = Query::from([
        ("nf-type".to_string(), "AMF".into()),
        ("nf-id".to_string(), amf_instance_id().into()),
        (
            "slice-info-request-for-registration".to_string(),
            serde_json::json!({
                "requestedNssai": [{ "sst": 1 }, { "sst": 3 }],
                "subscribedNssai": [
                    { "subscribedSnssai": { "sst": 1 }, "defaultIndication": true },
                    { "subscribedSnssai": { "sst": 2, "sd": "00000a" }, "defaultIndication": false },
                    { "subscribedSnssai": { "sst": 3 }, "defaultIndication": false },
                ],
            }),
        ),
        (
            "tai".to_string(),
            serde_json::json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000001" }),
        ),
    ]);
    assert_eq!(selections, vec![query]);
}

/// **#2815.** With no answer from the NSSF the registration goes on with the slices served
/// here, and the other one is rejected for the registration area.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_nssf_the_registration_goes_on() {
    let (allowed, sent, selections) =
        register(7_281_502, &[s(1), s(3)], subscription(), None).await;
    assert_eq!(selections.len(), 1);
    assert_eq!(allowed, Some(vec![s(1)]));
    assert!(has(&sent, &[0x11, 2, 0x11, 3]), "{sent:02x?}");
}

/// An UL NAS TRANSPORT with a PDU SESSION ESTABLISHMENT REQUEST (PSI 5) as an initial
/// request, and the S-NSSAI IE when there is a `slice`.
pub(super) fn establishment(slice: Option<&[u8]>, count: u8) -> Vec<u8> {
    let sm = [0x2E, 0x05, 0x01, 0xC1, 0xFF, 0xFF];
    let mut inner = vec![0x7E, 0x00, 0x67, 0x01, 0, sm.len() as u8];
    inner.extend_from_slice(&sm);
    inner.extend_from_slice(&[0x12, 5, 0x81]);
    if let Some(slice) = slice {
        inner.extend_from_slice(&[0x22, slice.len() as u8]);
        inner.extend_from_slice(slice);
    }
    ue_protect(&inner, count)
}

/// **#2793, TS 24.501 §5.4.5.2.3 and §5.4.5.2.5 a) 13).** The SMF gets the slice the UE
/// named, which the session record keeps too. A slice that is not in the Allowed NSSAI
/// reaches no SMF: the message goes back with 5GMM #90. Without a named slice the session is
/// on the default subscribed one that is allowed, which is not the first here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_is_on_the_slice_the_ue_named() {
    let (_nf, port, asked) = stand_in(subscription(), None).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let sst2 = serde_json::json!({ "sst": 2, "sd": "00000a" });
    for (n, (named, wanted)) in [
        (Some(&[2u8, 0, 0, 0xA][..]), Some(sst2)),
        (Some(&[3u8][..]), None),
        (Some(&[2u8][..]), None),
        (None, Some(serde_json::json!({ "sst": 1 }))),
    ]
    .into_iter()
    .enumerate()
    {
        let (ue, ran) = (7_279_301 + n as u64, 6_301 + n as u32);
        secured_registered_ue(&mut server, ue, ran);
        server.ue_auth_state.with_mut(ue, |state| {
            state.initial_context_setup_response_received = true;
            state.amf_ue.allowed_nssai = vec![S2A, s(1)];
            state.amf_ue.am_data = Some(serde_json::json!({ "nssai": subscription() }));
        });
        asked.lock().expect("asked").session_slices.clear();

        server
            .handle_uplink_nas_transport(
                ASSOC,
                &uplink_nas_transport(ue, ran, &establishment(named, 0)),
            )
            .await
            .expect("handled");
        settle_establishments(&mut server).await;

        let slices = asked.lock().expect("asked").session_slices.clone();
        assert!(server.ul_named_slices.is_empty());
        let sent = sent_to(&mut server, ue);
        if let Some(wanted) = wanted {
            assert_eq!(slices.len(), 1, "named {named:?}");
            let sd = |v: &serde_json::Value| v["sd"].as_str().map(str::to_lowercase);
            assert_eq!(
                (&slices[0]["sst"], sd(&slices[0])),
                (&wanted["sst"], sd(&wanted)),
                "named {named:?}"
            );
            let kept = crate::context::amf_self()
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .sess_list_for_ue(ue)
                .iter()
                .map(|sess| u64::from(sess.s_nssai.sst))
                .collect::<Vec<_>>();
            assert_eq!(kept, vec![wanted["sst"].as_u64().expect("sst")]);
        } else {
            assert_eq!(slices, Vec::<serde_json::Value>::new(), "named {named:?}");
            assert!(
                matches!(&sent[..], [Sent::DownlinkNas { nas_pdu, .. }]
                    if has(nas_pdu, &[0x58, 90])),
                "the message goes back with 5GMM #90: {}",
                sent.len()
            );
        }
        server.forget_ue(ue);
    }
}

/// **#2793.** An establishment that waits for the release of an earlier registration's
/// sessions keeps the slice the UE named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_establishment_keeps_its_slice() {
    let (_nf, port, asked) = stand_in(subscription(), None).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let (ue, ran) = (7_279_321u64, 6_321u32);
    secured_registered_ue(&mut server, ue, ran);
    server.ue_auth_state.with_mut(ue, |state| {
        state.initial_context_setup_response_received = true;
        state.amf_ue.allowed_nssai = vec![s(1), S2A];
    });
    server.supersede_barriers.insert(
        ue,
        SupersedeBarrier {
            id: 0,
            outstanding: 0,
            deadline: std::time::Instant::now(),
            parked: Default::default(),
        },
    );
    server
        .handle_uplink_nas_transport(
            ASSOC,
            &uplink_nas_transport(ue, ran, &establishment(Some(&[2, 0, 0, 0xA]), 0)),
        )
        .await
        .expect("handled");
    assert_eq!(server.supersede_barriers[&ue].parked.len(), 1);
    server.process_supersede_barriers().await;
    settle_establishments(&mut server).await;
    let slices = asked.lock().expect("asked").session_slices.clone();
    assert_eq!(slices.len(), 1);
    assert_eq!(slices[0]["sst"], 2);
    server.forget_ue(ue);
}

/// A REGISTRATION REQUEST for an update of `registration_type`, and its Requested NSSAI, PDU
/// session status and Uplink data status IEs when given.
pub(super) fn update_request(
    registration_type: u8,
    requested: Option<&[SNssai]>,
    status: Option<u16>,
    uplink: Option<u16>,
) -> Vec<u8> {
    let mut rr =
        super::handler_tests::update_registration_request(registration_type, uplink, status);
    if let Some(requested) = requested {
        let items: Vec<u8> = requested
            .iter()
            .flat_map(|s| match s.sd {
                Some(sd) => [&[4, s.sst][..], &sd.to_be_bytes()[1..]].concat(),
                None => vec![1, s.sst],
            })
            .collect();
        rr.extend_from_slice(&[0x2F, items.len() as u8]);
        rr.extend_from_slice(&items);
    }
    rr
}

/// What an update did.
pub(super) struct Updated {
    pub(super) sent: Vec<Sent>,
    pub(super) pdus: Vec<Vec<u8>>,
    pub(super) allowed: Vec<SNssai>,
    information: Option<Box<crate::slice_information::SliceInformation>>,
    /// The sessions the UE still has, of PSI 1 and 2.
    pub(super) sessions: Vec<u8>,
    selections: usize,
    asked: Vec<Query>,
    mapped: Option<SNssai>,
    released: Vec<(String, String)>,
    counts: Vec<(String, u64)>,
}

impl Updated {
    /// The one REGISTRATION ACCEPT, protected.
    pub(super) fn accept(&self) -> &[u8] {
        let accepts: Vec<_> = self
            .sent
            .iter()
            .filter_map(|s| match s {
                Sent::DownlinkNas { nas_pdu, .. }
                    if dl_nas_message_type(nas_pdu) == Some(message_type::REGISTRATION_ACCEPT) =>
                {
                    Some(&nas_pdu[..])
                }
                _ => None,
            })
            .collect();
        assert_eq!(accepts.len(), 1, "one REGISTRATION ACCEPT: {:?}", self.sent);
        accepts[0]
    }

    pub(super) fn status(&self) -> Option<u16> {
        registration_accept_of(self.accept())
            .pdu_session_status
            .map(|p| p.psi)
    }

    /// The Allowed NSSAI IE (id 0, reject) of the DOWNLINK NAS TRANSPORT to the gNB.
    fn told_the_gnb(&self) -> bool {
        self.pdus
            .iter()
            .any(|p| has(p, &[0x00, 0x00, 0x00]) && p[..2] == [0x00, 0x04])
    }
}

/// The UE of an [`update`]. By default the record has its Access and Mobility data, the user
/// plane of PSI 1 is up, and it has no emergency session.
#[derive(Default, Clone, Copy)]
pub(super) struct Before {
    pub(super) no_am_data: bool,
    pub(super) user_plane_down: bool,
    /// PSI 2 is on the emergency DNN.
    pub(super) emergency: bool,
    /// It is of another PLMN, and this AMF serves SST 5 too.
    pub(super) roams: bool,
}

/// A verified update of a connected UE that registered with Requested NSSAI SST 1, has SST 1
/// allowed, and holds PSI 1 on SST 1. It is subscribed to `nssai`.
pub(super) async fn update(
    id: u64,
    request: Vec<u8>,
    nssai: serde_json::Value,
    before: Before,
) -> Updated {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (nssf, held) = ALWAYS_ASKED.try_with(Clone::clone).unwrap_or_default();
    let (_nf, port, asked) = stand_in(nssai.clone(), nssf).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let (_pcf, _nssf) = (PcfEnv::set(port), NssfEnv::set(port));
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let _serves = Serves::set(&[s(1), S2A]);
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    if before.roams {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        ctx.plmn_support[0].s_nssai.push(s(5));
    }
    let ran = (id % 100_000) as u32;
    registered_ue_with_guti(&mut server, id, ran);
    server.ue_auth_state.with_mut(id, |state| {
        state.initial_context_setup_response_received = true;
        state.amf_ue.supi = Some(format!("imsi-00101000{id}"));
        state.amf_ue.requested_nssai = vec![s(1)];
        state.amf_ue.allowed_nssai = vec![s(1)];
        state.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        state.amf_ue.nr_tai.tac = 1;
        state.amf_ue.slice_information = held.clone();
        if before.roams {
            state.amf_ue.home_plmn_id = PlmnId::new("999", "70");
        }
        state.amf_ue.am_data = (!before.no_am_data).then(|| am_data_of(&nssai));
    });
    hold_session(&mut server, id, 1, &format!("one-{id}"), port);
    record_amf_session(id, 1, &format!("one-{id}"), 1, None, None);
    if !before.user_plane_down {
        server.up_active.insert((id, 1));
    }
    if before.emergency {
        let asks = Asks {
            emergency: true,
            ..Default::default()
        };
        // Its first message.
        establish(&mut server, (id, ran), 2, asks, 0).await;
        assert!(holds_session(&server, id, 2));
        take_sent_ngap(&mut server);
    }

    let nas = ue_protect(&request, u8::from(before.emergency));
    let _ = server
        .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(id, ran, &nas))
        .await;
    server.settle_steps().await;
    settle_establishments(&mut server).await;

    let pdus: Vec<Vec<u8>> = take_sent_ngap(&mut server)
        .into_iter()
        .map(|(_, p)| p)
        .collect();
    let sessions = (1..=2).filter(|p| holds_session(&server, id, *p)).collect();
    let mapped = server
        .ue_auth_state
        .get(id)
        .and_then(|state| crate::slice_mapping::home_slice(&state.amf_ue, &s(5)));
    let (allowed, information) = server
        .ue_auth_state
        .get(id)
        .map(|state| {
            let ue = &state.amf_ue;
            (ue.allowed_nssai.clone(), ue.slice_information.clone())
        })
        .unwrap_or_default();
    server.forget_ue(id);
    super::handler_tests::forget_amf_sessions(id);
    let asked = asked.lock().expect("asked");
    let sent: Vec<_> = pdus
        .iter()
        .map(|p| super::handler_tests::decode_sent(p))
        .collect();
    let plain = security_header::PLAIN_NAS_MESSAGE;
    let is_plain = |s: &Sent| matches!(s, Sent::DownlinkNas { nas_pdu, .. } if nas_pdu[1] == plain);
    assert!(
        !sent.iter().any(is_plain),
        "the update was verified: {sent:02x?}"
    );
    Updated {
        sent,
        pdus,
        allowed,
        information,
        sessions,
        selections: asked.selections.len(),
        asked: asked.selections.clone(),
        mapped,
        released: asked.released.clone(),
        counts: asked.counts.clone(),
    }
}

const MOBILITY: u8 = crate::gmm_build::registration_type::MOBILITY_UPDATING;

fn increase(sst: u64) -> (String, u64) {
    ("INCREASE".to_string(), sst)
}

/// **#2794, TS 24.501 §5.5.1.3.2 and §5.5.1.3.4.** A verified update that asks for one slice
/// more gets it without an authentication, the NSACF counts the UE on it, the UE and the gNB
/// are told, and the session goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_adds_a_slice() {
    for no_am_data in [true, false] {
        let before = Before {
            no_am_data,
            ..Default::default()
        };
        let request = update_request(MOBILITY, Some(&[s(1), S2A, s(9)]), None, None);
        let got = update(
            7_279_411 + u64::from(no_am_data),
            request,
            subscription(),
            before,
        )
        .await;
        assert_eq!(got.allowed, vec![s(1), S2A], "no am-data: {no_am_data}");
        assert_eq!(got.counts, vec![increase(1), increase(2)]);
        let accept = got.accept();
        assert!(
            has(accept, &[0x15, 7, 1, 1, 4, 2, 0, 0, 0xA]),
            "{accept:02x?}"
        );
        assert!(has(accept, &[0x11, 2, 0x10, 9]), "{accept:02x?}");
        assert!(got.told_the_gnb(), "{:02x?}", got.pdus);
        assert_eq!((got.sessions.clone(), got.status()), (vec![1], None));
        assert_eq!((got.released.len(), got.selections), (0, 0));
        assert_eq!(got.sent.len(), 1, "no authentication: {:?}", got.sent);
    }
}

/// **#2794, TS 23.501 §5.15.5.2.2.** A session on a slice the update no longer asks for is
/// released at its SMF and at the gNB, and the UE is told, although it asked for its user
/// plane.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_drops_a_slice_and_its_session() {
    for (n, uplink) in [None, Some(1 << 1)].into_iter().enumerate() {
        let id = 7_279_421 + n as u64;
        let status = uplink.map(|_| 1 << 1);
        let request = update_request(MOBILITY, Some(&[S2A]), status, uplink);
        let got = update(id, request, subscription(), Before::default()).await;
        assert_eq!(got.allowed, vec![S2A]);
        assert_eq!(got.sessions, Vec::<u8>::new());
        assert_eq!(
            got.released,
            vec![(
                format!("one-{id}"),
                "REL_DUE_TO_SLICE_NOT_AVAILABLE".to_string()
            )]
        );
        assert!(
            matches!(&got.sent[..], [Sent::ReleaseCommand { psis, .. }, Sent::DownlinkNas { .. }]
                if *psis == [1]),
            "{:?}",
            got.sent
        );
        assert_eq!(got.status(), Some(0));
        let failed = registration_accept_of(got.accept()).pdu_session_reactivation_result;
        assert_eq!(failed, uplink);
    }
}

/// An update without a Requested NSSAI, with the same one, or a periodic one keeps the Allowed
/// NSSAI and the sessions, and asks nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_that_asks_for_nothing_else_keeps_the_slices() {
    let periodic = crate::gmm_build::registration_type::PERIODIC_UPDATING;
    for (n, (registration_type, requested)) in [
        (MOBILITY, None),
        (MOBILITY, Some(&[][..])),
        (MOBILITY, Some(&[s(1)][..])),
        (periodic, None),
    ]
    .into_iter()
    .enumerate()
    {
        let request = update_request(registration_type, requested, None, None);
        let got = update(
            7_279_431 + n as u64,
            request,
            subscription(),
            Before::default(),
        )
        .await;
        assert_eq!(got.allowed, vec![s(1)], "case {n}");
        assert!(has(got.accept(), &[0x15, 2, 1, 1]), "case {n}");
        assert_eq!((got.sessions.clone(), got.status()), (vec![1], None));
        assert_eq!((got.counts.len(), got.released.len()), (0, 0), "case {n}");
        assert!(!got.told_the_gnb());
    }
}

/// **#2815.** A slice this AMF does not serve is asked about at the NSSF for an update too.
/// Without an answer it is rejected for the registration area, and the UE, which asked for
/// nothing else, gets the default slice. Its session is not on a slice it asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_asks_the_nssf() {
    let request = update_request(MOBILITY, Some(&[s(3)]), None, None);
    let got = update(7_279_441, request, subscription(), Before::default()).await;
    assert_eq!((got.selections, got.allowed.clone()), (1, vec![s(1)]));
    assert!(has(got.accept(), &[0x11, 2, 0x11, 3]));
    assert_eq!((got.sessions.clone(), got.status()), (vec![], Some(0)));
}

/// **TS 24.501 §5.5.1.3.5.** With no slice left the update is refused with 5GMM #62, but not
/// for a UE with an emergency PDU session: that one goes on, and the UE is allowed the
/// emergency slice, which is then not a rejected one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_with_no_slice_left_is_refused_unless_there_is_an_emergency_session() {
    let nssai = serde_json::json!({ "defaultSingleNssais": [{ "sst": 3 }] });
    let request = update_request(MOBILITY, Some(&[s(1), s(3)]), None, None);
    let got = update(7_279_451, request.clone(), nssai.clone(), Before::default()).await;
    let refused = [0x44, 62, 0x69, 4, 0x10, 1, 0x11, 3];
    assert!(
        got.pdus.iter().any(|p| has(p, &refused)),
        "{:02x?}",
        got.pdus
    );

    let before = Before {
        emergency: true,
        ..Default::default()
    };
    let got = update(7_279_452, request, nssai, before).await;
    assert_eq!(got.allowed, vec![s(1)]);
    let accept = got.accept();
    assert!(has(accept, &[0x11, 2, 0x11, 3]), "{accept:02x?}");
    assert!(got.sessions.contains(&2), "{:?}", got.sessions);
}

/// Without the UE's subscribed slices, or an answer in time, the update is accepted with the
/// slices the UE has. A selection whose update was replaced changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_selection_that_fails_or_is_stale_changes_no_slice() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_nf, port, _asked) = stand_in(subscription(), None).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let (_pcf, _nssf) = (PcfEnv::set(port), NssfEnv::set(port));
    let mut server = capturing_ngap_server().await;
    server.steps_run_free = true;
    let (id, ran) = (7_279_461u64, 79_461u32);
    registered_ue_with_guti(&mut server, id, ran);
    server.ue_auth_state.with_mut(id, |state| {
        state.amf_ue.supi = Some(format!("imsi-00101000{id}"));
        state.amf_ue.requested_nssai = vec![s(1)];
        state.amf_ue.allowed_nssai = vec![s(1)];
        state.amf_ue.am_data = Some(serde_json::json!({ "nssai": subscription() }));
    });
    let send = |requested: Option<&[SNssai]>, count| {
        let rr = update_request(MOBILITY, requested, None, None);
        uplink_nas_transport(id, ran, &ue_protect(&rr, count))
    };
    let accepts = |server: &mut NgapServer| {
        sent_to(server, id)
            .iter()
            .filter(|s| {
                matches!(s, Sent::DownlinkNas { nas_pdu, .. }
                    if dl_nas_message_type(nas_pdu) == Some(message_type::REGISTRATION_ACCEPT))
            })
            .count()
    };
    let slices = |server: &NgapServer| {
        let state = server.ue_auth_state.get(id).expect("UE");
        (
            state.amf_ue.allowed_nssai.clone(),
            state.amf_ue.requested_nssai.clone(),
        )
    };

    // Replaced by an update that asks for nothing.
    let other = send(Some(&[S2A]), 0);
    let _ = server.handle_uplink_nas_transport(ASSOC, &other).await;
    assert!(server.step_runs(id));
    assert_eq!(
        accepts(&mut server),
        0,
        "the ACCEPT waits for the selection"
    );
    let _ = server
        .handle_uplink_nas_transport(ASSOC, &send(None, 1))
        .await;
    assert_eq!(accepts(&mut server), 1);
    server.registration_offload.settle().await;
    server.process_registration_answers().await;
    assert_eq!(accepts(&mut server), 0);
    assert_eq!(slices(&server), (vec![s(1)], vec![s(1)]));

    // Out of time.
    let _ = server
        .handle_uplink_nas_transport(ASSOC, &send(Some(&[S2A]), 2))
        .await;
    server.steps_are_overdue();
    server.process_registration_answers().await;
    assert_eq!(accepts(&mut server), 1);
    assert_eq!(slices(&server), (vec![s(1)], vec![s(1)]));
    server.forget_ue(id);
}

/// The gNB learns the new Allowed NSSAI also when the update re-activates a user plane: the
/// ACCEPT goes first, with it, and the setup of the session follows without a NAS message.
/// On one thread, where a spawned SMF exchange never runs before the test waits for it.
#[tokio::test]
async fn an_update_adds_a_slice_and_reactivates_a_session() {
    let request = update_request(MOBILITY, Some(&[s(1), S2A]), Some(1 << 1), Some(1 << 1));
    let before = Before {
        user_plane_down: true,
        ..Default::default()
    };
    let got = update(7_279_471, request, subscription(), before).await;
    assert_eq!(got.allowed, vec![s(1), S2A]);
    assert!(got.told_the_gnb());
    assert!(
        matches!(&got.sent[..], [Sent::DownlinkNas { .. }, Sent::SetupRequest { nas_pdu: None, items, .. }]
            if items.len() == 1 && items[0].psi == 1),
        "{:?}",
        got.sent
    );
    assert_eq!(
        (got.sessions.clone(), got.status()),
        (vec![1], Some(1 << 1))
    );
}

/// What the UE asks a PDU session with.
#[derive(Default, Clone, Copy)]
pub(super) struct Asks {
    pub(super) dnn: Option<&'static str>,
    pub(super) slice: Option<&'static [u8]>,
    pub(super) emergency: bool,
}

/// Send the UE's request for the PDU session `psi`, its message number `count`, and apply what
/// the SMF answers.
pub(super) async fn establish(
    server: &mut NgapServer,
    (ue, ran): (u64, u32),
    psi: u8,
    asks: Asks,
    count: u8,
) {
    let sm = [0x2E, psi, 0x01, 0xC1, 0xFF, 0xFF];
    let mut inner = vec![0x7E, 0x00, 0x67, 0x01, 0, sm.len() as u8];
    inner.extend_from_slice(&sm);
    let request_type = if asks.emergency { 0x83 } else { 0x81 };
    inner.extend_from_slice(&[0x12, psi, request_type]);
    if let Some(slice) = asks.slice {
        inner.extend_from_slice(&[0x22, slice.len() as u8]);
        inner.extend_from_slice(slice);
    }
    if let Some(dnn) = asks.dnn {
        inner.extend_from_slice(&[0x25, dnn.len() as u8 + 1, dnn.len() as u8]);
        inner.extend_from_slice(dnn.as_bytes());
    }
    let nas = ue_protect(&inner, count);
    server
        .handle_uplink_nas_transport(ASSOC, &uplink_nas_transport(ue, ran, &nas))
        .await
        .expect("handled");
    settle_establishments(server).await;
}

/// Ask for the PDU session `psi`: the `dnn` of each SM context at the SMF, and the 5GMM cause
/// the 5GSM message came back with.
async fn ask(
    server: &mut NgapServer,
    asked: &Arc<std::sync::Mutex<Asked>>,
    (ue, ran): (u64, u32),
    psi: u8,
    asks: Asks,
) -> (Vec<Option<String>>, Option<u8>) {
    let sm = [0x2E, psi, 0x01, 0xC1, 0xFF, 0xFF];
    asked.lock().expect("asked").session_dnns.clear();
    take_sent_ngap(server);
    establish(server, (ue, ran), psi, asks, psi - 1).await;
    let dnns = asked.lock().expect("asked").session_dnns.clone();
    let returned = sent_to(server, ue).into_iter().find_map(|sent| match sent {
        Sent::DownlinkNas { nas_pdu, .. } if has(&nas_pdu, &sm) => {
            let at = nas_pdu.windows(sm.len()).position(|w| w == sm)? + sm.len();
            // The PDU session ID, then the 5GMM cause.
            assert_eq!(nas_pdu[at..at + 3], [0x12, psi, 0x58]);
            nas_pdu.get(at + 3).copied()
        }
        _ => None,
    });
    (dnns, returned)
}

/// #2814, TS 23.502 §4.2.2.2.2 step 14 and §4.3.2.2.1 step 2, TS 24.501 §5.4.5.3.1: the
/// registration reads the SMF Selection Subscription data and subscribes to its changes. A
/// PDU session without a DNN gets the default one of its slice. One on a DNN that is not
/// subscribed for the slice reaches no SMF: its message goes back with 5GMM #91. An
/// emergency session is on the emergency DNN. A change at the UDM counts from the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_is_on_a_subscribed_dnn_2814() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let infos = |of_1: serde_json::Value| {
        serde_json::json!({
            "01": { "dnnInfos": of_1 },
            "02-00000a": { "dnnInfos": [{ "dnn": "xr" }, { "dnn": "v2x" }] },
        })
    };
    let two = serde_json::json!([{ "dnn": "ims" }, { "dnn": "web", "defaultDnnIndicator": true }]);
    let data = serde_json::json!({ "subscribedSnssaiInfos": infos(two) });
    let (_nf, port, asked) = stand_in_with(subscription(), None, Some(data)).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let (_pcf, _nssf) = (PcfEnv::set(port), NssfEnv::set(port));
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let _serves = Serves::set(&[s(1), S2A]);
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    let (id, ran, supi) = (7_281_401u64, 6_401u32, "imsi-001010002814001");
    secured_registered_ue(&mut server, id, ran);
    server.ue_auth_state.with_mut(id, |state| {
        state.amf_ue.supi = Some(supi.to_string());
        state.amf_ue.registration_type = crate::gmm_build::registration_type::INITIAL;
        state.amf_ue.requested_nssai = vec![s(1), S2A];
        state.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        state.amf_ue.nr_tai.tac = 1;
        state.initial_context_setup_response_received = true;
    });
    let _ = server.complete_registration(ASSOC, id, ran).await;
    server.settle_steps().await;
    let subscribed = asked.lock().expect("asked").subscriptions.clone();
    assert_eq!(subscribed.len(), 1);
    let sets = ["am-data", "smf-select-data"].map(|d| format!("/nudm-sdm/v2/{supi}/{d}"));
    assert_eq!(
        subscribed[0]["monitoredResourceUris"],
        serde_json::json!(sets)
    );
    // #3285: TS 29.503 §6.1.8 feature 11, Nssrg.
    assert_eq!(subscribed[0]["supportedFeatures"], "400");
    let features = asked.lock().expect("asked").am_data_features.clone();
    assert_eq!(features, vec![Some("400".to_string())]);

    let ue = (id, ran);
    let to_the_smf = |dnn: Option<&str>| (vec![dnn.map(str::to_string)], None);
    let returned = |cause: u8| (vec![], Some(cause));
    let slice_2: Option<&[u8]> = Some(&[2, 0, 0, 0xA]);
    let emergency_dnn = server.emergency.emergency_dnn().to_string();
    let none = Asks::default();
    let dnn = |dnn| Asks {
        dnn: Some(dnn),
        ..none
    };
    let on_2 = |dnn| Asks {
        dnn,
        slice: slice_2,
        ..none
    };
    let emergency = Asks {
        emergency: true,
        ..dnn("xr")
    };
    for (psi, asks, wanted) in [
        (1, none, to_the_smf(Some("web"))),
        (2, dnn("ims"), to_the_smf(Some("ims"))),
        (3, dnn("xr"), returned(91)),
        (4, on_2(Some("xr")), to_the_smf(Some("xr"))),
        (5, on_2(Some("web")), returned(91)),
        (6, on_2(None), to_the_smf(None)),
        (7, emergency, to_the_smf(Some(&emergency_dnn))),
    ] {
        let got = ask(&mut server, &asked, ue, psi, asks).await;
        assert_eq!(got, wanted, "PSI {psi}");
    }
    // A DNN that is configured for the slice.
    let configure = |list| {
        let ctx = crate::context::amf_self();
        ctx.write().unwrap_or_else(|e| e.into_inner()).default_dnn = list;
    };
    configure(vec![crate::smf_selection::ConfiguredDnn {
        s_nssai: S2A,
        dnn: "v2x".to_string(),
    }]);
    let got = ask(&mut server, &asked, ue, 8, on_2(None)).await;
    configure(Vec::new());
    assert_eq!(got, to_the_smf(Some("v2x")));

    // The wildcard DNN is subscribed now, and no default one.
    let token = server.ue_auth_state.get(id).expect("held");
    let token = token.amf_ue.sdm_notify_token.clone().expect("a token");
    let path = format!("/namf-callback/v1/{supi}/sdmsubscription-notify/{token}");
    let any = serde_json::json!([{ "dnn": "*" }]);
    let notification = serde_json::json!({ "notifyItems": [{
        "resourceId": sets[1],
        "changes": [{ "op": "REPLACE", "path": "/subscribedSnssaiInfos", "newValue": infos(any) }],
    }]});
    let request = nextgcore_sbi::message::SbiRequest::post(path)
        .with_json_body(&notification)
        .expect("json");
    let answer = crate::namf_server::test_namf_request_handler(request).await;
    assert_eq!(answer.status, 204, "{:?}", answer.http.content);
    let got = ask(&mut server, &asked, ue, 9, dnn("xr")).await;
    assert_eq!(got, to_the_smf(Some("xr")));
    let got = ask(&mut server, &asked, ue, 10, none).await;
    assert_eq!(got, to_the_smf(None));
    server.forget_ue(id);
}

/// #2814: a UDM without SMF Selection Subscription data for the UE refuses nothing: it is
/// registered, and the SMF decides on the DNN of its sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_smf_select_data_the_smf_decides_2814() {
    let (allowed, _, _) = register(7_281_402, &[s(1)], subscription(), None).await;
    assert_eq!(allowed, Some(vec![s(1)]));

    let (_nf, port, asked) = stand_in(subscription(), None).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    let ue = (7_281_403u64, 6_403u32);
    secured_registered_ue(&mut server, ue.0, ue.1);
    server.ue_auth_state.with_mut(ue.0, |state| {
        state.initial_context_setup_response_received = true;
        state.amf_ue.allowed_nssai = vec![s(1)];
    });
    for (psi, dnn) in [(1, Some("xr")), (2, None)] {
        let asks = Asks {
            dnn,
            ..Asks::default()
        };
        let got = ask(&mut server, &asked, ue, psi, asks).await;
        assert_eq!(got, (vec![dnn.map(str::to_string)], None));
    }
    server.forget_ue(ue.0);
}

/// SST 1 is the default subscribed slice, in groups 1 and 2; SST 2 SD 00000A is in 2 and 3,
/// and SST 3 in 2 and 1.
fn grouped_subscription() -> serde_json::Value {
    let mut nssai = subscription();
    nssai["additionalSnssaiData"] = serde_json::json!({
        "1": { "subscribedNsSrgList": ["1", "2"] },
        "2-00000A": { "subscribedNsSrgList": ["2", "3"] },
        "3": { "subscribedNsSrgList": ["2", "1"] },
    });
    nssai
}

/// The initial registration of a UE, whose record is as `setup` makes it: its Allowed NSSAI,
/// the plain REGISTRATION ACCEPT, and what the NSSF was asked for. The NGAP message around it
/// has octets that are never the same twice (the MAC, the key).
async fn first_registration(
    id: u64,
    requested: &[SNssai],
    nssai: serde_json::Value,
    nssf: Option<serde_json::Value>,
    setup: impl Fn(&mut crate::context::AmfUe),
) -> (Option<Vec<SNssai>>, Vec<u8>, Vec<Query>) {
    let kind = crate::gmm_build::registration_type::INITIAL;
    let (allowed, sent, selections) =
        messages_to_the_ue(true, kind, id, requested, nssai, nssf, setup).await;
    let nas = |p: &Vec<u8>| match super::handler_tests::decode_sent(p) {
        Sent::DownlinkNas { nas_pdu, .. } => Some(nas_pdu),
        _ => decode_ics(p)?.nas_pdu,
    };
    let accept = |n: &Vec<u8>| dl_nas_message_type(n) == Some(message_type::REGISTRATION_ACCEPT);
    let mut accepts = sent.iter().filter_map(nas).filter(accept);
    let plain = accepts.next().expect("a REGISTRATION ACCEPT")[7..].to_vec();
    assert_eq!(accepts.next(), None);
    (allowed, plain, selections)
}

/// **#3285, TS 29.531 Table 6.1.3.2.3.1-1 and Table 6.1.6.2.10-1.** The NSSF is told the PLMN
/// of a UE of another one, the groups of the subscribed slices, and that the UE supports
/// them, or else that the UDM wants such a UE to have every slice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nssf_is_told_the_home_plmn_and_the_slice_groups() {
    let mut suppressed = grouped_subscription();
    suppressed["suppressNssrgInd"] = true.into();
    let away = PlmnId::new("999", "70");
    for (n, nssai, knows, home, told) in [
        (
            0,
            grouped_subscription(),
            true,
            away,
            serde_json::json!([true, null]),
        ),
        (
            1,
            suppressed.clone(),
            false,
            PlmnId::new("001", "01"),
            serde_json::json!([false, true]),
        ),
        // Of a UE that supports the groups the UDM's word is not needed.
        (
            2,
            suppressed,
            true,
            PlmnId::default(),
            serde_json::json!([true, null]),
        ),
        (
            3,
            grouped_subscription(),
            false,
            PlmnId::default(),
            serde_json::json!([null, null]),
        ),
    ] {
        let requested = [s(1), s(3)];
        let at_home = n != 0;
        let (_, _, selections) = first_registration(7_328_500 + n, &requested, nssai, None, |ue| {
            ue.gmm_capability.nssrg = knows;
            ue.home_plmn_id = home.clone();
        })
        .await;
        assert_eq!(selections.len(), 1, "case {n}");
        let home = serde_json::json!({ "mcc": "999", "mnc": "70" });
        let wanted = (!at_home).then_some(&home);
        assert_eq!(selections[0].get("home-plmn-id"), wanted, "case {n}");
        let info = &selections[0]["slice-info-request-for-registration"];
        let said = serde_json::json!([info["ueSupNssrgInd"], info["suppressNssrgInd"]]);
        assert_eq!(said, told, "case {n}");
        let groups = &info["subscribedNssai"][1]["subscribedNsSrgList"];
        assert_eq!(*groups, serde_json::json!(["2", "3"]), "case {n}");
    }
}

/// **#3285, TS 23.501 §5.15.12.** Requested slices that are served here and share no group
/// are not allowed together: the one named first is. The UE's configuration is not up to
/// date, so it gets a new one, with the groups when it supports them. The one left out is in
/// no rejected list, and the NSSF is not asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slices_without_a_common_group_are_not_allowed_together() {
    let mut nssai = grouped_subscription();
    nssai["additionalSnssaiData"]["2-00000A"]["subscribedNsSrgList"] = serde_json::json!(["3"]);
    let nssrg = [
        &[0x70, 0, 20][..],
        &[4, 1, 1, 1, 2],
        &[6, 4, 2, 0, 0, 0xA, 3],
        &[4, 1, 3, 2, 1],
    ];
    let mut all = nssrg.concat();
    all[2] = (all.len() - 3) as u8;
    for (n, knows, configured, groups) in [
        (
            0,
            true,
            &[0x31, 9, 1, 1, 4, 2, 0, 0, 0xA, 1, 3][..],
            Some(all),
        ),
        // SST 3 has all groups of the default slice, and SST 2 not.
        (1, false, &[0x31, 4, 1, 1, 1, 3], None),
    ] {
        let (allowed, sent, selections) =
            first_registration(7_328_510 + n, &[S2A, s(1)], nssai.clone(), None, |ue| {
                ue.gmm_capability.nssrg = knows;
            })
            .await;
        assert_eq!(allowed, Some(vec![S2A]), "case {n}");
        assert!(has(&sent, configured), "case {n}: {sent:02x?}");
        if let Some(groups) = &groups {
            assert!(has(&sent, groups), "case {n}: {sent:02x?}");
        }
        let accept = registration_accept_of_plain(&sent);
        let told = accept.nssrg_information.is_some();
        assert_eq!(told, groups.is_some(), "case {n}: {accept:?}");
        assert_eq!(accept.rejected_nssai, None, "case {n}");
        assert_eq!(selections, vec![], "case {n}");
    }
    // One without support that the UDM wants to have every slice: it has them already.
    nssai["suppressNssrgInd"] = true.into();
    let (allowed, sent, _) = first_registration(7_328_513, &[S2A, s(1)], nssai, None, |_| ()).await;
    assert_eq!(allowed, Some(vec![S2A]));
    let accept = registration_accept_of_plain(&sent);
    assert_eq!(accept.configured_nssai, None);
    assert_eq!(accept.nssrg_information, None);
    // With a common group both are allowed, and there is nothing new to tell.
    let (allowed, sent, _) = first_registration(
        7_328_512,
        &[S2A, s(1)],
        grouped_subscription(),
        None,
        |ue| {
            ue.gmm_capability.nssrg = true;
        },
    )
    .await;
    assert_eq!(allowed, Some(vec![S2A, s(1)]));
    let accept = registration_accept_of_plain(&sent);
    assert_eq!(accept.configured_nssai, None);
    assert_eq!(accept.nssrg_information, None);
}

/// **#3285, TS 24.501 §7.6.2 and Table 8.2.7.1.1.** The UE ignores an IE that is out of
/// sequence: the SOR container, the UE radio capability ID or its deletion indication, and
/// then the NSSRG information.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_groups_are_the_last_ie_of_the_accept() {
    let _racs = crate::racs::tests::guard();
    let mut nssai = grouped_subscription();
    nssai["additionalSnssaiData"]["2-00000A"]["subscribedNsSrgList"] = serde_json::json!(["3"]);
    // Of a UE that supports the groups the UDM's word changes nothing.
    nssai["suppressNssrgInd"] = true.into();
    let steering = serde_json::json!({ "sorInfo": {
        "ackInd": false,
        "steeringContainer": [{ "plmnId": { "mcc": "001", "mnc": "01" } }],
        "sorMacIausf": "000102030405060708090a0b0c0d0e0f",
        "countersor": "0001",
        "provisioningTime": "2026-01-01T00:00:00Z",
    }});
    let mut other = crate::context::AmfUe::default();
    crate::steering::take_from(&mut steering.clone(), &mut other);
    let sor = crate::steering::accept_ie(&mut other, 0, false);
    assert_eq!(sor[0], 0x73);
    let groups = [
        &[0x70, 0, 17][..],
        &[4, 1, 1, 1, 2],
        &[6, 4, 2, 0, 0, 0xA, 3],
        &[4, 1, 3, 2, 1],
    ]
    .concat();
    let id = [1, 5, 0, 0, 0, 0, 0x10];
    let with_id = [&[0x67, 7][..], &id].concat();
    for (n, sor, racs) in [
        (0, sor.clone(), with_id.clone()),
        (1, sor, vec![0xE1]),
        (2, vec![], with_id),
        (3, vec![], vec![]),
    ] {
        nssai["amData"] = match sor.is_empty() {
            true => serde_json::json!({}),
            false => steering.clone(),
        };
        let (_, sent, _) =
            first_registration(7_328_514 + n, &[S2A, s(1)], nssai.clone(), None, |ue| {
                ue.gmm_capability.nssrg = true;
                ue.racs_supported = !racs.is_empty();
                ue.ue_radio_capability_id = (racs.len() > 1).then(|| id.to_vec());
                ue.ue_radio_capability_id_deletion_owed = racs.len() == 1;
            })
            .await;
        let end = [&sor[..], &racs, &groups].concat();
        assert!(has(&sent, &end), "case {n}: {end:02x?} in {sent:02x?}");
        let count = sent.windows(4).filter(|w| w == &&groups[..4]).count();
        assert_eq!(count, 1, "case {n}: {sent:02x?}");
    }
}

/// **#3274, TS 23.501 §5.15.5.2.1.** The Configured NSSAI that the NSSF returns goes to the
/// UE in the REGISTRATION ACCEPT, with the mapped slices and, for a UE that supports them,
/// the groups. The record keeps none of it for a later one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_configured_nssai_of_the_nssf_goes_to_the_ue() {
    let answer = serde_json::json!({
        "allowedNssaiList": [{
            "allowedSnssaiList": [{ "allowedSnssai": { "sst": 1 } }],
            "accessType": "3GPP_ACCESS",
        }],
        "configuredNssai": [
            { "configuredSnssai": { "sst": 1 } },
            { "configuredSnssai": { "sst": 103 }, "mappedHomeSnssai": { "sst": 3 } },
            { "configuredSnssai": { "sst": 300 } },
        ],
    });
    let (allowed, sent, selections) = first_registration(
        7_327_401,
        &[s(1), s(3)],
        grouped_subscription(),
        Some(answer),
        |ue| ue.gmm_capability.nssrg = true,
    )
    .await;
    assert_eq!((allowed, selections.len()), (Some(vec![s(1)]), 1));
    let configured = [0x31, 5, 1, 1, 2, 103, 3];
    assert!(has(&sent, &configured), "{sent:02x?}");
    let groups = [0x70, 0, 11, 4, 1, 1, 1, 2, 5, 2, 103, 3, 2, 1];
    assert!(has(&sent, &groups), "{sent:02x?}");

    let mut ue = crate::context::AmfUe::default();
    ue.access_type = 1;
    let subscription = crate::slice_selection::Subscription::from_json(&subscription());
    ue.configured_nssai =
        crate::configured_nssai::ConfiguredNssai::of_subscription(&subscription, true);
    ue.nssai_from_default = true;
    let first = registration_accept_once(&mut ue, None, None, 0).expect("built");
    let second = registration_accept_once(&mut ue, None, None, 0).expect("built");
    assert!(has(&first, &[0x31, 9]) && !has(&second, &[0x31, 9]));
    assert!(!ue.nssai_from_default);
}

/// **#4003, TS 23.501 §5.15.5.2.1 (B).** A UE of another PLMN requests slices of this one. The
/// NSSF maps them to the subscribed ones: it is allowed them, and none is rejected. At home the
/// same request is answered without the NSSF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_roamer_registers_with_its_mapped_slice_4003() {
    let answer = serde_json::json!({
        "allowedNssaiList": [{
            "allowedSnssaiList": [
                { "allowedSnssai": { "sst": 5 }, "mappedHomeSnssai": { "sst": 1 } },
            ],
            "accessType": "3GPP_ACCESS",
        }],
    });
    let nssai = serde_json::json!({ "defaultSingleNssais": [{ "sst": 1 }] });
    for (n, home, wanted) in [
        (0, PlmnId::new("999", "70"), Some(vec![s(5)])),
        (1, PlmnId::new("001", "01"), Some(vec![s(1)])),
    ] {
        let id = 7_400_301 + n;
        let (allowed, sent, selections) =
            first_registration(id, &[s(5)], nssai.clone(), Some(answer.clone()), |ue| {
                ue.home_plmn_id = home.clone();
                let ctx = crate::context::amf_self();
                let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
                ctx.plmn_support[0].s_nssai = vec![s(1), s(5)];
            })
            .await;
        let roams = n == 0;
        assert_eq!(allowed, wanted, "case {n}");
        assert_eq!(selections.len(), usize::from(roams), "case {n}");
        let accept = registration_accept_of_plain(&sent);
        assert_eq!(
            accept.rejected_nssai.is_none(),
            roams,
            "case {n}: {accept:?}"
        );
        let configured = [0x31, 3, 2, 5, 1];
        assert_eq!(has(&sent, &configured), roams, "case {n}: {sent:02x?}");
    }

    // There is nothing to map for an emergency registration, nor without a list of slices.
    use crate::gmm_build::registration_type::{EMERGENCY, INITIAL};
    for (n, kind, nssai) in [(2, EMERGENCY, nssai), (3, INITIAL, serde_json::json!({}))] {
        let id = 7_400_301 + n;
        let answer = Some(answer.clone());
        let (_, _, selections) = messages_to_the_ue(true, kind, id, &[s(5)], nssai, answer, |ue| {
            ue.home_plmn_id = PlmnId::new("999", "70");
        })
        .await;
        assert_eq!(selections, vec![], "case {n}");
    }
}

/// **#4011.** What a roamer says of its Requested NSSAI goes to the NSSF, and the Allowed NSSAI
/// has the S-NSSAI of the home PLMN: the one of the NSSF, else the one of the UE. At home the
/// NSSF gets no mapping and the UE neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_mapping_of_a_roamer_goes_to_the_nssf_and_back_4011() {
    let nssai = serde_json::json!({
        "defaultSingleNssais": [{ "sst": 1 }],
        "singleNssais": [{ "sst": 2 }],
    });
    let answer = |home: Option<u8>| {
        let mut one = serde_json::json!({ "allowedSnssai": { "sst": 5 } });
        if let Some(home) = home {
            one["mappedHomeSnssai"] = serde_json::json!({ "sst": home });
        }
        Some(serde_json::json!({
            "allowedNssaiList": [{ "allowedSnssaiList": [one], "accessType": "3GPP_ACCESS" }],
        }))
    };
    let away = PlmnId::new("999", "70");
    let own = PlmnId::new("001", "01");
    for (n, home, named, of_the_nssf, told) in [
        (0, &away, Some(2), Some(1), &[0x15, 3, 2, 5, 1][..]),
        (1, &away, Some(2), None, &[0x15, 3, 2, 5, 2]),
        (2, &away, None, None, &[0x15, 2, 1, 5]),
        // Not one that is not subscribed.
        (3, &away, Some(9), None, &[0x15, 2, 1, 5]),
        (4, &own, Some(2), Some(1), &[0x15, 2, 1, 1]),
    ] {
        let id = 7_401_101 + n;
        let setup = |ue: &mut crate::context::AmfUe| {
            ue.home_plmn_id = home.clone();
            let named = named.map(|sst| crate::slice_mapping::MappedSlice {
                s_nssai: s(5),
                home: s(sst),
            });
            crate::slice_mapping::request_names(ue, named.into_iter().collect());
            let ctx = crate::context::amf_self();
            let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
            ctx.plmn_support[0].s_nssai = vec![s(1), s(5)];
        };
        let answer = answer(of_the_nssf);
        let (_, sent, asked) = first_registration(id, &[s(5)], nssai.clone(), answer, setup).await;
        assert!(has(&sent, told), "case {n}: {sent:02x?}");
        assert_eq!(asked.len(), usize::from(n != 4), "case {n}");
        let configured = [&[0x31], &told[1..]].concat();
        assert_eq!(has(&sent, &configured), n != 4, "case {n}: {sent:02x?}");
        if let Some(asked) = asked.first() {
            let info = &asked["slice-info-request-for-registration"];
            let mapped = named.map(|sst| {
                serde_json::json!([
                    { "servingSnssai": { "sst": 5 }, "homeSnssai": { "sst": sst } },
                ])
            });
            assert_eq!(info.get("mappingOfNssai"), mapped.as_ref(), "case {n}");
            assert_eq!(info.get("defaultConfiguredSnssaiInd"), None, "case {n}");
        }
    }
}

/// **#4041, TS 23.501 §5.15.4.1.** A roamer's slice that nobody maps, and that it is subscribed
/// to, stands for itself: the Allowed NSSAI says so. At home it has no mapping.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slice_with_the_same_value_at_home_is_mapped_4041() {
    let nssai = serde_json::json!({ "defaultSingleNssais": [{ "sst": 1 }] });
    for (n, home, told) in [
        (0, PlmnId::new("999", "70"), &[0x15, 3, 2, 1, 1][..]),
        (1, PlmnId::new("001", "01"), &[0x15, 2, 1, 1]),
    ] {
        let (allowed, sent, asked) =
            first_registration(40_410_101 + n, &[s(1)], nssai.clone(), None, |ue| {
                ue.home_plmn_id = home.clone();
            })
            .await;
        assert_eq!(allowed, Some(vec![s(1)]), "case {n}");
        assert_eq!(asked.len(), usize::from(n == 0), "case {n}");
        assert!(has(&sent, told), "case {n}: {sent:02x?}");
    }
}

/// What nssfd says without `nssf.nssai_mapping` of a UE that requests SST 1 and is subscribed
/// as [`subscription`] says.
fn of_nssfd_without_a_mapping() -> serde_json::Value {
    serde_json::json!({
        "supportedFeatures": "1",
        "allowedNssaiList": [{
            "allowedSnssaiList": [{
                "allowedSnssai": { "sst": 1 },
                "nsiInformationList": [{ "nrfId": "https://127.0.0.1:1", "nsiId": "1" }],
            }],
            "accessType": "3GPP_ACCESS",
        }],
        "configuredNssai": [
            { "configuredSnssai": { "sst": 1 } },
            { "configuredSnssai": { "sst": 2, "sd": "00000a" } },
            { "configuredSnssai": { "sst": 3 } },
        ],
    })
}

/// **#4041.** An NSSF without a mapping takes no slice away from a roamer: the subscribed ones
/// that this AMF serves stay, also the ones of `amf.allow_all_subscribed_nssai`. None is
/// rejected, and there is no Configured NSSAI.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_nssf_without_a_mapping_takes_no_slice_away_4041() {
    struct AllowsAll;
    impl AllowsAll {
        fn put(allows: bool) {
            let ctx = crate::context::amf_self();
            let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
            ctx.allow_all_subscribed_nssai = allows;
        }
    }
    impl Drop for AllowsAll {
        fn drop(&mut self) {
            Self::put(false);
        }
    }
    let away = PlmnId::new("999", "70");
    for (n, requested, allows_all, wanted) in [
        (0, &[s(1)][..], false, vec![s(1)]),
        (1, &[], false, vec![s(1)]),
        (2, &[s(1)], true, vec![s(1), S2A]),
        (3, &[], true, vec![s(1), S2A]),
    ] {
        let _allows = AllowsAll;
        let answer = Some(of_nssfd_without_a_mapping());
        let id = 40_410_201 + n;
        let (allowed, sent, asked) =
            first_registration(id, requested, subscription(), answer, |ue| {
                ue.home_plmn_id = away.clone();
                AllowsAll::put(allows_all);
            })
            .await;
        assert_eq!((allowed, asked.len()), (Some(wanted), 1), "case {n}");
        let accept = registration_accept_of_plain(&sent);
        assert_eq!(accept.configured_nssai, None, "case {n}");
        assert_eq!(accept.rejected_nssai, None, "case {n}");
    }
}

/// **#4041.** An update of a roamer that keeps its slices asks nobody. One that requests others
/// asks about them, also in the same tracking area.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_of_a_roamer_asks_about_other_slices_only_4041() {
    let before = Before {
        roams: true,
        ..Default::default()
    };
    let periodic = crate::gmm_build::registration_type::PERIODIC_UPDATING;
    for (n, kind, requested, asked) in [
        (0, MOBILITY, None, 0),
        (1, MOBILITY, Some(&[s(1)][..]), 0),
        (2, periodic, None, 0),
        (3, MOBILITY, Some(&[s(1), S2A]), 1),
    ] {
        let request = update_request(kind, requested, None, None);
        let got = update(7_404_101 + n, request, subscription(), before).await;
        assert_eq!(got.selections, asked, "case {n}");
        assert_eq!(got.allowed.len(), 1 + asked, "case {n}");
        assert_eq!(got.sessions, [1], "case {n}");
    }
}

/// The answer of an NSSF that allows SST 1 and has the Configured NSSAI `configured`.
fn configures(configured: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "allowedNssaiList": [{
            "allowedSnssaiList": [{ "allowedSnssai": { "sst": 1 } }],
            "accessType": "3GPP_ACCESS",
        }],
        "configuredNssai": configured,
    })
}

/// The Configured NSSAI IE with every slice of [`subscription`].
const ALL_SUBSCRIBED: [u8; 11] = [0x31, 9, 1, 1, 4, 2, 0, 0, 0xA, 1, 3];

/// **#4033, TS 24.501 §5.5.1.2.4 d).** A UE that uses the default configured NSSAI gets a
/// Configured NSSAI: that of the NSSF when it is asked, else its subscribed slices. For a UE of
/// another PLMN the NSSF is asked, and without its answer there is none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_with_the_default_configured_nssai_is_configured_4033() {
    let own = PlmnId::new("001", "01");
    let away = PlmnId::new("999", "70");
    let one = configures(serde_json::json!([{ "configuredSnssai": { "sst": 1 } }]));
    let none = configures(serde_json::json!([]));
    let of_the_nssf = [0x31, 2, 1, 1];
    for (n, is_default, home, requested, answer, asked, wanted) in [
        (
            0,
            true,
            &own,
            &[s(1)][..],
            None,
            0,
            Some(&ALL_SUBSCRIBED[..]),
        ),
        (1, false, &own, &[s(1)], None, 0, None),
        // SST 3 is not served here.
        (
            2,
            true,
            &own,
            &[s(1), s(3)],
            Some(&one),
            1,
            Some(&of_the_nssf),
        ),
        (
            3,
            true,
            &own,
            &[s(1), s(3)],
            Some(&none),
            1,
            Some(&ALL_SUBSCRIBED),
        ),
        (4, true, &own, &[s(1), s(3)], None, 1, Some(&ALL_SUBSCRIBED)),
        (5, false, &own, &[s(1), s(3)], None, 1, None),
        (
            6,
            true,
            &away,
            &[s(1)],
            Some(&one),
            1,
            Some(&[0x31, 3, 2, 1, 1]),
        ),
        (7, true, &away, &[s(1)], None, 1, None),
        (8, false, &away, &[s(1)], Some(&one), 1, None),
    ] {
        let (allowed, sent, selections) = first_registration(
            40_330_301 + n,
            requested,
            subscription(),
            answer.cloned(),
            |ue| {
                ue.nssai_from_default = is_default;
                ue.home_plmn_id = home.clone();
            },
        )
        .await;
        assert_eq!(allowed, Some(vec![s(1)]), "case {n}");
        assert_eq!(selections.len(), asked, "case {n}");
        for query in &selections {
            let info = &query["slice-info-request-for-registration"];
            let is_told = info.get("defaultConfiguredSnssaiInd") == Some(&true.into());
            assert_eq!(is_told, is_default, "case {n}");
        }
        let accept = registration_accept_of_plain(&sent);
        assert_eq!(accept.configured_nssai.is_some(), wanted.is_some(), "{n}");
        assert!(wanted.is_none_or(|ie| has(&sent, ie)), "{n}: {sent:02x?}");
    }

    // With `amf.ask_nssf: always` the NSSF is asked though the AMF serves the slice.
    for (n, is_default) in [(31, true), (32, false)] {
        let setup = |ue: &mut crate::context::AmfUe| ue.nssai_from_default = is_default;
        let id = 40_330_300 + n;
        let requested = [s(1)];
        let done = first_registration(id, &requested, subscription(), Some(one.clone()), setup);
        let (_, sent, selections) = ALWAYS_ASKED.scope((None, None), done).await;
        assert_eq!(selections.len(), 1, "case {n}");
        assert!(!has(&sent, &ALL_SUBSCRIBED), "case {n}");
        assert_eq!(has(&sent, &of_the_nssf), is_default, "{n}: {sent:02x?}");
    }

    // Not for an emergency registration.
    let kind = crate::gmm_build::registration_type::EMERGENCY;
    let (_, sent, _) = messages_to_the_ue(
        true,
        kind,
        40_330_321,
        &[s(1)],
        subscription(),
        None,
        |ue| ue.nssai_from_default = true,
    )
    .await;
    assert!(!sent.is_empty() && !has(&sent.concat(), &ALL_SUBSCRIBED));
}

/// **#4033, TS 24.501 §5.5.1.3.4 d).** The same for a registration update, also when it requests
/// the slices that the UE has. Its session goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_with_the_default_configured_nssai_is_answered_with_one_4033() {
    for (n, requested, indication, wanted) in [
        (0, Some(&[s(1)][..]), 0x92, true),
        (1, Some(&[s(1)]), 0x91, false),
        // It says how the Requested NSSAI was made, and there is none.
        (2, None, 0x92, false),
    ] {
        let mut request = update_request(MOBILITY, requested, None, None);
        request.push(indication);
        let id = 7_403_301 + n;
        let got = update(id, request, subscription(), Before::default()).await;
        assert_eq!(has(got.accept(), &ALL_SUBSCRIBED), wanted, "case {n}");
        assert_eq!((got.allowed.clone(), got.selections), (vec![s(1)], 0));
        assert_eq!(got.sessions, [1], "case {n}");
    }
}

/// **TS 29.531 Table 6.1.6.2.10-1.** `requestedNssai` has at least one S-NSSAI. For a UE that
/// requests none the member is left out, and the UE gets the default slices of the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_that_requests_no_slice_is_asked_about_4032() {
    let answer = serde_json::json!({
        "allowedNssaiList": [{
            "allowedSnssaiList": [
                { "allowedSnssai": { "sst": 5 }, "mappedHomeSnssai": { "sst": 1 } },
            ],
            "accessType": "3GPP_ACCESS",
        }],
    });
    let nssai = serde_json::json!({ "defaultSingleNssais": [{ "sst": 1 }] });
    for (n, requested) in [(0, &[][..]), (1, &[s(5)])] {
        let (allowed, sent, asked) = first_registration(
            40_320_101 + n,
            requested,
            nssai.clone(),
            Some(answer.clone()),
            |ue| {
                ue.home_plmn_id = PlmnId::new("999", "70");
                let ctx = crate::context::amf_self();
                let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
                ctx.plmn_support[0].s_nssai = vec![s(5)];
            },
        )
        .await;
        assert_eq!(allowed, Some(vec![s(5)]), "case {n}");
        assert!(has(&sent, &[0x15, 3, 2, 5, 1]), "case {n}: {sent:02x?}");
        let info = &asked[0]["slice-info-request-for-registration"];
        let member = (n == 1).then(|| serde_json::json!([{ "sst": 5 }]));
        assert_eq!(info.get("requestedNssai"), member.as_ref(), "case {n}");
        assert!(info["subscribedNssai"].is_array(), "case {n}");
    }

    // At home, with `amf.ask_nssf: always`.
    let two = serde_json::json!({
        "defaultSingleNssais": [{ "sst": 1 }, { "sst": 2, "sd": "00000A" }],
    });
    let of_one = Some(configures(serde_json::json!([])));
    let done = first_registration(40_320_111, &[], two, of_one, |_| {});
    let (allowed, _, asked) = ALWAYS_ASKED.scope((None, None), done).await;
    assert_eq!(allowed, Some(vec![s(1)]), "what the NSSF allows");
    let info = &asked[0]["slice-info-request-for-registration"];
    assert_eq!(info.get("requestedNssai"), None);
}

/// **#4011, TS 29.518 Table 6.1.6.2.34-1.** A roamer comes with a mobility registration that
/// names no home S-NSSAI. The one of the old AMF goes to the NSSF, and stays when the answer
/// has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_mapping_of_the_old_amf_counts_4011() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let answer = serde_json::json!({
        "allowedNssaiList": [{
            "allowedSnssaiList": [{ "allowedSnssai": { "sst": 5 } }],
            "accessType": "3GPP_ACCESS",
        }],
    });
    let nssai = serde_json::json!({ "defaultSingleNssais": [{ "sst": 1 }] });
    let (_nf, port, asked) = stand_in(nssai, Some(answer)).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let (_pcf, _nssf) = (PcfEnv::set(port), NssfEnv::set(port));
    crate::context::amf_context_init(64, 1024, 4096);
    let _guamis = super::serve_only_local_guami();
    let _serves = Serves::set(&[s(1), s(5)]);
    let mut server = capturing_ngap_server().await;
    server.udm_override = Some(("127.0.0.1".to_string(), port));
    let id = 7_401_501;
    secured_registered_ue(&mut server, id, 61);
    let supi = format!("imsi-99970{id:010}");
    let mapping = serde_json::json!([
        { "mappedSnssai": { "sst": 5 }, "hSnssai": { "sst": 1 } },
    ]);
    let old = PendingContextTransfer {
        peer_host: "127.0.0.1".to_string(),
        peer_port: port,
        presented: foreign_guti_1731(id as u32),
        supi: supi.clone(),
        ue_context: serde_json::json!({
            "supi": supi,
            "mmContextList": [{ "accessType": "3GPP_ACCESS", "nssaiMappingList": mapping }],
        }),
        to_release: Vec::new(),
        own_updates: Arc::default(),
    };
    server.ue_auth_state.with_mut(id, |state| {
        state.registered = false;
        state.amf_ue.supi = Some(supi);
        let mobility = crate::gmm_build::registration_type::MOBILITY_UPDATING;
        state.amf_ue.registration_type = mobility;
        state.amf_ue.requested_nssai = vec![s(5)];
        state.amf_ue.nr_tai.plmn_id = old.presented.plmn_id.clone();
        state.amf_ue.nr_tai.tac = 1;
        state.pending_context_transfer = Some(Box::new(old));
    });
    let _ = server.complete_registration(ASSOC, id, 61).await;
    server.settle_steps().await;
    let state = server.ue_auth_state.get(id).expect("registered");
    assert_eq!(state.amf_ue.allowed_nssai, [s(5)]);
    let home = crate::slice_mapping::home_slice(&state.amf_ue, &s(5));
    assert_eq!(home, Some(s(1)));
    let selections = asked.lock().expect("asked").selections.clone();
    assert_eq!(selections.len(), 1);
    assert_eq!(
        selections[0]["slice-info-request-for-registration"]["mappingOfNssai"],
        serde_json::json!([{ "servingSnssai": { "sst": 5 }, "homeSnssai": { "sst": 1 } }])
    );
    server.forget_ue(id);
}

/// **#4011.** A slice that has the value of a subscribed one, and stands for another one at
/// home, is the NSSF's to decide. #4041: each of a roamer is asked about. It gets a new
/// Configured NSSAI only when the UE has another slice in mind than its value says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slice_that_stands_for_another_one_is_asked_about_4011() {
    let nssai = serde_json::json!({ "defaultSingleNssais": [{ "sst": 1 }] });
    let answer = configures(serde_json::json!([{ "configuredSnssai": { "sst": 1 } }]));
    for (n, home, is_configured) in [(0, 2, true), (1, 1, false)] {
        let answer = Some(answer.clone());
        let id = 7_401_201 + n;
        let (_, sent, asked) = first_registration(id, &[s(1)], nssai.clone(), answer, |ue| {
            ue.home_plmn_id = PlmnId::new("999", "70");
            let named = crate::slice_mapping::MappedSlice {
                s_nssai: s(1),
                home: s(home),
            };
            crate::slice_mapping::request_names(ue, vec![named]);
        })
        .await;
        assert_eq!(asked.len(), 1, "home SST {home}");
        let configured = registration_accept_of_plain(&sent).configured_nssai;
        assert_eq!(configured.is_some(), is_configured, "home SST {home}");
    }
}

/// **#4011, TS 24.501 §9.11.2.8.** The Requested NSSAI of a registration update names the
/// S-NSSAI of the home PLMN. It stays on the record. An S-NSSAI of a length that there is not
/// is left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_names_the_home_slices_4011() {
    let mobility = crate::gmm_build::registration_type::MOBILITY_UPDATING;
    let answer = serde_json::json!({
        "allowedNssaiList": [{
            "allowedSnssaiList": [{ "allowedSnssai": { "sst": 5 } }],
            "accessType": "3GPP_ACCESS",
        }],
    });
    let nssai = serde_json::json!({ "defaultSingleNssais": [{ "sst": 1 }] });
    for (n, items, wanted) in [
        (0, &[2, 5, 1][..], Some(s(1))),
        (1, &[3, 6, 0, 0, 2, 5, 1], Some(s(1))),
        (2, &[1, 5], None),
    ] {
        let mut request = update_request(mobility, None, None, None);
        request.extend_from_slice(&[0x2F, items.len() as u8]);
        request.extend_from_slice(items);
        let before = Before {
            roams: true,
            ..Default::default()
        };
        let nssf = (Some(answer.clone()), None);
        let done = update(7_401_301 + n, request, nssai.clone(), before);
        let done = ALWAYS_ASKED.scope(nssf, done).await;
        assert_eq!(done.allowed, [s(5)], "case {n}");
        assert_eq!(done.mapped, wanted, "case {n}");
        let info = &done.asked[0]["slice-info-request-for-registration"];
        assert_eq!(info["requestedNssai"], serde_json::json!([{ "sst": 5 }]));
        assert_eq!(info.get("mappingOfNssai").is_some(), n != 2, "case {n}");
    }
}

/// **#4011, TS 29.502 §6.1.6.2.2, TS 23.502 §4.3.2.2.1.** The SMF gets the S-NSSAI of the home
/// PLMN of a roamer's session, and the DNN is that of the subscription to it. The UE can name
/// it with the session. Without a slice the session is on the default one of the subscription.
/// At home, and for an emergency session, the SMF gets none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_smf_gets_the_home_slice_of_a_session_4011() {
    let nssai = serde_json::json!({
        "defaultSingleNssais": [{ "sst": 1 }],
        "singleNssais": [{ "sst": 2 }],
    });
    let select = serde_json::json!({ "subscribedSnssaiInfos": {
        "1": { "dnnInfos": [{ "dnn": "ims", "defaultDnnIndicator": true }] },
        "2": { "dnnInfos": [{ "dnn": "xr", "defaultDnnIndicator": true }] },
        "3": { "dnnInfos": [{ "dnn": "a" }, { "dnn": "b" }] },
        "5": { "dnnInfos": [{ "dnn": "wrong", "defaultDnnIndicator": true }] },
    } });
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    let (_nf, port, asked) = stand_in(nssai.clone(), None).await;
    let _env = super::SmfEnvGuard::acquire(port).await;
    let mut server = capturing_ngap_server().await;
    // The DNN that is configured for a slice of this PLMN.
    let configured = |new| {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        std::mem::replace(&mut ctx.default_dnn, new)
    };
    let before = configured(vec![
        crate::smf_selection::ConfiguredDnn {
            s_nssai: s(3),
            dnn: "a".to_string(),
        },
        crate::smf_selection::ConfiguredDnn {
            s_nssai: s(6),
            dnn: "b".to_string(),
        },
    ]);
    let of_nssf = |s_nssai, home| crate::slice_mapping::MappedSlice {
        s_nssai: s(s_nssai),
        home: s(home),
    };
    let on = |slice: &'static [u8]| Asks {
        slice: Some(slice),
        ..Default::default()
    };
    let both = vec![of_nssf(6, 2), of_nssf(5, 1)];
    let emergency = Asks {
        emergency: true,
        ..Default::default()
    };
    let sos = server.emergency.emergency_dnn().to_string();
    let emergency_sst = {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.emergency_s_nssai().sst
    };
    let of_emergency = vec![of_nssf(emergency_sst, 2)];
    let away = PlmnId::new("999", "70");
    let own = PlmnId::new("001", "01");
    for (n, home, given, asks, wanted) in [
        (0, &away, both.clone(), on(&[5]), (5, Some(1), Some("ims"))),
        (1, &away, both.clone(), on(&[6]), (6, Some(2), Some("xr"))),
        (
            2,
            &away,
            both.clone(),
            Asks::default(),
            (5, Some(1), Some("ims")),
        ),
        // What the NSSF says goes before what the UE says.
        (
            3,
            &away,
            both.clone(),
            on(&[5, 2]),
            (5, Some(1), Some("ims")),
        ),
        (
            8,
            &away,
            vec![of_nssf(6, 3)],
            on(&[6]),
            (6, Some(3), Some("b")),
        ),
        (4, &away, vec![], on(&[6, 2]), (6, Some(2), Some("xr"))),
        // #4041: subscribed as it is.
        (9, &away, vec![], on(&[2]), (2, Some(2), Some("xr"))),
        (10, &own, vec![], on(&[2]), (2, None, Some("xr"))),
        // Not subscribed: it is not taken.
        (5, &away, vec![], on(&[6, 9]), (6, None, None)),
        (6, &own, both.clone(), on(&[5, 1]), (5, None, Some("wrong"))),
        (
            7,
            &away,
            of_emergency,
            emergency,
            (emergency_sst, None, Some(sos.as_str())),
        ),
    ] {
        let (ue, ran) = (7_401_401 + n, 6_411 + n as u32);
        secured_registered_ue(&mut server, ue, ran);
        server.ue_auth_state.with_mut(ue, |state| {
            state.initial_context_setup_response_received = true;
            let ue = &mut state.amf_ue;
            ue.home_plmn_id = home.clone();
            ue.nr_tai.plmn_id = own.clone();
            ue.allowed_nssai = vec![s(6), s(5), s(2)];
            ue.am_data = Some(serde_json::json!({ "nssai": nssai }));
            ue.smf_select_data = Some(Box::new(select.clone()));
            crate::slice_mapping::put(ue, given);
        });
        establish(&mut server, (ue, ran), 5, asks, 0).await;
        let mut asked = asked.lock().expect("asked");
        let (slice, home, dnn) = wanted;
        let slice = serde_json::json!(slice);
        let got = std::mem::take(&mut asked.session_slices);
        assert_eq!(got.len(), 1, "case {n}");
        assert_eq!(got[0]["sst"], slice, "case {n}");
        let home = home.map(|sst: u8| serde_json::json!({ "sst": sst }));
        assert_eq!(std::mem::take(&mut asked.session_homes), [home], "case {n}");
        let dnn = dnn.map(str::to_string);
        assert_eq!(std::mem::take(&mut asked.session_dnns), [dnn], "case {n}");
        drop(asked);
        server.forget_ue(ue);
        super::handler_tests::forget_amf_sessions(ue);
    }
    configured(before);
}

/// **#3285.** The same for a registration update, whose own 5GMM capability IE says that the
/// UE supports the groups.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_allows_slices_of_one_group() {
    let mut nssai = grouped_subscription();
    nssai["additionalSnssaiData"]["2-00000A"]["subscribedNsSrgList"] = serde_json::json!(["3"]);
    for (n, capability) in [None, Some([0x10, 5, 0, 0, 0, 0, 1])]
        .into_iter()
        .enumerate()
    {
        let mut request = update_request(MOBILITY, Some(&[S2A, s(1)]), None, None);
        request.extend(capability.into_iter().flatten());
        let got = update(
            7_328_520 + n as u64,
            request,
            nssai.clone(),
            Before::default(),
        )
        .await;
        assert_eq!(got.allowed, vec![S2A], "case {n}");
        assert_eq!(got.sessions, Vec::<u8>::new(), "case {n}");
        let accept = registration_accept_of(got.accept());
        let configured = accept.configured_nssai.expect("a Configured NSSAI");
        let configured: Vec<u8> = configured.s_nssai_list.iter().map(|s| s.sst).collect();
        let (wanted, told) = [(vec![1, 3], false), (vec![1, 2, 3], true)][n].clone();
        assert_eq!(configured, wanted, "case {n}");
        assert_eq!(accept.nssrg_information.is_some(), told, "case {n}");
    }
    // A UE without support that has every slice, as the UDM wants, is up to date.
    nssai["suppressNssrgInd"] = true.into();
    let request = update_request(MOBILITY, Some(&[S2A, s(1)]), None, None);
    let got = update(7_328_522, request, nssai, Before::default()).await;
    assert_eq!(got.allowed, vec![S2A]);
    let accept = registration_accept_of(got.accept());
    assert_eq!(accept.configured_nssai, None);
    assert_eq!(accept.nssrg_information, None);
}

/// The NSSF's answer: SST 1 is allowed, SST 1 and 3 are configured, and `nsag` are the groups.
fn nssf_with(nsag: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "allowedNssaiList": [{
            "allowedSnssaiList": [{ "allowedSnssai": { "sst": 1 } }],
            "accessType": "3GPP_ACCESS",
        }],
        "configuredNssai": [
            { "configuredSnssai": { "sst": 1 } },
            { "configuredSnssai": { "sst": 3 } },
        ],
        "nsagInfos": nsag,
    })
}

fn nsag_7() -> serde_json::Value {
    serde_json::json!([{ "nsagIds": [7], "snssaiList": [{ "sst": 1 }] }])
}

/// The IE for [`nsag_7`].
const NSAG_7: [u8; 9] = [0x7C, 0, 6, 5, 7, 2, 1, 1, 255];

/// What a UE in TAC `tac` with SST 1 has of [`nsag_7`].
fn held_in(tac: u32) -> Option<Box<crate::slice_information::SliceInformation>> {
    let mut ue = crate::context::AmfUe::default();
    ue.gmm_capability.nsag = true;
    ue.nr_tai = crate::context::Tai5gs {
        plmn_id: PlmnId::new("001", "01"),
        tac,
    };
    let infos = nsag_7();
    let infos = infos.as_array().expect("a list");
    Some(crate::slice_information::SliceInformation::of(
        &ue,
        infos,
        &[s(1)],
    ))
}

/// **#3393, TS 23.501 §5.15.14.** The groups of an answer that the AMF needs for the slices go
/// to a UE that supports them, behind all other IEs. The NSSF is told that it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_slice_groups_of_the_nssf_go_to_the_ue() {
    for (n, knows) in [(0, true), (1, false)] {
        let requested = [s(1), s(3)];
        let answer = Some(nssf_with(nsag_7()));
        let (_, sent, selections) = first_registration(
            7_339_300 + n,
            &requested,
            grouped_subscription(),
            answer,
            |ue| ue.gmm_capability.nsag = knows,
        )
        .await;
        let info = &selections[0]["slice-info-request-for-registration"];
        let said = knows.then_some(&serde_json::Value::Bool(true));
        assert_eq!(info.get("nsagSupported"), said, "case {n}");
        assert_eq!(sent.ends_with(&NSAG_7), knows, "case {n}: {sent:02x?}");
        assert_eq!(has(&sent, &NSAG_7), knows, "case {n}: {sent:02x?}");
        let accept = registration_accept_of_plain(&sent);
        assert!(accept.configured_nssai.is_some(), "case {n}");
    }
}

/// **#3393.** `amf.ask_nssf`: with `always` the NSSF is asked for a registration whose slices
/// are all served here, and with `when-needed` not. The Configured NSSAI goes only to a UE that
/// has groups to delete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nssf_is_asked_always_when_it_is_set() {
    const ONE: [SNssai; 1] = [SNssai { sst: 1, sd: None }];
    let run = |id: u64, answer: Option<serde_json::Value>, held: bool| {
        first_registration(id, &ONE, subscription(), answer, move |ue| {
            ue.gmm_capability.nsag = true;
            ue.slice_information = held.then(|| held_in(1)).flatten();
        })
    };
    let (allowed, sent, selections) = run(7_339_310, Some(nssf_with(nsag_7())), false).await;
    assert_eq!((allowed, selections.len()), (Some(vec![s(1)]), 0));
    assert!(!has(&sent, &NSAG_7));

    let none = serde_json::json!([]);
    for (id, answer, held, groups, configured) in [
        (7_339_311, Some(nssf_with(nsag_7())), false, true, false),
        (
            7_339_312,
            Some(nssf_with(none.clone())),
            false,
            false,
            false,
        ),
        // It had groups, and has none now.
        (7_339_313, Some(nssf_with(none)), true, false, true),
        // No answer: that is not "no groups".
        (7_339_314, None, true, true, false),
        (7_339_315, None, false, false, false),
    ] {
        let case = run(id, answer, held);
        let (allowed, sent, selections) = ALWAYS_ASKED.scope((None, None), case).await;
        assert_eq!((allowed, selections.len()), (Some(vec![s(1)]), 1), "{id}");
        assert_eq!(has(&sent, &NSAG_7), groups, "{id}: {sent:02x?}");
        let accept = registration_accept_of_plain(&sent);
        assert_eq!(accept.configured_nssai.is_some(), configured, "{id}");
    }
}

/// **#3393.** An answer that was not needed is applied to the slices as one that was: a slice
/// that the NSSF leaves out is not allowed, when it allows another one of the UE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_was_not_needed_counts_for_the_slices() {
    for (id, allowed_there, wanted) in [
        (7_339_320, serde_json::json!({ "sst": 1 }), vec![s(1)]),
        // None of the UE's slices: the selection of the AMF stands.
        (7_339_321, serde_json::json!({ "sst": 9 }), vec![s(1), S2A]),
    ] {
        let mut answer = nssf_with(serde_json::json!([]));
        answer["allowedNssaiList"][0]["allowedSnssaiList"][0]["allowedSnssai"] = allowed_there;
        let requested = [s(1), S2A];
        let run = first_registration(id, &requested, subscription(), Some(answer), |_| ());
        let (allowed, sent, selections) = ALWAYS_ASKED.scope((None, None), run).await;
        assert_eq!((allowed, selections.len()), (Some(wanted), 1));
        assert_eq!(registration_accept_of_plain(&sent).rejected_nssai, None);
    }
}

/// An emergency registration does not wait for the NSSF.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emergency_registration_asks_no_nssf() {
    let emergency = crate::gmm_build::registration_type::EMERGENCY;
    let answer = Some(nssf_with(nsag_7()));
    let requested = [s(1)];
    let run = register_as(emergency, 7_339_325, &requested, subscription(), answer);
    let (allowed, _, selections) = ALWAYS_ASKED.scope((None, None), run).await;
    assert_eq!((allowed, selections.len()), (Some(vec![s(1)]), 0));
}

/// **#3393.** A registration update that asks for no other slices: with `always` the NSSF is
/// asked in a new tracking area only, and the slices and the session of the UE stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_in_a_new_tracking_area_asks_the_nssf() {
    let request = || {
        let mut request = update_request(MOBILITY, None, None, None);
        request.extend([0x10, 5, 0, 0, 0, 0, 0x20]);
        request
    };
    let other = serde_json::json!([{ "nsagIds": [8], "snssaiList": [{ "sst": 1 }] }]);
    let none = serde_json::json!([]);
    let nsag_8 = {
        let mut ie = NSAG_7;
        ie[4] = 8;
        ie
    };
    // The answer, the area of the last one, the requests, the groups and a Configured NSSAI.
    for (n, answer, held, asked, groups, configured) in [
        (0, Some(nssf_with(nsag_7())), None, 1, Some(NSAG_7), false),
        (
            1,
            Some(nssf_with(other.clone())),
            held_in(2),
            1,
            Some(nsag_8),
            false,
        ),
        // It has them already.
        (2, Some(nssf_with(nsag_7())), held_in(2), 1, None, false),
        (3, Some(nssf_with(none)), held_in(2), 1, None, true),
        // The same tracking area.
        (4, Some(nssf_with(other)), held_in(1), 0, None, false),
        // No answer.
        (5, None, held_in(2), 1, None, false),
    ] {
        let run = update(7_339_330 + n, request(), subscription(), Before::default());
        let got = ALWAYS_ASKED.scope((answer, held), run).await;
        assert_eq!(got.selections, asked, "case {n}");
        assert_eq!(
            (got.allowed.as_slice(), &got.sessions[..]),
            (&[s(1)][..], &[1][..])
        );
        let told = got.pdus.iter().find_map(|p| {
            let at = p.windows(3).position(|w| w == [0x7C, 0, 6])?;
            p.get(at..at + 9).map(<[u8]>::to_vec)
        });
        assert_eq!(told, groups.map(|g| g.to_vec()), "case {n}");
        let accept = registration_accept_of(got.accept());
        assert_eq!(accept.configured_nssai.is_some(), configured, "case {n}");
        match n {
            // Told, and not to be told again.
            0 | 2 => assert_eq!(got.information, held_in(1), "case {n}"),
            // Asked again at the next update.
            5 => assert_eq!(got.information, held_in(2)),
            _ => {}
        }
    }
    // #3619: the instances of the slices are replaced by an answer, and kept without one.
    let nsi = |id: &str| serde_json::json!([{ "nrfId": "http://192.0.2.1", "nsiId": id }]);
    let of = |id: &str| {
        let entry =
            serde_json::json!({ "allowedSnssai": { "sst": 1 }, "nsiInformationList": nsi(id) });
        crate::slice_information::SliceInstance::of_allowed(&entry)
    };
    let mut with_b = nssf_with(nsag_7());
    with_b["allowedNssaiList"][0]["allowedSnssaiList"][0]["nsiInformationList"] = nsi("b");
    let held = || held_in(2).map(|held| held.with_instances(&of("a")));
    for (n, answer, area, instances) in [
        (7, Some(with_b), 1, of("b")),
        (8, Some(nssf_with(nsag_7())), 1, vec![]),
        (9, None, 2, of("a")),
    ] {
        let run = update(7_339_330 + n, request(), subscription(), Before::default());
        let got = ALWAYS_ASKED.scope((answer, held()), run).await;
        let wanted = held_in(area).map(|held| held.with_instances(&instances));
        assert_eq!(got.information, wanted, "case {n}");
    }
    // Without the setting nothing is asked.
    let got = update(7_339_336, request(), subscription(), Before::default()).await;
    assert_eq!(got.selections, 0);
}
