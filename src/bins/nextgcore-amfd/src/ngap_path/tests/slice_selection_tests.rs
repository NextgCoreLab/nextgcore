//! The slices of a registration and of its PDU sessions, through the handlers: what the UE
//! asks for, what the UDM and the NSSF say, and what the SMF, the NSSF and the UE get.

use super::handler_tests::{
    secured_registered_ue, sent_to, settle_establishments, transfer_for, ue_protect,
    uplink_nas_transport, Sent, ASSOC,
};
use super::integrity_failure_tests::PcfEnv;
use super::*;
use base64::Engine as _;

/// The query parameters of an NSSF request, those that are JSON as such.
type Query = std::collections::HashMap<String, serde_json::Value>;

/// What a [`stand_in`] was asked: each slice selection, and the `sNssai` of each SM context.
#[derive(Default)]
struct Asked {
    selections: Vec<Query>,
    session_slices: Vec<serde_json::Value>,
}

/// A stand-in for every NF a registration and a session need. Its UDM answers `nssai` as the
/// subscribed slices, and its NSSF `nssf`, or 503 with none.
async fn stand_in(
    nssai: serde_json::Value,
    nssf: Option<serde_json::Value>,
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
                if uri.ends_with("/am-data") {
                    return json(200, serde_json::json!({ "nssai": nssai }));
                }
                if uri.ends_with("/nsmf-pdusession/v1/sm-contexts") {
                    let body: serde_json::Value = req
                        .http
                        .content
                        .as_deref()
                        .and_then(|c| serde_json::from_str(c).ok())
                        .unwrap_or_default();
                    let mut sink = sink.lock().expect("sink");
                    sink.session_slices.push(body["sNssai"].clone());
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

/// Points the AMF's NSSF calls at a stand-in while held, under `SmfEnvGuard`.
struct NssfEnv;

impl NssfEnv {
    fn set(port: u16) -> Self {
        std::env::set_var("NSSF_SBI_ADDR", "127.0.0.1");
        std::env::set_var("NSSF_SBI_PORT", port.to_string());
        Self
    }
}

impl Drop for NssfEnv {
    fn drop(&mut self) {
        std::env::remove_var("NSSF_SBI_ADDR");
        std::env::remove_var("NSSF_SBI_PORT");
    }
}

/// The slices this AMF serves while held, under `CONTEXT_GUARD`.
struct Serves(Vec<crate::context::PlmnSupport>);

impl Serves {
    fn set(slices: &[SNssai]) -> Self {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        let ours = vec![crate::context::PlmnSupport {
            plmn_id: PlmnId::new("001", "01"),
            num_of_s_nssai: slices.len(),
            s_nssai: slices.to_vec(),
        }];
        ctx.num_of_plmn_support = 1;
        Self(std::mem::replace(&mut ctx.plmn_support, ours))
    }
}

impl Drop for Serves {
    fn drop(&mut self) {
        let ctx = crate::context::amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        ctx.plmn_support = std::mem::take(&mut self.0);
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
async fn register_as(
    registration_type: u8,
    id: u64,
    requested: &[SNssai],
    nssai: serde_json::Value,
    nssf: Option<serde_json::Value>,
) -> (Option<Vec<SNssai>>, Vec<u8>, Vec<Query>) {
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
        state.amf_ue.supi = Some(format!("imsi-00101000{id}"));
        state.amf_ue.registration_type = registration_type;
        state.amf_ue.requested_nssai = requested.to_vec();
        state.amf_ue.nr_tai.plmn_id = PlmnId::new("001", "01");
        state.amf_ue.nr_tai.tac = 1;
    });

    let _ = server.complete_registration(ASSOC, id, 61).await;
    server.settle_steps().await;

    let allowed = server
        .ue_auth_state
        .get(id)
        .map(|state| state.amf_ue.allowed_nssai.clone());
    let sent = take_sent_ngap(&mut server)
        .into_iter()
        .flat_map(|(_, pdu)| pdu)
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
fn establishment(slice: Option<&[u8]>, count: u8) -> Vec<u8> {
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
