use super::*;
use nextgcore_sbi::message::SbiResponse;
use serde_json::json;

const PEER: &str = "3fa85f64-5717-4562-b3fc-2c9632839001";
const OTHER: &str = "3fa85f64-5717-4562-b3fc-2c9632839002";

fn from(cert: Option<(&str, &[&str])>, token: Option<&str>) -> SbiRequest {
    let mut r = SbiRequest::post("/namf-comm/v1/ue-contexts/x");
    if let Some((id, types)) = cert {
        r.peer_cert_present = true;
        r.peer_cert_nf_instance_id = Some(id.to_string());
        r.peer_cert_nf_types = types.iter().map(|t| t.to_string()).collect();
    }
    r.oauth2_subject = token.map(str::to_string);
    r
}

/// An NRF that answers every query with `status` and `profiles`.
async fn nrf(status: u16, profiles: Value) -> (nextgcore_sbi::server::SbiServer, String) {
    let body = json!({ "validityPeriod": 60, "nfInstances": profiles });
    let (server, addr) =
        nextgcore_sbi::test_support::sbi_server_on_free_port(move |_: SbiRequest| {
            let body = body.clone();
            async move {
                SbiResponse::with_status(status)
                    .with_json_body(&body)
                    .expect("json")
            }
        })
        .await;
    (server, format!("http://127.0.0.1:{}", addr.port()))
}

/// #2839: only an AMF of this PLMN that the NRF knows, named by its own certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keys_come_from_an_amf_of_this_plmn_only_2839() {
    use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
    // The NRF here is reached without TLS. What is asked of the requester does not follow it.
    set_sbi_profile_override(SbiProfile::Dev);
    let ours = [PlmnId::new("001", "01")];
    let amf = |plmns: Value| json!([{ "nfInstanceId": PEER, "nfType": "AMF", "plmnList": plmns }]);
    let here = amf(json!([{ "mcc": "001", "mnc": "01" }]));
    let cert = || from(Some((PEER, &["AMF"])), None);
    let token = || from(None, Some(PEER));
    let mut nameless = from(Some((PEER, &["AMF"])), Some(PEER));
    nameless.peer_cert_nf_instance_id = None;
    let no_plmn = json!([{ "nfInstanceId": PEER, "nfType": "AMF" }]);
    let smf = json!([{ "nfInstanceId": PEER, "nfType": "SMF" }]);
    let another = json!([{ "nfInstanceId": OTHER, "nfType": "AMF" }]);
    let abroad = amf(json!([{ "mcc": "001", "mnc": "02" }]));
    for (what, request, status, profiles, tls, taken) in [
        ("the certificate", cert(), 200, &here, true, true),
        ("no plmnList", cert(), 200, &no_plmn, true, true),
        ("a token in dev", token(), 200, &here, false, true),
        ("a token alone", token(), 200, &here, true, false),
        ("no instance ID", nameless, 200, &here, true, false),
        ("nobody", from(None, None), 200, &here, false, false),
        (
            "an SMF",
            from(Some((PEER, &["SMF"])), None),
            200,
            &here,
            true,
            false,
        ),
        (
            "no type",
            from(Some((PEER, &[])), Some(PEER)),
            200,
            &here,
            false,
            false,
        ),
        (
            "an SCP",
            from(Some((OTHER, &["SCP"])), Some(PEER)),
            200,
            &here,
            false,
            false,
        ),
        (
            "two names",
            from(Some((PEER, &["AMF"])), Some(OTHER)),
            200,
            &here,
            true,
            false,
        ),
        ("an SMF at the NRF", cert(), 200, &smf, true, false),
        ("another one at the NRF", cert(), 200, &another, true, false),
        ("another PLMN", cert(), 200, &abroad, true, false),
        ("an error of the NRF", cert(), 500, &here, true, false),
    ] {
        let (server, uri) = nrf(status, profiles.clone()).await;
        let got = verified_peer_amf(&request, Some(&uri), &ours, tls).await;
        assert_eq!(got.is_ok(), taken, "{what}: {got:?}");
        assert!(got.is_err() || got.as_deref() == Ok(PEER), "{what}");
        server.stop().await.expect("stop");
    }
    let down = format!(
        "http://127.0.0.1:{}",
        nextgcore_sbi::test_support::down_port().port()
    );
    for nrf in [None, Some(down.as_str())] {
        assert!(verified_peer_amf(&cert(), nrf, &ours, true).await.is_err());
    }
}

/// The handover waits for the answer, so an NRF that takes a request and is silent is not
/// waited for long.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_nrf_does_not_hold_the_handover_2839() {
    use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
    set_sbi_profile_override(SbiProfile::Dev);
    let silent = |_: SbiRequest| async move {
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        SbiResponse::ok()
    };
    let (_server, addr) = nextgcore_sbi::test_support::sbi_server_on_free_port(silent).await;
    let uri = format!("http://127.0.0.1:{}", addr.port());
    let ours = [PlmnId::new("001", "01")];
    let request = from(Some((PEER, &["AMF"])), None);
    let start = std::time::Instant::now();
    let got = verified_peer_amf(&request, Some(&uri), &ours, true).await;
    assert!(got.is_err());
    let took = start.elapsed();
    assert!(took >= NRF_WAIT && took < NRF_WAIT * 4, "{took:?}");
}

fn ue_context() -> Value {
    json!({
        "seafData": {
            "ngKsi": { "tsc": "NATIVE", "ksi": 3 },
            "keyAmf": { "keyType": "KAMF", "keyVal": "a1".repeat(32) },
            "nh": "B2".repeat(32),
            "ncc": 5,
        },
        "mmContextList": [
            { "accessType": "NON_3GPP_ACCESS" },
            {
                "accessType": "3GPP_ACCESS",
                "nasSecurityMode": { "integrityAlgorithm": "NIA2", "cipheringAlgorithm": "NEA1" },
                "nasDownlinkCount": 7,
                "nasUplinkCount": 0xFF_FFFF,
                "ueSecurityCapability": "LgTg4BAg",
            },
        ],
    })
}

/// #2839: the context is in use as it was given, with the NAS keys of its K_AMF.
#[test]
fn a_received_security_context_is_in_use_2839() {
    let Ok(read) = ReceivedSecurity::read(&ue_context(), &[2, 1], &[0, 1]) else {
        panic!("a good context");
    };
    let mut ue = AmfUe::new(1, 1);
    read.apply(&mut ue);
    assert_eq!((ue.kamf, ue.nh, ue.nhcc), ([0xA1; 32], [0xB2; 32], 5));
    assert_eq!((ue.nas_tsc, ue.nas_ksi), (0, 3));
    assert_eq!((ue.dl_count, ue.ul_count), (7, 0xFF_FFFF));
    assert_eq!(
        (ue.selected_int_algorithm, ue.selected_enc_algorithm),
        (2, 1)
    );
    let kdf = |kind, id| nextgcore_crypt::kdf::nextgcore_kdf_nas_5gs(kind, id, &[0xA1; 32]);
    assert_eq!((ue.knas_int, ue.knas_enc), (kdf(2, 2), kdf(1, 1)));
    let c = &ue.ue_security_capability;
    assert_eq!((c.ea, c.ia, c.eea, c.eia), (0xE0, 0xE0, 0x10, 0x20));
    assert_eq!(ue.as_kamf, None);
    // The next handover goes on from the pair received.
    assert_eq!(ue.next_hop_preview().0, 6);
}

/// Each member missing or malformed, and what this AMF cannot do, is refused.
#[test]
fn an_unusable_security_context_is_refused_2839() {
    let cases = [
        ("/seafData/keyAmfHDerivationInd", json!(true)),
        ("/seafData/keyAmfChangeInd", json!(true)),
        ("/seafData/keyAmfChangeInd", json!("true")),
        ("/seafData/keyAmf/keyType", json!("KPRIMEAMF")),
        ("/seafData/keyAmf/keyVal", json!("a1".repeat(31))),
        ("/seafData/keyAmf/keyVal", json!("+1".repeat(32))),
        ("/seafData/nh", Value::Null),
        ("/seafData/ncc", json!(8)),
        ("/seafData/ngKsi/ksi", json!(7)),
        ("/seafData/ngKsi/tsc", json!("OTHER")),
        ("/mmContextList/1/accessType", json!("NON_3GPP_ACCESS")),
        ("/mmContextList/1/nasUplinkCount", json!(0x100_0000)),
        ("/mmContextList/1/nasDownlinkCount", Value::Null),
        (
            "/mmContextList/1/nasSecurityMode/integrityAlgorithm",
            json!("NIA3"),
        ),
        (
            "/mmContextList/1/nasSecurityMode/cipheringAlgorithm",
            json!("NEA2"),
        ),
        (
            "/mmContextList/1/nasSecurityMode/integrityAlgorithm",
            json!("NIA22"),
        ),
        ("/mmContextList/1/ueSecurityCapability", json!("4OAQIA==")),
    ];
    for (member, value) in cases {
        let mut context = ue_context();
        let (parent, name) = member.rsplit_once('/').expect("a pointer");
        context.pointer_mut(parent).expect("there")[name] = value.clone();
        let read = ReceivedSecurity::read(&context, &[2, 1], &[0, 1]);
        assert!(read.is_err(), "{member} = {value}");
    }
}
