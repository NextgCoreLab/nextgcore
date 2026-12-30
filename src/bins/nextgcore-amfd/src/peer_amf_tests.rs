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
    let Ok(read) = ReceivedSecurity::read(&ue_context(), &[2, 1], &[1, 0]) else {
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
        ("/seafData/keyAmfHDerivationInd", Value::Null),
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
            json!("NIA22"),
        ),
        ("/mmContextList/1/ueSecurityCapability", json!("4OAQIA==")),
    ];
    for (member, value) in cases {
        let mut context = ue_context();
        let (parent, name) = member.rsplit_once('/').expect("a pointer");
        context.pointer_mut(parent).expect("there")[name] = value.clone();
        let read = ReceivedSecurity::read(&context, &[2, 1], &[1, 0]);
        assert!(read.is_err(), "{member} = {value}");
    }
}

fn slices(ssts: &[u8]) -> Value {
    ssts.iter().map(|sst| json!({ "sst": sst })).collect()
}

/// An AMF for a registration: it serves SST 1 and SST 3 in 001-01 with TAC 1.
fn for_registration(id: &str) -> Value {
    json!({
        "nfInstanceId": id, "nfType": "AMF", "nfStatus": "REGISTERED",
        "plmnList": [{ "mcc": "001", "mnc": "01" }],
        "sNssais": slices(&[1, 3]),
        "amfInfo": {
            "amfRegionId": "2A", "amfSetId": "0c2",
            "taiList": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000001" }],
        },
        "defaultNotificationSubscriptions": [
            { "notificationType": "N1_MESSAGES", "n1MessageClass": "LPP", "callbackUri": "http://a:1/lpp" },
            { "notificationType": "N1_MESSAGES", "n1MessageClass": "5GMM", "callbackUri": "http://a.example:8080/5gmm" },
        ],
    })
}

/// #3274: what an AMF has to be to get a registration.
#[test]
fn a_registration_fits_an_amf_that_serves_it_3274() {
    let tai = Tai5gs {
        plmn_id: PlmnId::new("001", "01"),
        tac: 1,
    };
    let s = |sst, sd| SNssai { sst, sd };
    let wanted = [s(1, None), s(3, None)];
    let wanted = Wanted {
        candidates: &[],
        set: None,
        slices: &wanted,
        tai: &tai,
        passed_over: &[],
    };
    let ours = [PlmnId::new("001", "01")];
    let fits = |p: &Value| takes_registration(p, &wanted, &ours, Some(OTHER));
    let (amf, path) = fits(&for_registration(PEER)).expect("it fits");
    assert_eq!((amf.host.as_str(), amf.port), ("a.example", 8080));
    assert_eq!(
        (amf.nf_instance_id.as_str(), path.as_str()),
        (PEER, "/5gmm")
    );

    let plmn = |mnc: &str| json!({ "mcc": "001", "mnc": mnc });
    let per_plmn =
        |mnc: &str, ssts: &[u8]| json!([{ "plmnId": plmn(mnc), "sNssaiList": slices(ssts) }]);
    let subscriptions = for_registration(PEER)["defaultNotificationSubscriptions"].take();
    let none = Value::Null;
    for (what, changes, is_fit) in [
        (
            "itself",
            json!({ "nfInstanceId": OTHER.to_uppercase() }),
            false,
        ),
        ("an SMF", json!({ "nfType": "SMF" }), false),
        ("suspended", json!({ "nfStatus": "SUSPENDED" }), false),
        ("no status", json!({ "nfStatus": none }), false),
        ("another PLMN", json!({ "plmnList": [plmn("02")] }), false),
        (
            "another area",
            json!({ "amfInfo": { "taiList": [{ "plmnId": plmn("01"), "tac": "000002" }] } }),
            false,
        ),
        ("one slice", json!({ "sNssais": slices(&[1]) }), false),
        ("no slice", json!({ "sNssais": [] }), false),
        (
            "any SD of them",
            json!({ "sNssais": [{ "sst": 1, "wildcardSd": true }, { "sst": 3 }] }),
            true,
        ),
        (
            "a list of the PLMN",
            json!({ "perPlmnSnssaiList": per_plmn("01", &[1]) }),
            false,
        ),
        (
            "a list of another PLMN",
            json!({ "sNssais": none, "perPlmnSnssaiList": per_plmn("02", &[1, 3]) }),
            false,
        ),
        (
            "no callback",
            json!({ "defaultNotificationSubscriptions": none }),
            false,
        ),
        (
            "a callback of a service",
            json!({
                "defaultNotificationSubscriptions": none,
                "nfServices": [{ "defaultNotificationSubscriptions": subscriptions }],
            }),
            true,
        ),
        (
            "of a service in the map",
            json!({
                "defaultNotificationSubscriptions": none,
                "nfServiceList": { "1": { "defaultNotificationSubscriptions": subscriptions } },
            }),
            true,
        ),
        (
            "a bad URI",
            json!({ "defaultNotificationSubscriptions": [{
            "notificationType": "N1_MESSAGES", "n1MessageClass": "5GMM", "callbackUri": "x",
        }] }),
            false,
        ),
    ] {
        let mut profile = for_registration(PEER);
        for (name, value) in changes.as_object().expect("an object") {
            let profile = profile.as_object_mut().expect("an object");
            match value {
                Value::Null => profile.remove(name),
                value => profile.insert(name.clone(), value.clone()),
            };
        }
        assert_eq!(fits(&profile).is_some(), is_fit, "{what}");
    }
    let mut any = for_registration(PEER);
    any.as_object_mut().expect("an object").remove("sNssais");
    assert!(fits(&any).is_some(), "without a list it serves any slice");
}

/// The candidates of the NSSF first; else the AMF Set, of this PLMN only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nssf_says_which_amfs_are_asked_for_3274() {
    use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
    set_sbi_profile_override(SbiProfile::Dev);
    let tai = Tai5gs {
        plmn_id: PlmnId::new("001", "01"),
        tac: 1,
    };
    let slices = [SNssai { sst: 3, sd: None }];
    let ours = [PlmnId::new("001", "01")];
    let mut second = for_registration(OTHER);
    second["priority"] = json!(1);
    let mut elsewhere = for_registration("3fa85f64-5717-4562-b3fc-2c9632839003");
    elsewhere["amfInfo"]["amfSetId"] = json!("0c3");
    elsewhere["priority"] = json!(0);
    let all = json!([for_registration(PEER), second, elsewhere]);
    let (_server, uri) = nrf(200, all).await;
    let own_set = "001-01-2a-0C2";
    let none: [&str; 0] = [];
    for (candidates, set, found) in [
        (&[OTHER][..], None, Some(OTHER)),
        (
            &["3fa85f64-5717-4562-b3fc-2c9632839009", PEER],
            None,
            Some(PEER),
        ),
        (
            &["3fa85f64-5717-4562-b3fc-2c9632839009"],
            Some(own_set),
            None,
        ),
        (&none, Some(own_set), Some(OTHER)),
        (&none, Some("001-02-2a-0c2"), None),
        (&none, Some("001-01-2a-0c4"), None),
        (&none, Some("001-01-2a"), None),
        (&none, Some("001-01-2a-0c2-1"), None),
        (&none, Some("001-01-2a&x=1-0c2"), None),
        (&none, None, None),
    ] {
        let candidates: Vec<String> = candidates.iter().map(|id| id.to_string()).collect();
        let wanted = Wanted {
            candidates: &candidates,
            set,
            slices: &slices,
            tai: &tai,
            passed_over: &[],
        };
        let got = amf_for_registration(&uri, &wanted, &ours, None).await;
        let got = got
            .expect("the NRF answers")
            .map(|(amf, _)| amf.nf_instance_id);
        assert_eq!(got.as_deref(), found, "{candidates:?} {set:?}");
    }
    // One that did not answer is passed over, and another one is taken.
    let candidates = [OTHER.to_string(), PEER.to_string()];
    let passed_over = [OTHER.to_uppercase()];
    for (candidates, set) in [(&candidates[..], None), (&[], Some(own_set))] {
        let wanted = Wanted {
            candidates,
            set,
            slices: &slices,
            tai: &tai,
            passed_over: &passed_over,
        };
        let got = amf_for_registration(&uri, &wanted, &ours, None).await;
        let (amf, _) = got.expect("the NRF answers").expect("another one");
        assert_eq!(amf.nf_instance_id, PEER, "{set:?}");
    }
    let candidates = [PEER.to_string()];
    let wanted = Wanted {
        candidates: &candidates,
        set: None,
        slices: &slices,
        tai: &tai,
        passed_over: &[],
    };
    let (_server, uri) = nrf(500, json!([])).await;
    assert!(amf_for_registration(&uri, &wanted, &ours, None)
        .await
        .is_err());
}

/// #3274: a registration has no next hop, and none is taken over.
#[test]
fn a_context_without_a_next_hop_is_for_a_registration_3274() {
    let mut context = ue_context();
    let seaf = context["seafData"].as_object_mut().expect("an object");
    seaf.remove("nh");
    seaf.remove("ncc");
    assert!(ReceivedSecurity::read(&context, &[2, 1], &[1, 0]).is_err());
    let read = ReceivedSecurity::read_without_next_hop(&context, &[2, 1], &[0, 1]);
    let Ok(read) = read else {
        panic!("a good context");
    };
    let mut ue = AmfUe::new(1, 1);
    let before = (ue.nh, ue.nhcc);
    read.apply(&mut ue);
    assert_eq!((ue.kamf, ue.nh, ue.nhcc), ([0xA1; 32], before.0, before.1));
    // There is no handover command that could tell the UE of these.
    for (what, member, value) in [
        ("a derived K_AMF", "keyAmfHDerivationInd", json!(true)),
        ("a changed K_AMF", "keyAmfChangeInd", json!(true)),
    ] {
        let mut context = context.clone();
        context["seafData"][member] = value;
        let read = ReceivedSecurity::read_without_next_hop(&context, &[2, 1], &[0, 1]);
        assert!(read.is_err(), "{what}");
    }
    for allowed in [([1], [1]), ([2], [2])] {
        let read = ReceivedSecurity::read_without_next_hop(&context, &allowed.0, &allowed.1);
        assert!(read.is_err(), "an algorithm that is not allowed");
    }
}

fn octets<const N: usize>(digits: &str) -> [u8; N] {
    std::array::from_fn(|i| u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).expect("hex"))
}

/// #3578: a derived K_AMF. The keys and the NAS MAC were computed with Python's `hmac` and the
/// CMAC of OpenSSL: K_AMF' of the K_AMF `a0..a0` and the downlink NAS COUNT 0x234567.
#[test]
fn a_derived_kamf_comes_with_a_nas_container_3578() {
    let kamf = "c034030ac06796eea18aa84c58310cfa9f1a82bd43fd6931cf59c83904f724f5";
    let kgnb = "27892c08aba2c61e2f3332bb8a4c97fc1835744ced49c0e476d38f4709556d05";
    let mut context = ue_context();
    context["seafData"] = json!({
        "ngKsi": { "tsc": "NATIVE", "ksi": 3 },
        "keyAmf": { "keyType": "KAMF", "keyVal": kamf },
        "nh": kgnb,
        "ncc": 0,
        "keyAmfChangeInd": true,
        "keyAmfHDerivationInd": true,
    });
    context["mmContextList"][1]["nasDownlinkCount"] = json!(0x23_4567);
    let Ok(read) = ReceivedSecurity::read(&context, &[2, 1], &[1, 0]) else {
        panic!("a good context");
    };
    let mut ue = AmfUe::new(1, 1);
    let for_target = read.apply(&mut ue);
    assert_eq!(for_target.new_as_key, Some(octets(kgnb)));
    // The NAS MAC, NEA1 and NIA2, a new K_AMF with ngKSI 3, and the end of the COUNT.
    let container = Some(octets("20b15bc5121367"));
    assert_eq!(for_target.nas_container, container);
    assert_eq!((ue.ul_count, ue.ul_count_established), (0, false));
    assert_eq!(ue.dl_count, 1);

    // The source side of this software derives the same.
    use crate::namf_server::handover_to_amf::HandedKeys;
    let mut source = AmfUe::new(1, 1);
    (source.kamf, source.dl_count) = ([0xA0; 32], 0x23_4567);
    let HandedKeys::Derived { kamf: k, kgnb: g } = HandedKeys::derived(&source) else {
        panic!("derived");
    };
    assert_eq!((k, g), (octets(kamf), octets(kgnb)));
}

/// #3578, #3985: the UE gets the first algorithms of this AMF that it has, and is told when they
/// are others than before.
#[test]
fn other_nas_algorithms_are_selected_3578() {
    // The capability of the UE has NEA0 to NEA2 and NIA0 to NIA2.
    let cases: [(&str, &[u8], &[u8], Option<(u8, u8)>); 11] = [
        ("those of the UE", &[2, 1], &[1, 0], Some((2, 1))),
        ("another NIA", &[1], &[1, 0], Some((1, 1))),
        ("another NEA", &[2, 1], &[2, 0], Some((2, 2))),
        ("both", &[1, 3], &[3, 0], Some((1, 0))),
        ("another NIA first", &[1, 2], &[1, 0], Some((1, 1))),
        ("another NEA first", &[3, 2, 1], &[3, 2, 1], Some((2, 2))),
        ("null ones first", &[0, 1], &[0, 1], Some((1, 1))),
        ("no ciphering", &[2, 1], &[0], Some((2, 0))),
        ("no NIA", &[3], &[1, 0], None),
        ("only the null integrity", &[0], &[1, 0], None),
        ("no NEA", &[2, 1], &[3], None),
    ];
    for (what, integrity, ciphering, selected) in cases {
        let read = ReceivedSecurity::read(&ue_context(), integrity, ciphering);
        let Ok(read) = read else {
            assert_eq!(selected, None, "{what}");
            continue;
        };
        let mut ue = AmfUe::new(1, 1);
        let for_target = read.apply(&mut ue);
        let (nia, nea) = selected.unwrap_or_else(|| panic!("{what}: not refused"));
        assert_eq!(
            (ue.selected_int_algorithm, ue.selected_enc_algorithm),
            (nia, nea),
            "{what}"
        );
        let kdf = |kind, id| nextgcore_crypt::kdf::nextgcore_kdf_nas_5gs(kind, id, &[0xA1; 32]);
        assert_eq!((ue.knas_int, ue.knas_enc), (kdf(2, nia), kdf(1, nea)));
        assert_eq!(for_target.new_as_key, None, "{what}");
        assert_eq!((ue.ul_count, ue.nhcc), (0xFF_FFFF, 5), "{what}");
        let content = for_target.nas_container.map(|c| [c[4], c[5], c[6]]);
        if (nia, nea) == (2, 1) {
            assert_eq!((content, ue.dl_count), (None, 7), "{what}");
        } else {
            // No new K_AMF, ngKSI 3.
            assert_eq!(content, Some([nea << 4 | nia, 3, 7]), "{what}");
            assert_eq!(ue.dl_count, 8, "{what}");
        }
    }
}
