//! Which EASDF a session gets (#3060), and what its UE is told of it (#3423).

use super::session_release::until;
use super::*;
use nextgcore_sbi::server::SbiServer;
use serde_json::{json, Value};
use std::sync::Mutex;

/// How an EASDF answers a create.
#[derive(Clone, Copy, PartialEq)]
enum Does {
    Create,
    Status(u16),
    NoAnswer,
}

/// The containers of TS 24.008 for TLS on port 853.
const SECURITY: [&str; 2] = ["ADEAAgAA", "ADEAAwEDVQ=="];

/// The names of the EASDFs that were asked, in order, and the queries of the NRF.
type Asked = Arc<Mutex<Vec<String>>>;
type Queries = Arc<Mutex<Vec<(String, String)>>>;

struct Net {
    servers: Vec<SbiServer>,
    asked: Asked,
    queries: Queries,
}

impl Net {
    /// EASDFs that answer with `body`: the name, the priority, what it does, and the rest of
    /// its profile.
    async fn new(easdfs: &[(&'static str, u16, Does, Value)], body: Value) -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (asked, queries): (Asked, Queries) = Default::default();
        let (mut servers, mut profiles) = (Vec::new(), Vec::new());
        for (name, priority, does, more) in easdfs {
            let (name, does, body, sink) = (*name, *does, body.clone(), asked.clone());
            let easdf = move |req: SbiRequest| {
                let (body, sink) = (body.clone(), sink.clone());
                async move {
                    if req.header.method != "POST" {
                        return SbiResponse::with_status(204);
                    }
                    sink.lock().unwrap().push(name.to_string());
                    match does {
                        Does::Status(status) => return SbiResponse::with_status(status),
                        Does::NoAnswer => std::future::pending().await,
                        Does::Create => {}
                    }
                    SbiResponse::with_status(201)
                        .with_header("Location", format!("/dns-contexts/{name}"))
                        .with_body(body.to_string(), "application/json")
                }
            };
            let (server, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(easdf).await;
            servers.push(server);
            let mut profile = json!({
                "nfInstanceId": name, "nfType": "EASDF", "nfStatus": "REGISTERED",
                "ipv4Addresses": ["127.0.0.1"], "priority": priority,
                "nfServices": [{ "serviceName": "neasdf-dnscontext",
                    "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": at.port() }] }],
            });
            let more = more.as_object().cloned().unwrap_or_default();
            profile.as_object_mut().unwrap().extend(more);
            profiles.push(profile);
        }
        let sink = queries.clone();
        let nrf = move |req: SbiRequest| {
            let of = |name: &str| req.http.get_param(name).cloned().unwrap_or_default();
            sink.lock().unwrap().push((of("snssais"), of("dnn")));
            let found = json!({ "validityPeriod": 60, "nfInstances": profiles }).to_string();
            async move { SbiResponse::with_status(200).with_body(found, "application/json") }
        };
        let (server, at) = nextgcore_sbi::test_support::sbi_server_on_free_port(nrf).await;
        servers.push(server);
        easdf::set_for_test(Some(easdf::EasdfConfig {
            nrf_uri: format!("http://127.0.0.1:{}", at.port()),
            edge_fqdn_patterns: vec!["*.edge.example.com".to_string()],
        }));
        Net {
            servers,
            asked,
            queries,
        }
    }

    /// The EASDF that a session for `dnn` on `slice` gets, and those that were asked.
    async fn gives(&self, dnn: &str, slice: (u8, Option<&str>)) -> (Option<String>, Vec<String>) {
        self.asked.lock().unwrap().clear();
        let ue = std::net::Ipv4Addr::new(10, 45, 0, 2).into();
        let made = easdf::create_dns_context("imsi-1", 5, dnn, slice, ue, "http://smf/1").await;
        let asked = self.asked.lock().unwrap().clone();
        (made.and_then(|c| c.easdf.nf_instance_id), asked)
    }

    async fn end_easdfs(self) {
        easdf::set_for_test(None);
        for server in self.servers {
            server.stop().await.ok();
        }
    }
}

/// An `easdfInfoList` for the DNNs of one slice.
fn info(s_nssai: Value, dnns: &[&str]) -> Value {
    let dnns: Vec<_> = dnns.iter().map(|d| json!({ "dnn": d })).collect();
    let item = json!({ "sNssai": s_nssai, "dnnEasdfInfoList": dnns });
    json!({ "easdfInfoList": { "1": { "sNssaiEasdfInfoList": [item] } } })
}

/// Each session gets an EASDF for its DNN and slice, and none if there is no such one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_gets_an_easdf_of_its_data_network_3060() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let sd = json!({ "sst": 1, "sd": "00000A" });
    let mut both = info(json!({ "sst": 2 }), &["*"]);
    // Prevails over the list of the profile.
    both["sNssais"] = json!([{ "sst": 9 }]);
    let net = Net::new(
        &[
            ("edge", 1, Does::Create, info(sd, &["edge", "ims"])),
            ("any-dnn", 1, Does::Create, both),
            (
                "slice",
                1,
                Does::Create,
                json!({ "sNssais": [{ "sst": 3 }], "easdfInfoList": {} }),
            ),
            (
                "listener",
                1,
                Does::Create,
                json!({ "sNssais": [{ "sst": 4 }],
                "easdfInfoList": { "1": { "dnsSecurityProtocols": ["TLS"] } } }),
            ),
        ],
        json!({}),
    )
    .await;
    for (dnn, slice, gets) in [
        ("edge", (1, Some("00000a")), Some("edge")),
        ("IMS.mnc001.mcc001.gprs", (1, Some("00000a")), Some("edge")),
        ("internet", (1, Some("00000a")), None),
        ("edge", (1, None), None),
        ("internet", (2, None), Some("any-dnn")),
        ("edge", (3, None), Some("slice")),
        ("edge", (4, None), Some("listener")),
        ("edge", (9, None), None),
    ] {
        let gets = gets.map(str::to_string);
        let asked: Vec<_> = gets.iter().cloned().collect();
        assert_eq!(
            net.gives(dnn, slice).await,
            (gets, asked),
            "{dnn} {slice:?}"
        );
    }
    let queries = net.queries.lock().unwrap().clone();
    let slice: Value = serde_json::from_str(&queries[0].0).unwrap();
    assert_eq!(slice, json!([{ "sst": 1, "sd": "00000a" }]));
    assert_eq!(queries[0].1, "edge");
    assert_eq!(
        queries[4],
        (r#"[{"sst":2}]"#.to_string(), "internet".to_string())
    );
    net.end_easdfs().await;
}

/// The next one is asked after a failure, three at most, each for a limited time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_easdf_is_asked_after_a_failure_3060() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    use Does::{Create, NoAnswer, Status};
    for (does, gets, asked) in [
        (vec![Create, Create], Some("a"), 1),
        (vec![Status(503), Create], Some("b"), 2),
        (vec![Status(403), Status(500), Create], Some("c"), 3),
        (vec![Status(503), Status(503), Status(503), Create], None, 3),
        (vec![NoAnswer, Create], Some("b"), 2),
    ] {
        let names = ["a", "b", "c", "d"];
        let of = |(i, does): (usize, &Does)| (names[i], i as u16, *does, json!({}));
        let easdfs: Vec<_> = does.iter().enumerate().map(of).collect();
        let net = Net::new(&easdfs, json!({})).await;
        let start = std::time::Instant::now();
        let (got, were_asked) = net.gives("internet", (1, None)).await;
        assert_eq!(got.as_deref(), gets);
        assert_eq!(were_asked, names[..asked]);
        assert!(start.elapsed() < std::time::Duration::from_secs(8));
        net.end_easdfs().await;
    }
}

/// The options of an accept, `None` without the IE.
fn options(accept: &[u8]) -> Option<Vec<u8>> {
    let at = accept
        .windows(4)
        .position(|w| w[0] == 0x7B && w[3] == 0x80)?;
    let length = usize::from(u16::from_be_bytes([accept[at + 1], accept[at + 2]]));
    Some(accept[at + 3..at + 3 + length].to_vec())
}

fn create(supi: &str, psi: u8, kind: &str, asks: &[u8]) -> SbiRequest {
    let establish = gsm_build::message_type::PDU_SESSION_ESTABLISHMENT_REQUEST;
    let mut ies = vec![0xFF, 0xFF, 0x91, 0x7B, 0, asks.len() as u8 + 1, 0x80];
    ies.extend(asks);
    let mut request = create_request(supi, psi, &n1(psi, 1, establish, &ies));
    let body = request.http.content.as_deref().unwrap();
    let mut body: Value = serde_json::from_str(body).unwrap();
    body["requestType"] = json!(kind);
    request.http.content = Some(body.to_string());
    request
}

/// The UE that asks for it is told how to ask the EASDF over TLS, also when it takes the
/// session over; no other UE, and none when the EASDF has no TLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ue_is_told_the_dns_security_information_3423() {
    let _state = crate::context::PROCESS_STATE_TEST_LOCK.lock().await;
    let _ambient = crate::context::AmbientRestore::new(&_state);
    let _seeded = crate::context::SeededState::track();
    let _upf = pfcp_path::stand_in::associated_upf().await;
    smf_context_init(64, 256, 512);
    let supi = "imsi-001010000034230";
    let easdfs = [("a", 1, Does::Create, json!({}))];
    let address = [0x00, 0x0D, 4, 10, 60, 0, 53];
    let told = [
        &address[..],
        &[0, 0x31, 0, 2, 0, 0, 0, 0x31, 0, 3, 1, 3, 0x55],
    ]
    .concat();
    let (asks, silent) = ([0, 0x0D, 0, 0, 0x31, 0], [0, 0x0D, 0]);
    let new = "INITIAL_REQUEST";
    let accept = |request: SbiRequest| async move {
        let answer = handle_sm_context_create(&request).await;
        assert_eq!(answer.status, 201);
        options(&answer.http.parts[0].data).map(|o| o[1..].to_vec())
    };

    let net = Net::new(
        &easdfs,
        json!({ "easdfIpv4Addr": "10.60.0.53", "dnsSecurityInfo": SECURITY }),
    )
    .await;
    assert_eq!(
        accept(create(supi, 5, new, &asks)).await,
        Some(told.clone())
    );
    assert_eq!(
        accept(create(supi, 6, new, &silent)).await,
        Some(address.to_vec())
    );
    // Each by what this request says.
    let again = "EXISTING_PDU_SESSION";
    assert_eq!(accept(create(supi, 6, again, &asks)).await, Some(told));
    assert_eq!(
        accept(create(supi, 5, again, &silent)).await,
        Some(address.to_vec())
    );
    net.end_easdfs().await;

    // An IPv4 session has no address of this EASDF; the next has none with TLS.
    let net = Net::new(
        &easdfs,
        json!({ "easdfIpv6Addr": "2001:db8::53", "dnsSecurityInfo": SECURITY }),
    )
    .await;
    assert_eq!(accept(create(supi, 7, new, &asks)).await, None);
    net.end_easdfs().await;
    let net = Net::new(&easdfs, json!({ "easdfIpv4Addr": "10.60.0.53" })).await;
    assert_eq!(
        accept(create(supi, 8, new, &asks)).await,
        Some(address.to_vec())
    );
    until("asked", || net.asked.lock().unwrap().len() == 1).await;
    net.end_easdfs().await;
}

/// What a UE says, what an EASDF gives, and what of it the UE gets.
#[test]
fn the_dns_security_information_is_checked_3423() {
    use dns_security::{for_ue, of_easdf, Support};
    let given = |info: &[&str]| of_easdf(&json!({ "dnsSecurityInfo": info }));
    let tls = given(&SECURITY);
    assert_eq!(tls, SECURITY);
    // DTLS (01) and the port.
    let dtls = given(&["ADEAAgAB", SECURITY[1]]);
    let both = given(&["ADEAAgAA", "ADEAAgAB"]);
    let port = given(&SECURITY[1..]);
    let count = |info: &[String], asks: &[u8]| {
        let options = [&[0x80][..], asks].concat();
        for_ue(info, &Support::of(Some(&options)))
            .windows(2)
            .filter(|w| w == &[0x00, 0x31])
            .count()
    };
    let (only_tls, only_dtls) = ([0, 0x31, 0, 0, 0x39, 1, 1], [0, 0x31, 0, 0, 0x39, 1, 2]);
    let named_both = [0, 0x39, 1, 1, 0, 0x39, 1, 2, 0, 0x31, 0];
    for (asks, of_tls, of_dtls, of_both, of_port) in [
        (&[0, 0x31, 0][..], 2, 2, 2, 1),
        (&only_tls, 2, 0, 1, 1),
        (&only_dtls, 0, 2, 1, 1),
        (&named_both, 2, 2, 2, 1),
        // Not the indicator, so no.
        (&[0, 0x39, 1, 1], 0, 0, 0, 0),
        (&[], 0, 0, 0, 0),
        // After others, one with two octets of length, and with contents to ignore.
        (
            &[
                0x80, 0x21, 3, 0, 0x31, 0, 0, 0x41, 0, 2, 9, 9, 0, 0x31, 1, 7,
            ],
            2,
            2,
            2,
            1,
        ),
        // In the contents of another one, or cut off.
        (&[0x80, 0x21, 3, 0, 0x31, 0], 0, 0, 0, 0),
        (&[0, 0x31], 0, 0, 0, 0),
        (&[0, 0x31, 2, 0], 0, 0, 0, 0),
        (&[0, 0x41, 1], 0, 0, 0, 0),
    ] {
        let got = [&tls, &dtls, &both, &port].map(|info| count(info, asks));
        assert_eq!(got, [of_tls, of_dtls, of_both, of_port], "{asks:02x?}");
    }
    assert_eq!(Support::of(None), Support::of(Some(&[])));
    assert!(for_ue(&tls, &Support::of(None)).is_empty());

    // Another container, a wrong length, no contents, no base64: nothing of all is used.
    for bad in ["ADIAAgAA", "ADEAAwAA", "ADEAAA==", "ADE=", "?", ""] {
        assert!(given(&[SECURITY[0], bad]).is_empty(), "{bad}");
    }
    assert!(of_easdf(&json!({})).is_empty());
    assert!(of_easdf(&json!({ "dnsSecurityInfo": [7] })).is_empty());
    assert_eq!(given(&vec![SECURITY[0]; 1024]).len(), 1024);
    assert!(given(&vec![SECURITY[0]; 1025]).is_empty());
}

/// The information is about the EASDF: a UE that gets only other servers is not told it.
#[test]
fn the_information_goes_with_the_address_of_the_easdf_3423() {
    let info = SECURITY.map(String::from);
    let support = dns_security::Support::of(Some(&[0x80, 0, 0x31, 0]));
    let (v4, v6) = ([10, 60, 0, 53], "2001:db8::53".parse().ok());
    let (of_v4, of_v6) = (SessionAddress::of(v4, None), SessionAddress::of([0; 4], v6));
    let of_none = SessionAddress::of([0; 4], None);
    let configured = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
    for (ue, easdf, is_told) in [
        (of_v4, of_v4, true),
        (of_v6, of_v6, true),
        (of_v4, SessionAddress::of(v4, v6), true),
        (of_v4, of_v6, false),
        (of_v6, of_v4, false),
        (of_v4, of_none, false),
    ] {
        let servers = dns_servers_for_ue(ue, easdf, &configured);
        let told = dns_security_for_ue(&servers, easdf, &info, &support);
        assert_eq!(!told.is_empty(), is_told, "{ue:?} {easdf:?}");
    }
}
