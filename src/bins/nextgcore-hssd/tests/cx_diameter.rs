//! Cx over a real connection: who is answered, and what the HSS offers without `hss.cx`
//! and with it (#3866).

use std::process::Command;
use std::sync::Arc;

use nextgcore_dbi::mongodb::bson::doc;
use nextgcore_dbi::subscription::{nextgcore_dbi_provision_auth_info, NextgcoreDbiAuthProvision};
use nextgcore_dbi::test_store;
use nextgcore_diameter::applications::{well_known, ApplicationId, ApplicationRegistry};
use nextgcore_diameter::config::DiameterConfig;
use nextgcore_diameter::peer::DiameterPeer;
use nextgcore_diameter::transport::{DiameterClient, DiameterListener, DiameterTransport};
use nextgcore_diameter::{cx, s6a, DiameterMessage};
use nextgcore_hssd::context::{CxYaml, DiamConnection};
use nextgcore_hssd::{hss_applications, hss_s6a_send_clr, CxService};

const REALM: &str = "ims.example.org";
const IMSI: &str = "001010000000001";

fn config(host: &str, applications: ApplicationRegistry) -> DiameterConfig {
    DiameterConfig {
        diameter_id: host.to_string(),
        diameter_realm: REALM.to_string(),
        timer_tc: 30,
        applications,
        ..Default::default()
    }
}

/// An HSS, without Cx or with Cx for the peers, each with its name and its address.
async fn hss(cx_peers: Option<&[(&str, &str)]>) -> std::net::SocketAddr {
    let settings = CxYaml {
        realm: REALM.to_string(),
        s_cscf: "sip:scscf.ims.example.org:6060".to_string(),
    };
    let listed = |(identity, addr): &(&str, &str)| DiamConnection {
        identity: identity.to_string(),
        addr: addr.to_string(),
        port: 0,
        tc_timer: 0,
    };
    let service = cx_peers.map(|peers| {
        let peers: Vec<_> = peers.iter().map(listed).collect();
        CxService::new(&settings, &peers).expect("a service")
    });
    let listener = DiameterListener::bind(([127, 0, 0, 1], 0).into())
        .await
        .expect("a listener");
    let addr = listener.local_addr().expect("an address");
    let config = config("hss.example.org", hss_applications(cx_peers.is_some()));
    tokio::spawn(nextgcore_hssd::hss_diameter_serve(
        listener,
        config,
        service.map(Arc::new),
    ));
    addr
}

fn peer(host: &str, addr: std::net::SocketAddr, offers: &[ApplicationId]) -> DiameterClient {
    let registry = ApplicationRegistry::new("test");
    let offers = offers.iter().copied();
    let registry = offers.fold(registry, ApplicationRegistry::with_application);
    DiameterClient::new(config(host, registry), addr)
}

fn mar() -> DiameterMessage {
    cx::create_mar(
        "session-1",
        "scscf.example.org",
        REALM,
        REALM,
        &format!("sip:+15550001@{REALM}"),
        &format!("{IMSI}@{REALM}"),
        1,
        cx::auth_scheme::IMS_AKA,
    )
}

fn clr(host: &str) {
    let withdrawn = nextgcore_hssd::s6a_path::CancellationType::SubscriptionWithdrawal;
    let _ = hss_s6a_send_clr(IMSI, Some(host), Some(REALM), withdrawn);
}

const SCSCF: &str = "scscf.example.org";
const ICSCF: &str = "icscf.example.org";
const MME: &str = "mme.example.org";
const PEERS: &[(&str, &str)] = &[
    (SCSCF, "127.0.0.1"),
    (ICSCF, ""),
    ("elsewhere.example.org", "192.0.2.6"),
];

/// The store with one subscriber, for one test at a time.
struct Store(#[allow(dead_code)] tokio::sync::MutexGuard<'static, ()>);

impl Store {
    async fn new() -> Self {
        let guard = test_store::TEST_STORE_LOCK.lock().await;
        test_store::enable();
        let record = doc! { "imsi": IMSI, "msisdn": ["15550001"], "ims": { "enabled": true } };
        test_store::provision_subscriber_document(&supi(), record);
        let keys = NextgcoreDbiAuthProvision {
            k_hex: "465b5ce8b199b49faa5f0a2ee238a6bc".to_string(),
            opc_hex: Some("cd63cb71954a9f4e48a5994e37a02baf".to_string()),
            amf_hex: "8000".to_string(),
            sqn: 0x20,
            ..Default::default()
        };
        nextgcore_dbi_provision_auth_info(&supi(), &keys).expect("keys");
        Self(guard)
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        test_store::disable();
    }
}

fn supi() -> String {
    format!("imsi-{IMSI}")
}

/// The applications in the CEA for this peer, `None` when the HSS refuses it.
async fn offered(
    host: &str,
    addr: std::net::SocketAddr,
    offers: &[ApplicationId],
) -> Option<Vec<u32>> {
    let registry = ApplicationRegistry::new("test");
    let offers = offers.iter().copied();
    let registry = offers.fold(registry, ApplicationRegistry::with_application);
    let transport = DiameterTransport::connect(addr).await.expect("connected");
    let mut peer = DiameterPeer::new_initiator(transport, &config(host, registry));
    peer.start().await.expect("a CER");
    peer.next_event().await.ok()?;
    Some(peer.remote_applications().iter().map(|a| a.id).collect())
}

const CX: u32 = 16777216;
const S6A: u32 = 16777251;
const SWX: u32 = 16777265;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listed_cscf_gets_a_vector() {
    let _store = Store::new().await;
    let addr = hss(Some(PEERS)).await;
    // With its address in the list, and without one.
    for (host, sqn) in [(SCSCF, 0x40), (ICSCF, 0x60)] {
        let mut cscf = peer(host, addr, &[well_known::CX]);
        cscf.connect().await.expect("connected");
        let maa = cscf.send_request(&mar()).await.expect("an MAA");
        assert_eq!(maa.result_code(), Some(2001), "{host}");
        assert!(maa.find_avp(cx::avp::SIP_AUTH_DATA_ITEM).is_some());
        assert_eq!(maa.origin_host(), Some("hss.example.org"));
        assert_eq!(test_store::stored_sqn(&supi()), Some(sqn));
    }
}

/// The registration is there for an HSS that starts later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_user_is_found_after_a_restart() {
    let _store = Store::new().await;
    let public = format!("sip:+15550001@{REALM}");
    let user = format!("{IMSI}@{REALM}");
    let s_cscf = "sip:scscf.ims.example.org:6060";
    let first = hss(Some(PEERS)).await;
    let mut scscf = peer(SCSCF, first, &[well_known::CX]);
    scscf.connect().await.expect("connected");
    let kind = cx::ServerAssignmentType::Registration;
    let mut sar = cx::create_sar("s;2", SCSCF, REALM, REALM, &public, s_cscf, kind);
    sar.add_avp(cx::user_name_avp(&user));
    let saa = scscf.send_request(&sar).await.expect("an SAA");
    assert_eq!(saa.result_code(), Some(2001));
    assert!(saa.find_avp(cx::avp::USER_DATA).is_some());

    let second = hss(Some(PEERS)).await;
    let mut icscf = peer(ICSCF, second, &[well_known::CX]);
    icscf.connect().await.expect("connected");
    let mut lir = DiameterMessage::new_request(302, CX);
    lir.add_avp(
        mar()
            .find_avp(cx::avp::PUBLIC_IDENTITY)
            .expect("one")
            .clone(),
    );
    let lia = icscf.send_request(&lir).await.expect("an LIA");
    assert_eq!(lia.result_code(), Some(2001));
    let name = lia.find_avp(cx::avp::SERVER_NAME).expect("a name");
    assert_eq!(name.as_utf8_string(), Some(s_cscf));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cx_is_offered_to_a_listed_peer_only() {
    // It gives warnings too, which the next test counts: one of the two at a time.
    let _store = Store::new().await;
    let addr = hss(Some(PEERS)).await;
    let all = Some(vec![CX, S6A, SWX]);
    let both = [well_known::CX, well_known::S6A];
    assert_eq!(offered(SCSCF, addr, &both).await, all);
    assert_eq!(offered(ICSCF, addr, &[well_known::CX]).await, all);
    for host in ["other.example.org", "elsewhere.example.org"] {
        assert_eq!(offered(host, addr, &[well_known::CX]).await, None);
        assert_eq!(offered(host, addr, &both).await, Some(vec![S6A, SWX]));
    }
}

/// A peer that is not on the list of Cx and sends a request of Cx anyway.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cx_request_of_another_peer_is_refused_with_one_warning() {
    let _store = Store::new().await;
    nextgcore_core::test_log::init();
    let addr = hss(Some(PEERS)).await;
    let long = format!("other\n{}", "x".repeat(5000));
    for (host, logged) in [
        (
            "elsewhere.example.org",
            "elsewhere.example.org at".to_string(),
        ),
        (&long, format!("other?{} at", "x".repeat(122))),
    ] {
        let warnings = nextgcore_core::test_log::watch("Cx is refused to");
        let mut other = peer(host, addr, &[well_known::CX, well_known::S6A]);
        other.connect().await.expect("connected");
        for _ in 0..3 {
            let refused = other.send_request(&mar()).await.expect("an answer");
            assert_eq!(refused.result_code(), Some(3007));
            assert!(refused.find_avp(cx::avp::SIP_AUTH_DATA_ITEM).is_none());
        }
        let mut warnings = warnings.records();
        warnings.retain(|line| line.contains(&logged));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(!warnings[0].contains('\n'));
    }
    assert_eq!(test_store::stored_sqn(&supi()), Some(0x20));
}

/// What an MME sees is the same without `hss.cx`, with it, and on the list of Cx.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s6a_and_swx_do_not_depend_on_cx() {
    let _store = Store::new().await;
    let both: &[_] = &[(SCSCF, ""), (MME, "")];
    for cx_peers in [None, Some(PEERS), Some(both)] {
        let addr = hss(cx_peers).await;
        let offer = offered(MME, addr, &[well_known::S6A]).await;
        assert_eq!(offer, Some(vec![S6A, SWX]));
        let offer = offered(MME, addr, &[well_known::SWX]).await;
        assert_eq!(offer, Some(vec![S6A, SWX]));

        let mut mme = peer(MME, addr, &[well_known::S6A]);
        mme.connect().await.expect("connected");
        let plmn = [0, 0xf1, 0x10];
        let air = s6a::create_air("s-2", MME, REALM, REALM, IMSI, &plmn, 1);
        let aia = mme.send_request(&air).await.expect("an AIA");
        assert_eq!(aia.result_code(), Some(2001));
        let codes: Vec<u32> = aia.avps.iter().map(|avp| avp.code).collect();
        assert_eq!(codes, [263, 268, 277, 264, 296, 1413]);

        // The requests of the HSS go to the MME and not to a CSCF.
        let wait = std::time::Duration::from_secs(5);
        clr(MME);
        let inbound = mme.recv_inbound_request(wait).await.expect("connected");
        assert_eq!(inbound.expect("a CLR").header.command_code, 317);
        if cx_peers.is_some() {
            let mut scscf = peer(SCSCF, addr, &[well_known::CX]);
            scscf.connect().await.expect("connected");
            clr(SCSCF);
            let inbound = scscf.recv_inbound_request(wait / 10).await;
            assert!(!matches!(inbound, Ok(Some(_))), "a CLR for an S-CSCF");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_setting_the_hss_has_no_cx() {
    let addr = hss(None).await;
    assert_eq!(offered(SCSCF, addr, &[well_known::CX]).await, None);
    let both = [well_known::CX, well_known::S6A];
    assert_eq!(offered(SCSCF, addr, &both).await, Some(vec![S6A, SWX]));
}

/// The end of a start with this file. It names no store, so a file that is taken ends there.
fn start(name: &str, yaml: &str) -> String {
    let path = std::env::temp_dir().join(format!("hssd-cx-{}-{name}.yaml", std::process::id()));
    std::fs::write(&path, yaml).expect("the file");
    let out = Command::new(env!("CARGO_BIN_EXE_nextgcore-hssd"))
        .arg("--config")
        .arg(&path)
        .output()
        .expect("start");
    std::fs::remove_file(&path).expect("removed");
    assert!(!out.status.success());
    String::from_utf8(out.stderr).expect("UTF-8")
}

#[test]
fn a_start_with_wrong_settings_says_what_is_missing() {
    let cx = "  cx: {realm: ims.example.org, s_cscf: 'sip:scscf.ims.example.org:6060'}\n";
    let peers = "  diameter: {connections: [{identity: scscf.example.org}]}\n";
    let taken = "no subscriber store configured";

    let log = start("no-peers", &format!("hss:\n{cx}"));
    assert!(
        log.contains("hss.cx needs the I-CSCF and the S-CSCF"),
        "{log}"
    );
    assert!(!log.contains(taken), "{log}");
    let peer = "  diameter: {connections: [{addr: 10.0.0.6}]}\n";
    let log = start("no-name", &format!("hss:\n{cx}{peer}"));
    assert!(
        log.contains("hss.cx needs the I-CSCF and the S-CSCF"),
        "{log}"
    );
    let peer = "  diameter: {connections: [{identity: a.org, addr: scscf}]}\n";
    let log = start("no-address", &format!("hss:\n{cx}{peer}"));
    assert!(
        log.contains("the addr of a.org has to be an IP address"),
        "{log}"
    );
    let log = start("name-only", &format!("hss:\n{peer}"));
    assert!(log.contains(taken), "{log}");
    let log = start("no-uri", &format!("hss:\n  cx: {{realm: a.org}}\n{peers}"));
    assert!(log.contains("missing field `s_cscf`"), "{log}");
    let log = start("good", &format!("hss:\n{cx}{peers}"));
    assert!(log.contains(taken), "{log}");
    let log = start("none", &format!("hss:\n{peers}"));
    assert!(log.contains(taken), "{log}");
}
