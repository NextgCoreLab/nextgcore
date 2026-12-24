//! What reaches the other side of N32-f of an SBI request and its answer,
//! over real HTTP/2 connections (TS 29.573 §5.3.3.1, TS 29.500 §6.1.4.3.4).
//!
//! The test process is the home SEPP under the `dev` SBI profile, without TLS.
//! Who a peer is, and what is refused, is in `n32_peer_identity.rs`.

use std::sync::{Arc, Mutex};

use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
use nextgcore_sbi::test_support::{free_port, sbi_server_on_free_port};

use nextgcore_seppd::context::{sepp_self, PlmnId, SecurityCapability};
use nextgcore_seppd::handshake_sm::HandshakeState;
use nextgcore_seppd::n32_server::start_sbi_server;

const HOME: &str = "sepp.home.example";
const PEER: &str = "sepp.peer.example";
/// The apiRoot of an NF in the PLMN of [`PEER`].
const REMOTE_NF: &str = "https://udm.5gc.mnc001.mcc001.3gppnetwork.org";

/// The SEPP context is process-wide.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// This SEPP: 999-70, with an established context in TLS mode with [`PEER`]
/// (001-01) at `peer_api_root`.
fn reset_home(peer_api_root: &str) {
    set_sbi_profile_override(SbiProfile::Dev);
    let ctx = sepp_self();
    let mut c = ctx.write().unwrap();
    c.init(16, 16);
    c.node_remove_all();
    c.set_sender(HOME);
    c.set_serving_plmn_ids(vec![PlmnId::new(999, 70, 2)]);
    let mut node = c.node_add(PEER).unwrap();
    node.plmn_ids = vec![PlmnId::new(1, 1, 2)];
    node.handshake_state = HandshakeState::Established;
    node.negotiated_security_scheme = SecurityCapability::Tls;
    node.target_apiroot_supported = true;
    node.peer_api_root = Some(peer_api_root.to_string());
    assert!(c.node_update(&node));
}

/// The requests a server got, in order.
type Seen = Arc<Mutex<Vec<SbiRequest>>>;

/// A server that keeps every request and answers it with `answer`.
async fn recorder(answer: fn(&SbiRequest) -> SbiResponse) -> (SbiServer, String, Seen) {
    let seen = Seen::default();
    let keep = seen.clone();
    let (server, addr) = sbi_server_on_free_port(move |req: SbiRequest| {
        let response = answer(&req);
        keep.lock().unwrap().push(req);
        async move { response }
    })
    .await;
    (server, format!("http://{addr}"), seen)
}

/// The consumer-facing SBI server and a client of it, as an NF of this PLMN.
async fn consumer() -> (SbiServer, SbiClient) {
    for _ in 0..5 {
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], free_port()));
        if let Ok(server) = start_sbi_server(SbiServerConfig::new(at)).await {
            let nf = SbiClient::new(SbiClientConfig::new("127.0.0.1", at.port()));
            return (server, nf);
        }
    }
    panic!("the consumer SBI server did not start");
}

/// The query of a request leaves as the NF encoded it: order, repeated names,
/// a name without a value and reserved characters.
#[tokio::test(flavor = "multi_thread")]
async fn a_forwarded_request_keeps_its_query() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (_peer, root, seen) = recorder(|_| SbiResponse::with_status(204)).await;
    reset_home(&root);
    let (_sbi, nf) = consumer().await;

    let url = "/nnrf-disc/v1/nf-instances?target-nf-type=AMF&snssais=%5B%7B%22sst%22%3A1%7D%5D\
               &dnn=b%20c&dnn=a&flag";
    let mut request = SbiRequest::get(url);
    request
        .http
        .set_header("3gpp-Sbi-Target-apiRoot", REMOTE_NF);
    nf.send_request(request).await.expect("SBI request");

    let seen = seen.lock().unwrap();
    let message: serde_json::Value =
        serde_json::from_str(seen[0].http.content.as_deref().unwrap()).unwrap();
    assert_eq!(message["requestLine"]["url"], url);
}
