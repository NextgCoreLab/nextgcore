//! #3036: the relocation of an EEC context at ACR Initiate, with a stand-in peer EES
//! that answers over HTTP.

use crate::served_tests::{Rig, APP, EEC, UE};
use crate::*;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

/// The other EES: what it was sent, and what it answers.
struct Peer {
    seen: Arc<Mutex<Vec<(String, Value)>>>,
    answer: Arc<Mutex<(u16, Value)>>,
    /// Its server lives here: the requests run on a runtime of their own.
    _runtime: tokio::runtime::Runtime,
}

impl Peer {
    fn start() -> Self {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let seen: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
        let answer = Arc::new(Mutex::new((204, Value::Null)));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (sink, reply) = (seen.clone(), answer.clone());
        let addr = runtime.block_on(async move {
            let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
            let config = nextgcore_sbi::server::SbiServerConfig::new(addr);
            let server = nextgcore_sbi::server::SbiServer::on_listener(config, listener);
            let handler = move |req: SbiRequest| {
                let sent = match req.http.content.as_deref() {
                    Some(body) => serde_json::from_str(body).unwrap(),
                    None => json!(req.http.params),
                };
                sink.lock().unwrap().push((req.header.method.clone(), sent));
                let (status, body) = reply.lock().unwrap().clone();
                async move {
                    let response = SbiResponse::with_status(status);
                    if body.is_null() {
                        return response;
                    }
                    response.with_json_body(&body).unwrap()
                }
            };
            server.start(handler).await.expect("peer starts");
            std::mem::forget(server);
            addr
        });
        relocation::set_peers(vec![relocation::PeerEes {
            ees_id: "other-ees".into(),
            api_root: format!("http://127.0.0.1:{}", addr.port()),
            nf_instance_id: relocation::TEST_PEER_NF_ID.into(),
        }]);
        Self {
            seen,
            answer,
            _runtime: runtime,
        }
    }

    fn answers(&self, status: u16, body: Value) {
        *self.answer.lock().unwrap() = (status, body);
    }

    fn take(&self) -> Vec<(String, Value)> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }
}

/// Initiate for `UE` by its EEC, with `reloc`.
fn initiate(rig: &Rig, reloc: Value) -> u16 {
    let body = json!({"requestorId": "eec-1", "easId": APP, "ueId": UE, "easNotifInd": false,
        "tEasEndpoint": {"fqdn": "t-eas"}, "eecCtxtReloc": reloc});
    rig.acr(EEC, "initiate", body)
}

fn initiated() -> bool {
    let ctx = ees_self();
    let guard = ctx.read().unwrap();
    guard.acr_find(Some(UE), None).is_some()
}

/// The context ID of the registration of `eec_id`.
fn context_id(eec_id: &str) -> String {
    let regs = ees_self().read().unwrap().eec_list();
    let reg = regs.into_iter().find(|r| r.eec_id == eec_id).unwrap();
    reg.eec_cntx_id.unwrap()
}

#[test]
fn the_context_is_pushed_to_the_t_ees_3036() {
    // The global lock first, as in every test that takes both.
    let rig = Rig::new();
    let _hook = relocation::lock_pull_hook();
    let peer = Peer::start();
    let cntx = context_id("eec-1");
    for t_ees in [
        json!({"tEesId": "other-ees"}),
        json!({"tEecEndpoint": {"ipv4Addrs": ["127.0.0.1"]}}),
        json!({"tEesEndpoint": {"ipv4Addrs": ["127.0.0.1"]}}),
    ] {
        let mut reloc = t_ees;
        reloc["eecCtxtId"] = json!(cntx);
        assert_eq!(initiate(&rig, reloc), 204);
        let sent = peer.take();
        assert_eq!(sent.len(), 1);
        let (method, push) = &sent[0];
        assert_eq!(method, "POST");
        assert_eq!(push["eesId"], json!(relocation::self_ees_id()));
        assert_eq!(push["eecCntx"]["cntxId"], json!(cntx));
        assert_eq!(push["eecCntx"]["eecId"], "eec-1");
        assert_eq!(push["eecCntx"]["ueId"], UE);
        assert_eq!(push["tgtEas"], json!({"fqdn": "t-eas"}));
    }
    assert!(initiated());
    // What was sent is a push this EES itself takes as a T-EES.
    peer.answers(200, json!({"selAcrScenariosList": ["EEC_INITIATED"]}));
    let reloc = json!({"eecCtxtId": cntx, "tEesId": "other-ees"});
    assert_eq!(initiate(&rig, reloc), 204);
    let push: services::EECContextPush = serde_json::from_value(peer.take()[0].1.clone()).unwrap();
    assert_eq!(push.eec_cntx.cntx_id, cntx);
}

#[test]
fn the_context_is_pulled_from_the_s_ees_3036() {
    // The global lock first, as in every test that takes both.
    let rig = Rig::new();
    let _hook = relocation::lock_pull_hook();
    let peer = Peer::start();
    let theirs = |eec: &str, ue: &str| json!({"eecId": eec, "cntxId": "at-s-ees", "ueId": ue});
    let held = || {
        let ctx = ees_self();
        let guard = ctx.read().unwrap();
        guard.eec_context_pull("at-s-ees").is_some()
    };
    let reloc = json!({"eecCtxtId": "at-s-ees", "sEesId": "other-ees"});
    // Of another EEC, or of another UE: not taken, and no ACR.
    for wrong in [theirs("eec-9", UE), theirs("eec-1", "msisdn-9")] {
        peer.answers(200, wrong);
        assert_eq!(initiate(&rig, reloc.clone()), 404);
        assert!(!held() && !initiated());
    }
    peer.take();
    peer.answers(200, theirs("eec-1", UE));
    assert_eq!(initiate(&rig, reloc), 204);
    let asked = json!({"ees-id": relocation::self_ees_id(), "eec-cntx-id": "at-s-ees"});
    assert_eq!(peer.take(), [("GET".to_string(), asked)]);
    assert!(held() && initiated());
}

/// A relocation that fails is in the answer, and the ACR is not initiated.
#[test]
fn a_failed_relocation_is_answered_3036() {
    // The global lock first, as in every test that takes both.
    let rig = Rig::new();
    let _hook = relocation::lock_pull_hook();
    rig.eec("eec-2", Some("msisdn-2"), APP, EEC);
    let peer = Peer::start();
    let (own, of_another_ue) = (context_id("eec-1"), context_id("eec-2"));
    let push = |cntx: &str, to: &str| json!({"eecCtxtId": cntx, "tEesId": to});
    for (reloc, status) in [
        (push(&own, "http://elsewhere:7777"), 400),
        (push(&of_another_ue, "other-ees"), 404),
        (push("nothing", "other-ees"), 404),
        (json!({"eecCtxtId": "x", "sEesId": "elsewhere"}), 400),
    ] {
        assert_eq!(initiate(&rig, reloc.clone()), status, "{reloc}");
    }
    assert!(peer.take().is_empty(), "nothing is sent for these");
    for status in [403, 507] {
        peer.answers(status, Value::Null);
        assert_eq!(initiate(&rig, push(&own, "other-ees")), 502);
    }
    peer.answers(500, Value::Null);
    let pull = json!({"eecCtxtId": "x", "sEesId": "other-ees"});
    assert_eq!(initiate(&rig, pull.clone()), 502);
    peer.answers(404, Value::Null);
    assert_eq!(initiate(&rig, pull), 404);
    assert!(!initiated());
}

/// Without another EES there is nothing to relocate.
#[test]
fn an_acr_within_this_ees_relocates_nothing_3036() {
    // The global lock first, as in every test that takes both.
    let rig = Rig::new();
    let _hook = relocation::lock_pull_hook();
    let peer = Peer::start();
    let here = relocation::self_ees_id();
    for reloc in [
        json!({"eecCtxtId": "any"}),
        json!({"eecCtxtId": "any", "tEesId": here}),
        json!({"eecCtxtId": "any", "sEesId": here}),
    ] {
        assert_eq!(initiate(&rig, reloc), 204);
    }
    assert!(initiated() && peer.take().is_empty());
}
