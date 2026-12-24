//! [`crate::served`] through `ees_sbi_request_handler`, with the OAuth2 gate on:
//! per route, who is refused, and that a refusal changes nothing.

use super::tests::{bearer_sub, block_on, jwks_for, signing_key};
use super::*;
use serde_json::{json, Value};

/// The provider of the S-EAS, the EEC, and somebody else.
const EAS: &str = "6b1d7e3c-0000-4000-8000-00000000a001";
const EEC: &str = "6b1d7e3c-0000-4000-8000-00000000a002";
const OTHER: &str = "6b1d7e3c-0000-4000-8000-00000000a003";
const UE: &str = "msisdn-served";
const APP: &str = "app.served.example.com";

/// This test's context: `APP` at `s-eas` (of `EAS`) and `t-eas`, and the EEC
/// `eec-1` of `UE`, whose AC profile names `APP`.
struct Rig {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl Rig {
    fn new() -> Self {
        let _lock = auth::GLOBAL_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ees_context_final();
        ees_context_init(512);
        auth::set_auth_jwks(jwks_for(&signing_key(), "k1"));
        let rig = Self { _lock };
        rig.eas(APP, "s-eas", EAS);
        rig.eas(APP, "t-eas", "6b1d7e3c-0000-4000-8000-00000000a004");
        rig.eec("eec-1", Some(UE), APP, EEC);
        rig
    }

    fn eas(&self, eas_id: &str, at: &str, owner: &str) {
        let body = json!({"easProf": {"easId": eas_id, "endPt": {"fqdn": at}}});
        self.created(owner, "eees-easregistration", "registrations", body);
    }

    fn eec(&self, eec_id: &str, ue: Option<&str>, eas_id: &str, owner: &str) {
        let mut body =
            json!({"eecId": eec_id, "acProfs": [{"acId": "ac-1", "eass": [{"easId": eas_id}]}]});
        if let Some(ue) = ue {
            body["ueId"] = json!(ue);
        }
        self.created(owner, "eees-eecregistration", "registrations", body);
    }

    fn created(&self, who: &str, api: &str, resource: &str, body: Value) {
        assert_eq!(self.post(who, api, resource, body.clone()), 201, "{body}");
    }

    fn post(&self, who: &str, api: &str, operation: &str, body: Value) -> u16 {
        block_on(ees_sbi_request_handler(
            SbiRequest::post(format!("/{api}/v1/{operation}"))
                .with_header("Authorization", bearer_sub(&signing_key(), "k1", api, who))
                .with_body(body.to_string(), "application/json"),
        ))
        .status
    }

    fn acr(&self, who: &str, operation: &str, body: Value) -> u16 {
        self.post(who, "eees-appctxtreloc", operation, body)
    }

    fn status_of(&self, ue: &str) -> Option<AcrStatus> {
        ees_self().read().unwrap().acr_find(Some(ue), None)?.status
    }

    /// No ACR record of any kind.
    fn untouched(&self) -> bool {
        ees_self().read().unwrap().acr_state_keys().is_empty()
    }

    fn forget_acrs(&self) {
        ees_self().read().unwrap().acr_states_clear();
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        relocation::set_peers(Vec::new());
        auth::clear_auth_jwks();
    }
}

fn determine(requestor: &str, ue: Option<&str>, s_eas: &str) -> Value {
    let mut body = json!({"requestorId": requestor, "easId": APP, "sEasEndpoint": {"fqdn": s_eas}});
    if let Some(ue) = ue {
        body["ueId"] = json!(ue);
    }
    body
}

fn initiate(requestor: &str, ue: &str) -> Value {
    json!({"requestorId": requestor, "easId": APP, "ueId": ue, "easNotifInd": true,
           "sEasEndpoint": {"fqdn": "s-eas"}, "tEasEndpoint": {"fqdn": "t-eas"}})
}

fn declare(requestor: Option<&str>, ue: &str) -> Value {
    let mut body = json!({"ueId": ue, "tEasId": APP, "tEasEndpoint": {"fqdn": "t-eas"}});
    if let Some(id) = requestor {
        body["requestorId"] = json!(id);
    }
    body
}

/// Determine and Initiate: the EEC for its own UE, or the S-EAS for a UE it
/// serves.
#[test]
fn determine_and_initiate_are_for_the_ues_eec_and_its_s_eas() {
    let rig = Rig::new();
    rig.eec("eec-o", Some("msisdn-other"), APP, OTHER);
    let refused = [
        // Somebody else, naming the EEC, the EAS, or its own EEC for this UE.
        ("determine", OTHER, determine("eec-1", Some(UE), "s-eas")),
        ("determine", OTHER, determine(APP, Some(UE), "s-eas")),
        ("determine", OTHER, determine("eec-o", Some(UE), "s-eas")),
        // An EEC that is not registered: the same answer.
        ("determine", OTHER, determine("eec-none", Some(UE), "s-eas")),
        // The EEC as the EAS, and the EAS as the EEC.
        ("determine", EEC, determine(APP, Some(UE), "s-eas")),
        ("determine", EAS, determine("eec-1", Some(UE), "s-eas")),
        // The EAS for a UE that is not its client, for no UE, or from an
        // endpoint it has not registered.
        (
            "determine",
            EAS,
            determine(APP, Some("msisdn-none"), "s-eas"),
        ),
        ("determine", EAS, determine(APP, None, "s-eas")),
        ("determine", EAS, determine(APP, Some(UE), "t-eas")),
        ("initiate", OTHER, initiate("eec-1", UE)),
        ("initiate", OTHER, initiate(APP, UE)),
        ("initiate", EEC, initiate("eec-1", "msisdn-other")),
        ("initiate", EAS, initiate(APP, "msisdn-none")),
    ];
    for (operation, who, body) in refused {
        assert_eq!(
            rig.acr(who, operation, body.clone()),
            403,
            "{who} {operation} {body}"
        );
    }
    let mut group = initiate("eec-1", UE);
    group["ueIds"] = json!([UE, "msisdn-other"]);
    assert_eq!(rig.acr(EEC, "initiate", group), 403, "every UE counts");
    assert!(rig.untouched());

    for (who, requestor) in [(EEC, "eec-1"), (EAS, APP)] {
        assert_eq!(
            rig.acr(who, "determine", determine(requestor, Some(UE), "s-eas")),
            204
        );
        assert_eq!(rig.status_of(UE), Some(AcrStatus::Determined));
        assert_eq!(rig.acr(who, "initiate", initiate(requestor, UE)), 204);
        assert_eq!(rig.status_of(UE), Some(AcrStatus::Initiated));
        rig.forget_acrs();
    }
}

/// Declare (TS 29.558 §5.9.2.2.2): the EAS `requestorId`, registered by the
/// caller, that serves the UE.
#[test]
fn only_the_s_eas_of_the_ue_declares_the_t_eas() {
    let rig = Rig::new();
    for (who, requestor, ue) in [
        (OTHER, Some(APP), UE),
        (EEC, Some("eec-1"), UE),
        (EAS, Some(APP), "msisdn-none"),
        (EAS, Some("app.none.example.com"), UE),
        // No `requestorId` and no ACR in progress: nothing says which EAS.
        (EAS, None, UE),
    ] {
        assert_eq!(
            rig.acr(who, "declare", declare(requestor, ue)),
            403,
            "{who} {requestor:?} {ue}"
        );
    }
    let mut group = declare(Some(APP), UE);
    group["appGrpUeIds"] = json!(["msisdn-none"]);
    assert_eq!(rig.acr(EAS, "declare", group), 403, "every UE counts");
    assert!(rig.untouched());

    // Tied by the EEC's AC profile.
    assert_eq!(rig.acr(EAS, "declare", declare(Some(APP), UE)), 204);
    assert_eq!(rig.status_of(UE), Some(AcrStatus::Completed));
}

/// The ACR in progress says which EAS of the application is the S-EAS.
#[test]
fn the_recorded_s_eas_declares_and_no_other_of_the_application() {
    let rig = Rig::new();
    let second = "6b1d7e3c-0000-4000-8000-00000000a005";
    rig.eas(APP, "s-eas-2", second);
    assert_eq!(
        rig.acr(EEC, "determine", determine("eec-1", Some(UE), "s-eas")),
        204
    );
    for requestor in [Some(APP), None] {
        assert_eq!(rig.acr(second, "declare", declare(requestor, UE)), 403);
        assert_eq!(rig.status_of(UE), Some(AcrStatus::Determined));
    }
    assert_eq!(rig.acr(EAS, "declare", declare(None, UE)), 204);
    assert_eq!(rig.status_of(UE), Some(AcrStatus::Completed));
}

/// A registration the declaring provider made itself ties no UE to it; an EEC
/// context with a session does, at that EAS only.
#[test]
fn a_tie_is_not_self_made() {
    let rig = Rig::new();
    let ue = "msisdn-claimed";
    rig.eec("eec-own", Some(ue), APP, EAS);
    assert_eq!(rig.acr(EAS, "declare", declare(Some(APP), ue)), 403);
    assert_eq!(
        rig.acr(EAS, "determine", determine(APP, Some(ue), "s-eas")),
        403
    );
    assert!(rig.untouched());

    let context = |at: &str| {
        let body = json!({"eecId": "eec-c", "cntxId": "cntx-c", "ueId": ue,
            "sessCntxs": {"sessCntxs": [{"easId": APP, "endPt": {"fqdn": at}}]}});
        let ctx = serde_json::from_value(body).unwrap();
        let ees = ees_self();
        let ees = ees.read().unwrap();
        ees.eec_contexts_push(vec![ctx]).unwrap();
    };
    context("t-eas");
    assert_eq!(rig.acr(EAS, "declare", declare(Some(APP), ue)), 403);
    context("s-eas");
    assert_eq!(rig.acr(EAS, "declare", declare(Some(APP), ue)), 204);
}

/// An EEL-managed ACR names no EAS: the caller must have one that serves the UE.
#[test]
fn an_eel_managed_acr_is_for_an_eas_that_serves_the_ue() {
    let rig = Rig::new();
    rig.eas("app.other.example.com", "o-eas", OTHER);
    let ask = |who: &str, ue: &str| {
        let body = json!({"ueId": ue, "easCharacs": [{"easId": APP}]});
        rig.post(who, "eees-eel-acr", "request-eelacr", body)
    };
    for (who, ue) in [(OTHER, UE), (EEC, UE), (EAS, "msisdn-none")] {
        assert_eq!(ask(who, ue), 403, "{who} {ue}");
    }
    assert!(rig.untouched());
    assert_eq!(ask(EAS, UE), 200);
    assert_eq!(rig.status_of(UE), Some(AcrStatus::Initiated));
}

/// ACR parameters (TS 29.558 §5.13): a configured peer EES, or the S-EAS for a
/// client it serves.
#[test]
fn acr_parameters_come_from_a_peer_ees_or_the_s_eas() {
    let rig = Rig::new();
    let send = |who: &str, eec: &str, s_eas: &str| {
        let body = json!({"requestorId": APP, "eecId": eec, "acId": "ac-1",
            "sAsEndPoint": {"fqdn": s_eas}, "tAsEndPoint": {"fqdn": "t-eas"}, "acrParams": {}});
        rig.post(who, "eees-acr-param", "send-acrparamsinfo", body)
    };
    let peer = relocation::TEST_PEER_NF_ID;
    for (who, eec, s_eas) in [
        (OTHER, "eec-1", "s-eas"),
        (EAS, "eec-1", "t-eas"),
        (EAS, "eec-none", "s-eas"),
        (peer, "eec-1", "s-eas"),
    ] {
        assert_eq!(send(who, eec, s_eas), 403, "{who} {eec} {s_eas}");
    }
    assert!(rig.untouched());
    assert_eq!(send(EAS, "eec-1", "s-eas"), 204);
    rig.forget_acrs();
    relocation::set_peers(relocation::test_peers());
    assert_eq!(send(peer, "eec-elsewhere", "s-eas-elsewhere"), 204);
    assert!(!rig.untouched());
}

/// An expired registration speaks for nobody, before the sweep removes it.
#[test]
fn an_expired_registration_covers_nothing() {
    let rig = Rig::new();
    let gone = types::epoch_to_rfc3339(types::now_epoch() - 5);
    let body = json!({"eecId": "eec-x", "ueId": "msisdn-x", "expTime": gone,
        "acProfs": [{"acId": "ac-1", "eass": [{"easId": APP}]}]});
    rig.created(EEC, "eees-eecregistration", "registrations", body);
    assert_eq!(
        rig.acr(
            EEC,
            "determine",
            determine("eec-x", Some("msisdn-x"), "s-eas")
        ),
        403
    );
    assert_eq!(rig.acr(EAS, "declare", declare(Some(APP), "msisdn-x")), 403);
    assert!(rig.untouched());
}

// ---- subscriptions, UE identifiers and the eecId ---------------------------

/// A subscription of `who`: the status, and the resource path of a created one.
fn subscribe(who: &str, api: &str, body: &Value) -> (u16, String) {
    let resp = send(
        who,
        api,
        SbiRequest::post(format!("/{api}/v1/subscriptions")),
        body,
    );
    let at = resp.http.get_header("location").cloned();
    (resp.status, at.unwrap_or_default())
}

fn send(who: &str, api: &str, request: SbiRequest, body: &Value) -> SbiResponse {
    block_on(ees_sbi_request_handler(
        request
            .with_header("Authorization", bearer_sub(&signing_key(), "k1", api, who))
            .with_body(body.to_string(), "application/json"),
    ))
}

fn queue() -> std::sync::Arc<notifier::QueueNotifier> {
    let n = std::sync::Arc::new(notifier::QueueNotifier::default());
    notifier::set_notifier(n.clone());
    n
}

fn callbacks(n: &notifier::QueueNotifier) -> Vec<(String, Value)> {
    use notifier::Notifier;
    let mut got: Vec<_> = n
        .drain()
        .into_iter()
        .map(|q| (q.callback_uri, q.body))
        .collect();
    got.sort_by(|a, b| a.0.cmp(&b.0));
    got
}

/// AC information (TS 29.558 §5.5.2.2.2): for an EAS the caller registered, and
/// about the clients whose AC profile names it, while it is registered.
#[test]
fn ac_information_is_for_the_registered_eas_about_its_own_clients() {
    const API: &str = "eees-appclientinformation";
    let rig = Rig::new();
    let n = queue();
    let body = |eas: &str, cb: &str| json!({"easId": eas, "notificationDestination": cb});
    for (who, eas) in [(OTHER, APP), (EEC, APP), (EAS, "app.none.example.com")] {
        let resp = send(
            who,
            API,
            SbiRequest::post(format!("/{API}/v1/subscriptions")),
            &body(eas, "http://x"),
        );
        assert_eq!(resp.status, 403, "{who} {eas}");
        assert!(resp.http.content.unwrap().contains("REGISTRATION_REQUIRED"));
    }
    rig.eas("app.other.example.com", "o-eas", OTHER);
    let (status, at) = subscribe(EAS, API, &body(APP, "http://mine"));
    assert_eq!(status, 201);
    let (status, others) = subscribe(OTHER, API, &body("app.other.example.com", "http://other"));
    assert_eq!(status, 201);

    // PUT to another provider's EAS.
    assert_eq!(
        send(
            OTHER,
            API,
            SbiRequest::put(others.clone()),
            &body(APP, "http://other")
        )
        .status,
        403
    );

    // One client of `APP` with a second profile, for another application.
    let client = json!({"eecId": "eec-2", "ueId": "msisdn-2", "acProfs": [
        {"acId": "ours", "eass": [{"easId": APP}]},
        {"acId": "theirs", "eass": [{"easId": "app.third.example.com"}]},
        {"acId": "any"}]});
    rig.created(EEC, "eees-eecregistration", "registrations", client.clone());
    let got = callbacks(&n);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].0, "http://mine");
    let profiles = got[0].1["acInfs"][0]["acProfs"].as_array().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0]["acId"], "ours");

    // The EAS is gone: no more reports, and no change to the subscription.
    let regs = ees_self().read().unwrap().eas_list();
    for r in regs.iter().filter(|r| r.eas_prof.eas_id == APP) {
        ees_self()
            .read()
            .unwrap()
            .eas_deregister(r.registration_id.as_deref().unwrap());
    }
    let patch = SbiRequest::patch(at);
    assert_eq!(
        send(
            EAS,
            API,
            patch,
            &json!({"notificationDestination": "http://x"})
        )
        .status,
        403
    );
    ees_self()
        .read()
        .unwrap()
        .notify_acinfo_subscribers(&serde_json::from_value(client).unwrap());
    assert!(callbacks(&n).is_empty());
}

fn events(eec: &str, ue: Option<&str>, event: &str, cb: &str) -> Value {
    let mut body =
        json!({"eecId": eec, "easIds": [APP], "eventIds": event, "notificationDestination": cb});
    if let Some(ue) = ue {
        body["ueId"] = json!(ue);
    }
    body
}

/// ACR events: for the EEC the caller registered and the UE of that registration,
/// at the subscription and at every report.
#[test]
fn acr_events_are_for_the_ues_own_eec() {
    const API: &str = "eees-acrevents";
    let rig = Rig::new();
    let n = queue();
    rig.eec("eec-o", Some("msisdn-other"), APP, OTHER);
    // An EEC named like the EAS: `requestorId` of a request may be either.
    rig.eec(APP, None, APP, OTHER);
    for (who, eec, ue) in [
        (OTHER, "eec-1", Some(UE)),
        (OTHER, "eec-1", None),
        (OTHER, "eec-o", Some(UE)),
        (OTHER, APP, Some(UE)),
        (OTHER, "eec-none", None),
        (EAS, "eec-1", Some(UE)),
    ] {
        assert_eq!(
            subscribe(who, API, &events(eec, ue, "ACR_COMPLETE", "http://x")).0,
            403,
            "{who} {eec} {ue:?}"
        );
    }
    let mut subs = Vec::new();
    for event in ["TARGET_INFORMATION", "ACR_COMPLETE"] {
        for (who, eec, ue, cb) in [
            (EEC, "eec-1", Some(UE), "http://1-ue"),
            (EEC, "eec-1", None, "http://1"),
            (OTHER, "eec-o", None, "http://o"),
            (OTHER, APP, None, "http://o-app"),
        ] {
            let (status, at) = subscribe(who, API, &events(eec, ue, event, cb));
            assert_eq!(status, 201);
            subs.push(at);
        }
    }
    // PUT to the UE of another registration.
    let put = SbiRequest::put(subs[2].clone());
    assert_eq!(
        send(
            OTHER,
            API,
            put,
            &events("eec-o", Some(UE), "TARGET_INFORMATION", "http://o")
        )
        .status,
        403
    );
    let _ = callbacks(&n);

    // The EAS names itself in `requestorId`; the reports go to the UE's EEC alone.
    let to = |n: &notifier::QueueNotifier| {
        callbacks(n)
            .into_iter()
            .map(|(cb, _)| cb)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        rig.acr(EAS, "determine", determine(APP, Some(UE), "s-eas")),
        204
    );
    assert_eq!(to(&n), ["http://1", "http://1-ue"]);
    assert_eq!(rig.acr(EAS, "declare", declare(Some(APP), UE)), 204);
    assert_eq!(to(&n), ["http://1", "http://1-ue"]);

    // Without a UE in the request the EEC identifies the ACR.
    assert_eq!(
        rig.acr(EEC, "determine", determine("eec-1", None, "s-eas")),
        204
    );
    assert_eq!(to(&n), ["http://1", "http://1-ue"]);

    // The registration is gone: no report, and no change to the subscription.
    let regs = ees_self().read().unwrap().eec_list();
    let id = regs
        .iter()
        .find(|r| r.eec_id == "eec-1")
        .unwrap()
        .registration_id
        .clone()
        .unwrap();
    ees_self().read().unwrap().eec_deregister(&id);
    emit_acrevents(
        acrevents::EVENT_ACR_COMPLETE,
        Some("eec-1"),
        Some(UE),
        Some(APP),
        None,
        None,
    );
    assert!(to(&n).is_empty());
    let patch = SbiRequest::patch(subs[0].clone());
    assert_eq!(
        send(
            EEC,
            API,
            patch,
            &json!({"notificationDestination": "http://x"})
        )
        .status,
        403
    );
}

/// UE identifiers: for EASes the caller registered. A UE without a client of them
/// is unknown, registered here or not.
#[test]
fn ue_identifiers_are_for_the_callers_eas_and_its_clients() {
    let rig = Rig::new();
    rig.eas("app.other.example.com", "o-eas", OTHER);
    let ask = |who: &str, body: Value| rig.post(who, "eees-ueidentifier", "fetch", body);
    assert_eq!(ask(EAS, json!({"ueId": UE, "easIds": [APP]})), 200);
    assert_eq!(ask(EAS, json!({"ueId": UE, "requestorId": APP})), 200);
    for (who, body) in [
        (OTHER, json!({"ueId": UE, "easIds": [APP]})),
        (
            OTHER,
            json!({"ueId": UE, "easIds": ["app.other.example.com", APP]}),
        ),
        (OTHER, json!({"ueId": UE, "requestorId": APP})),
        (OTHER, json!({"ueId": UE})),
    ] {
        assert_eq!(ask(who, body.clone()), 403, "{body}");
    }
    let app = "app.other.example.com";
    assert_eq!(ask(OTHER, json!({"ueId": UE, "easIds": [app]})), 404);
    assert_eq!(
        ask(OTHER, json!({"ueId": "msisdn-none", "easIds": [app]})),
        404
    );
}

/// An `eecId` has one holder, who may register again; an expired registration
/// frees it.
#[test]
fn an_eec_id_has_one_holder() {
    let rig = Rig::new();
    let register = |who: &str, eec: &str, exp: Option<String>| {
        let mut body = json!({"eecId": eec, "ueId": "msisdn-3"});
        if let Some(exp) = exp {
            body["expTime"] = json!(exp);
        }
        rig.post(who, "eees-eecregistration", "registrations", body)
    };
    let held = || ees_self().read().unwrap().eec_list().len();
    let before = held();
    assert_eq!(register(OTHER, "eec-1", None), 403);
    assert_eq!(held(), before);
    assert_eq!(register(EEC, "eec-1", None), 201);
    assert_eq!(register(&EEC.to_uppercase(), "eec-1", None), 201);

    let gone = types::epoch_to_rfc3339(types::now_epoch() - 5);
    assert_eq!(register(EEC, "eec-e", Some(gone)), 201);
    let first = ees_self().read().unwrap().eec_list();
    let first = first.iter().find(|r| r.eec_id == "eec-e").unwrap();
    let first = first.registration_id.clone().unwrap();
    assert_eq!(register(OTHER, "eec-e", None), 201);
    // The expired one is not renewed beside it.
    const API: &str = "eees-eecregistration";
    let patch = SbiRequest::patch(format!("/{API}/v1/registrations/{first}"));
    let later = json!({"expTime": types::epoch_to_rfc3339(types::now_epoch() + 600)});
    assert_eq!(send(EEC, API, patch, &later).status, 404);
    assert_eq!(register(EEC, "eec-e", None), 403);
}
