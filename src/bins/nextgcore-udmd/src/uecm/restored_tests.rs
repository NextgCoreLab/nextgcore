//! #3567: which of two NFs stays when both restore their registration for a UE.

use std::sync::Arc;

use super::*;

/// The outdated NF was synchronized first. Both long ago: a registration time of the UDM is
/// later.
const FIRST: &str = "2026-01-01T10:00:00Z";
const LATER: &str = "2026-01-01T11:00:00Z";

/// Registers NF `.0` of a UE; `.1` has the members of a restoration.
#[derive(Clone, Copy, Debug)]
enum Of {
    Amf(UecmAccess),
    Smf,
    Smsf,
}

impl Of {
    fn resource(self) -> &'static str {
        match self {
            Self::Amf(access) => access.amf_resource(),
            Self::Smf => "smf-registrations/5",
            Self::Smsf => UecmAccess::ThreeGpp.smsf_resource(),
        }
    }

    fn member(self) -> &'static str {
        match self {
            Self::Amf(_) => "amfInstanceId",
            Self::Smf => "smfInstanceId",
            Self::Smsf => "smsfInstanceId",
        }
    }

    fn cause(self) -> &'static str {
        match self {
            Self::Amf(_) => "INVALID_GUAMI",
            _ => "MODIFICATION_NOT_ALLOWED",
        }
    }

    async fn register(self, supi: &str, udr: &Arc<MockUdr>, nf: &str, more: Value) -> (u16, Value) {
        let plmn = json!({"mcc": "001", "mnc": "01"});
        let mut body = json!({
            "deregCallbackUri": format!("http://{nf}.example.org/dereg"),
            "guami": {"plmnId": plmn, "amfId": "cafe00"},
            "ratType": "NR",
            "imsVoPs": "HOMOGENEOUS_SUPPORT",
            "pduSessionId": 5,
            "singleNssai": {"sst": 1},
            "dnn": "internet",
            "plmnId": plmn,
        });
        body[self.member()] = nf.into();
        for (member, value) in more.as_object().expect("members") {
            body[member] = value.clone();
        }
        let udr = UdrClient::Mock(udr.clone());
        let answer = match self {
            Self::Amf(access) => process_amf_registration(supi, &body, &udr, access).await,
            Self::Smf => process_smf_registration(supi, "5", &body, &udr).await,
            Self::Smsf => process_smsf_registration(supi, &body, &udr, UecmAccess::ThreeGpp).await,
        };
        let told = answer.http.content.as_deref().unwrap_or("null");
        (answer.status, serde_json::from_str(told).expect("JSON"))
    }

    /// Who is registered at the UDR.
    fn registered(self, udr: &MockUdr) -> String {
        let doc = udr.stored_doc(self.resource()).expect("a registration");
        doc[self.member()].as_str().expect("an NF").to_string()
    }
}

const ALL: [Of; 4] = [
    Of::Amf(UecmAccess::ThreeGpp),
    Of::Amf(UecmAccess::Non3Gpp),
    Of::Smf,
    Of::Smsf,
];

fn synchronized(time: &str) -> Value {
    json!({"udrRestartInd": true, "lastSynchronizationTime": time})
}

/// The callbacks of the NFs that were told to release the UE.
fn released(udr: &MockUdr) -> Vec<String> {
    let calls = udr.calls().into_iter();
    calls
        .filter_map(|call| match call {
            UdrCall::DeregNotify { callback_uri, .. } => Some(callback_uri),
            _ => None,
        })
        .collect()
}

fn setup() -> std::sync::MutexGuard<'static, ()> {
    let guard = crate::test_support::CONTEXT_GUARD.lock();
    crate::context::udm_context_init(64, 64);
    restored::forget();
    guard.unwrap_or_else(|e| e.into_inner())
}

/// The outdated NF is the first one: it is taken, and the NF that serves the UE takes its
/// place. A second try of the outdated one is refused.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn the_nf_that_was_synchronized_later_stays_3567() {
    let _guard = setup();
    for of in ALL {
        let udr = Arc::new(MockUdr::new());
        let supi = "imsi-001010000035671";
        let answer = of.register(supi, &udr, "nf-old", synchronized(FIRST)).await;
        assert_eq!(answer.0, 201, "{of:?}");
        let doc = udr.stored_doc(of.resource()).expect("stored");
        assert!(doc["registrationTime"].as_str() > Some(LATER), "{doc}");
        assert_eq!(doc.get("udrRestartInd"), None, "{of:?}");
        assert_eq!(doc.get("lastSynchronizationTime"), None, "{of:?}");

        let answer = of.register(supi, &udr, "nf-now", synchronized(LATER)).await;
        assert_eq!(answer.0, 200, "{of:?}");
        assert_eq!(of.registered(&udr), "nf-now");
        // An SMSF has no callback for it here.
        let told = match of {
            Of::Smsf => vec![],
            _ => vec!["http://nf-old.example.org/dereg".to_string()],
        };
        assert_eq!(released(&udr), told, "{of:?}");

        let (status, problem) = of.register(supi, &udr, "nf-old", synchronized(FIRST)).await;
        assert_eq!((status, &problem["cause"]), (403, &json!(of.cause())));
        assert_eq!(of.registered(&udr), "nf-now");
        assert_eq!(released(&udr), told, "nobody else is told: {of:?}");
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn the_outdated_nf_comes_second_3567() {
    let _guard = setup();
    for of in ALL {
        let udr = Arc::new(MockUdr::new());
        let supi = "imsi-001010000035672";
        let answer = of.register(supi, &udr, "nf-now", synchronized(LATER)).await;
        assert_eq!(answer.0, 201, "{of:?}");
        let answer = of.register(supi, &udr, "nf-old", synchronized(FIRST)).await;
        assert_eq!(answer.0, 403, "{of:?}");
        assert_eq!(of.registered(&udr), "nf-now");
        assert!(released(&udr).is_empty(), "{of:?}");
    }
}

/// The UDM does not know when the outdated NF was synchronized, as after its restart: the NF
/// that serves the UE is refused, and taken when the UE is active there.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn an_active_ue_ends_a_wrong_refusal_3567() {
    let _guard = setup();
    for of in ALL {
        let udr = Arc::new(MockUdr::new());
        let supi = "imsi-001010000035673";
        of.register(supi, &udr, "nf-old", synchronized(FIRST)).await;
        restored::forget();
        let answer = of.register(supi, &udr, "nf-now", synchronized(LATER)).await;
        assert_eq!(answer.0, 403, "{of:?}");
        assert!(released(&udr).is_empty(), "{of:?}");

        let active = json!({"udrRestartInd": true});
        let answer = of.register(supi, &udr, "nf-now", active).await;
        assert_eq!(answer.0, 200, "{of:?}");
        assert_eq!(of.registered(&udr), "nf-now");
        let answer = of.register(supi, &udr, "nf-old", synchronized(FIRST)).await;
        assert_eq!(answer.0, 403, "{of:?}");
    }
}

/// The registration at the UDR was not lost: its time counts, and none means later.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_stored_registration_counts_with_its_time_3567() {
    let _guard = setup();
    let supi = "imsi-001010000035674";
    for of in ALL {
        for (time, status) in [
            (json!("2026-01-01T10:30:00Z"), 200),
            (json!("2026-01-01T12:00:00+01:00"), 200),
            (json!("2026-01-01T11:00:01Z"), 403),
            (json!("no time"), 403),
            (Value::Null, 403),
        ] {
            let mut stored = json!({"registrationTime": time});
            stored[of.member()] = "nf-other".into();
            let udr = Arc::new(MockUdr::new().with_stored(of.resource(), stored));
            let answer = of.register(supi, &udr, "nf-now", synchronized(LATER)).await;
            assert_eq!(answer.0, status, "{of:?} {time}");
            restored::forget();
        }
        // Its own registration is always restored, whatever the clocks say.
        let udr = Arc::new(MockUdr::new());
        of.register(supi, &udr, "nf-now", json!({})).await;
        let answer = of.register(supi, &udr, "nf-now", synchronized(FIRST)).await;
        assert_eq!(answer.0, 200, "{of:?}");
        assert!(released(&udr).is_empty(), "{of:?}");
        restored::forget();
    }
}

/// What the UDM remembers of a restoration ends with the next registration, is for one
/// resource of one UE, and is bounded.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_restored_registration_is_remembered_for_a_while_3567() {
    let _guard = setup();
    let of = ALL[0];
    let ue = |n: usize| format!("imsi-0010100000356{n:02}");
    let (first, udr) = (ue(0), Arc::new(MockUdr::new()));
    let first = first.as_str();
    of.register(first, &udr, "nf-old", synchronized(FIRST))
        .await;
    assert_eq!(restored::remembered(), 1);
    of.register(first, &udr, "nf-old", json!({})).await;
    assert_eq!(restored::remembered(), 0);
    let answer = of.register(first, &udr, "nf-now", synchronized(LATER));
    assert_eq!(answer.await.0, 403, "a registration, not a restoration");

    // Of another NF in the same second, of the same NF at another time (another UDM took it),
    // and of another access.
    of.register(first, &udr, "nf-old", synchronized(FIRST))
        .await;
    let mut other = udr.stored_doc(of.resource()).expect("stored");
    other["amfInstanceId"] = "nf-other".into();
    let mut again = udr.stored_doc(of.resource()).expect("stored");
    again["registrationTime"] = "2026-06-01T00:00:00Z".into();
    let non_3gpp = Of::Amf(UecmAccess::Non3Gpp);
    for (of, stored) in [
        (of, other),
        (of, again),
        (non_3gpp, udr.stored_doc(of.resource()).unwrap()),
    ] {
        let udr = Arc::new(MockUdr::new().with_stored(of.resource(), stored));
        let answer = of.register(first, &udr, "nf-now", synchronized(LATER));
        assert_eq!(answer.await.0, 403, "{of:?}");
    }

    for n in 1..=4 {
        let supi = ue(n);
        let udr = Arc::new(MockUdr::new());
        of.register(&supi, &udr, "nf-old", synchronized(FIRST))
            .await;
        let answer = of.register(&supi, &udr, "nf-now", synchronized(LATER));
        assert_eq!(answer.await.0, if n < 4 { 200 } else { 403 }, "{n}");
    }
    assert_eq!(restored::remembered(), 4);
}

/// The UDR lost the registration, and only the UDM's cache names the AMF that serves the UE.
/// When it knows that this AMF registered later, the outdated one is refused.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn the_cache_shows_which_amf_is_outdated_3567() {
    let _guard = setup();
    let supi = "imsi-001010000035675";
    for of in &ALL[..2] {
        of.register(supi, &Arc::new(MockUdr::new()), "nf-now", json!({}))
            .await;
        let lost = Arc::new(MockUdr::new());
        let (status, problem) = of
            .register(supi, &lost, "nf-old", synchronized(FIRST))
            .await;
        assert_eq!((status, &problem["cause"]), (403, &json!("INVALID_GUAMI")));
        assert!(lost.stored_doc(of.resource()).is_none(), "{of:?}");
        assert!(released(&lost).is_empty(), "{of:?}");

        // An AMF that was synchronized after that registration takes the UE over.
        let after = synchronized("2999-01-01T00:00:00Z");
        of.register(supi, &lost, "nf-new", after).await;
        assert_eq!(released(&lost), ["http://nf-now.example.org/dereg"]);
        restored::forget();
    }
}

/// The cache names the AMF, but not since when: nobody is told to release the UE when an
/// outdated AMF is the first to restore. The AMF that serves the UE takes its place.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn an_amf_in_the_cache_without_a_time_is_not_released_3567() {
    let _guard = setup();
    let supi = "imsi-001010000035679";
    for of in &ALL[..2] {
        let Of::Amf(access) = *of else { continue };
        let cached = json!({"amfInstanceId": "nf-now", "deregCallbackUri": "http://nf-now.example.org/dereg"});
        cache_amf_registration(supi, Some(&cached), access);
        let lost = Arc::new(MockUdr::new());
        let answer = of
            .register(supi, &lost, "nf-old", synchronized(FIRST))
            .await;
        assert_eq!(answer.0, 201, "{of:?}");
        assert!(released(&lost).is_empty(), "{of:?}");

        let answer = of.register(supi, &lost, "nf-now", json!({})).await;
        assert_eq!(answer.0, 200, "{of:?}");
        assert_eq!(of.registered(&lost), "nf-now");
        assert_eq!(released(&lost), ["http://nf-old.example.org/dereg"]);
    }
}

/// An AMF with another GUAMI is not the registered one, also with the same instance ID.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn the_same_amf_has_the_same_guami_3567() {
    let _guard = setup();
    let supi = "imsi-001010000035680";
    for of in &ALL[..2] {
        let udr = Arc::new(MockUdr::new());
        of.register(supi, &udr, "nf-now", json!({})).await;
        for (amf_id, status) in [("cafe00", 200), ("cafe01", 403)] {
            let mut request = synchronized(FIRST);
            request["guami"] = json!({"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": amf_id});
            of.register(supi, &udr, "nf-now", json!({})).await;
            let answer = of.register(supi, &udr, "nf-now", request).await;
            assert_eq!(answer.0, status, "{of:?} {amf_id}");
        }
    }
}

/// Nothing is overwritten while it is not known what the UDR has, or without a valid request.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // std guard held across .await to serialize global UDM state
async fn a_restoration_that_cannot_be_compared_3567() {
    let _guard = setup();
    let supi = "imsi-001010000035676";
    for of in ALL {
        let written = |udr: &MockUdr| {
            let mut calls = udr.calls().into_iter();
            calls.any(|call| matches!(call, UdrCall::CtxPut { .. }))
        };
        let udr = Arc::new(MockUdr::new().with_get_status(503));
        let answer = of.register(supi, &udr, "nf-now", synchronized(LATER)).await;
        assert_eq!((answer.0, written(&udr)), (502, false), "{of:?}");

        let udr = Arc::new(MockUdr::new());
        for wrong in [
            json!({"udrRestartInd": "true"}),
            json!({"udrRestartInd": true, "lastSynchronizationTime": "today"}),
            json!({"udrRestartInd": true, "lastSynchronizationTime": 5}),
        ] {
            let (status, problem) = of.register(supi, &udr, "nf-now", wrong).await;
            assert_eq!(status, 400, "{of:?}");
            assert_eq!(problem["cause"], "OPTIONAL_IE_INCORRECT");
        }
        assert!(!written(&udr), "{of:?}");

        // The time without the indication has no meaning.
        of.register(supi, &udr, "nf-now", json!({})).await;
        for no in [json!({}), json!({"udrRestartInd": false})] {
            let mut request = no.clone();
            request["lastSynchronizationTime"] = FIRST.into();
            let answer = of.register(supi, &udr, "nf-new", request).await;
            assert_eq!(answer.0, 200, "{of:?} {no}");
            let doc = udr.stored_doc(of.resource()).expect("stored");
            assert_eq!(doc.get("lastSynchronizationTime"), None);
        }
    }
}
