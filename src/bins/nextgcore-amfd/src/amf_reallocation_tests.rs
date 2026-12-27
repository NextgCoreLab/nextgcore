use super::*;
use crate::context::SNssai;

/// #3274: who may give this AMF the keys of a UE is decided at the start. The switch for tests
/// ends a start in production, whatever else is set.
#[test]
fn the_start_decides_who_is_accepted_3274() {
    let ok = |any, offered| Ok((any, offered));
    for (production, oauth2, nrf, switch, wanted) in [
        (true, true, true, None, ok(false, true)),
        (true, false, true, Some("0"), ok(false, true)),
        (true, true, false, None, ok(false, false)),
        (false, true, true, None, ok(false, false)),
        (false, true, true, Some("1"), ok(true, false)),
        // Nobody can be told from anybody.
        (false, false, true, None, ok(false, false)),
        (false, false, true, Some(" off "), ok(false, false)),
        (false, false, true, Some("1"), ok(true, true)),
        (false, false, true, Some("TRUE"), ok(true, true)),
        (false, false, false, Some("on"), ok(true, false)),
    ] {
        let got = decide(production, oauth2, nrf, switch);
        assert_eq!(got, wanted, "{production} {oauth2} {nrf} {switch:?}");
    }
    for (production, switch) in [
        (true, "1"),
        (true, "true"),
        (true, "maybe"),
        (false, "maybe"),
    ] {
        let got = decide(production, true, true, Some(switch));
        let why = got.expect_err("the start ends");
        assert!(why.contains(ACCEPT_ANY), "{why}");
    }
}

/// The entry of the NF profile (TS 29.510 Table 6.1.6.2.4-1) leads to the route that takes the
/// registrations, and to no other token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_subscription_names_the_callback_3274() {
    let entry = subscription();
    assert_eq!(entry["notificationType"], "N1_MESSAGES");
    assert_eq!(entry["n1MessageClass"], "5GMM");
    let uri = entry["callbackUri"].as_str().expect("a URI");
    let (_, _, path) = parse_http_uri(uri).expect("an http URI");
    let token = path.rsplit('/').next().expect("a token").to_string();
    assert_eq!(path, format!("/namf-callback/v1/n1-message-notify/{token}"));
    // Nobody is named, which is seen after the token.
    let request = SbiRequest::post(&path);
    assert_eq!(notified(&token, &request).await.status, 403);
    for wrong in ["", "x", &token[1..]] {
        assert_eq!(notified(wrong, &request).await.status, 404, "{wrong}");
    }
}

/// With access tokens required, the listener lets the notification through for the certificate of
/// an AMF only, which is on this connection.
#[tokio::test]
async fn the_listener_admits_an_amf_by_its_certificate_3274() {
    use nextgcore_sbi::callback_auth::{admits_without_bearer_from, VerifiedPeer};
    let exemptions = oauth2_callback_exemptions();
    let path = |token: &str| format!("/namf-callback/v1/n1-message-notify/{token}");
    let own = own_token().as_str();
    for (token, kind, is_admitted) in [
        (own, Some("AMF"), true),
        (own, Some("SMF"), false),
        (own, Some("SCP"), false),
        (own, None, false),
        ("wrong", Some("AMF"), false),
    ] {
        let peer = kind.map(|kind| VerifiedPeer {
            nf_instance_id: "3fa85f64-5717-4562-b3fc-2c9632743001".into(),
            nf_types: vec![kind.into()],
        });
        let path = path(token);
        let got = admits_without_bearer_from(&exemptions, "POST", &path, peer.as_ref());
        assert_eq!(got.await, is_admitted, "{kind:?}");
    }
}

/// The NF profile says which slices this AMF serves, and has the callback only when it is offered.
#[tokio::test]
async fn the_nf_profile_offers_the_reallocation_3274() {
    let _ctx = crate::test_support::CONTEXT_GUARD.lock().await;
    crate::context::amf_context_init(64, 1024, 4096);
    let was = {
        let ctx = amf_self();
        let mut ctx = ctx.write().unwrap_or_else(|e| e.into_inner());
        let slices = vec![
            SNssai { sst: 1, sd: None },
            SNssai {
                sst: 3,
                sd: Some(0xA),
            },
        ];
        let ours = crate::context::PlmnSupport {
            plmn_id: PlmnId::new("001", "01"),
            num_of_s_nssai: slices.len(),
            s_nssai: slices,
        };
        std::mem::replace(&mut ctx.plmn_support, vec![ours])
    };
    let profile = || crate::sbi_path::amf_nf_profile_json("id", "127.0.0.1", 7777);
    let offered = IS_OFFERED.swap(false, Ordering::Relaxed);
    let without = profile();
    IS_OFFERED.store(true, Ordering::Relaxed);
    let with = profile();
    IS_OFFERED.store(offered, Ordering::Relaxed);
    amf_self()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .plmn_support = was;
    assert_eq!(
        with["perPlmnSnssaiList"],
        json!([{
            "plmnId": { "mcc": "001", "mnc": "01" },
            "sNssaiList": [{ "sst": 1 }, { "sst": 3, "sd": "00000a" }],
        }])
    );
    // The one of the UDMs (#3567) is there in both.
    let of_udms = &without["defaultNotificationSubscriptions"][0];
    assert_eq!(of_udms["notificationType"], "DATA_RESTORATION_NOTIFICATION");
    assert_eq!(
        without["defaultNotificationSubscriptions"],
        json!([of_udms])
    );
    assert_eq!(
        with["defaultNotificationSubscriptions"],
        json!([of_udms, subscription()])
    );
}
