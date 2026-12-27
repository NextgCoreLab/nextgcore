use super::*;

/// #3274: who may give this AMF the keys of a UE is decided at the start. The switch for tests
/// ends a start in production, whatever else is set.
#[test]
fn the_start_decides_who_is_accepted_3274() {
    let ok = |any, offered| Ok((any, offered));
    for (production, oauth2, nrf, switch, wanted) in [
        (true, true, true, None, ok(false, true)),
        (true, false, true, Some("0"), ok(false, true)),
        (true, true, false, None, ok(false, false)),
        (false, true, true, None, ok(false, true)),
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
