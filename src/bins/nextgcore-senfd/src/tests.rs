//! senfd tests (nextgsim#469 C3a and C3b, #2438).

use super::*;
use nextgcore_sbi::client::{SbiClient, SbiClientConfig};
use nextgcore_sbi::test_support::oauth2::{
    es256_access_token, es256_access_token_for, jwks_for, TEST_NRF_KID,
};

/// #1795: the listener `main` builds follows the SBI security profile, with
/// SENF as the token audience under `production`.
#[test]
fn the_listener_follows_the_sbi_profile_1795() {
    nextgcore_sbi::test_support::assert_listener_follows_sbi_profile(
        nextgcore_sbi::types::NfType::Senf,
        super::sbi_listener_config,
    );
}

/// #1665: the outbound OAuth2 client follows the SBI security profile, and names
/// this NF as a SENF consumer.
#[test]
fn the_outbound_oauth2_client_follows_the_profile() {
    use nextgcore_sbi::security::SbiProfile;
    const NRF: &str = "http://127.0.0.10:7777";
    let oauth2 = outbound_oauth2_client(SbiProfile::Production, false, Some(NRF))
        .expect("production: the client is installed");
    assert_eq!(
        oauth2.self_consumer().nf_type,
        nextgcore_sbi::types::NfType::Senf
    );
    assert!(outbound_oauth2_client(SbiProfile::Dev, true, Some(NRF)).is_some());
    assert!(outbound_oauth2_client(SbiProfile::Dev, false, Some(NRF)).is_none());
}

/// The OAuth2 knob is read from any section of the config root.
#[test]
fn the_oauth2_knob_is_read_from_the_config_root() {
    if std::env::var_os("NEXTGCORE_SBI_OAUTH2_REQUIRE").is_some() {
        return; // the env override wins; nothing to check under it
    }
    let root = |y: &str| serde_yaml::from_str::<serde_yaml::Value>(y).unwrap();
    assert!(oauth2_required(&root(
        "senf:\n  sbi:\n    oauth2:\n      require: true\n"
    )));
    assert!(!oauth2_required(&root(
        "senf:\n  sbi:\n    oauth2:\n      require: false\n"
    )));
    assert!(!oauth2_required(&serde_yaml::Value::Null));
}

/// A missing config file is an empty root; a broken one fails start-up.
#[test]
fn config_root_tolerates_a_missing_file_and_refuses_a_broken_one() {
    let dir = std::env::temp_dir().join(format!("senfd-c3a-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(
        config_root(dir.join("absent.yaml").to_str().unwrap()).unwrap(),
        serde_yaml::Value::Null
    );
    let broken = dir.join("broken.yaml");
    std::fs::write(&broken, "senf: [unclosed\n").unwrap();
    let err = config_root(broken.to_str().unwrap()).unwrap_err();
    assert!(err.to_string().contains("does not parse"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// nextgsim#469 C4b2: the origin is used whenever it is given, required while
/// the tracking demo is active, and a malformed one fails start-up either way.
#[test]
fn the_tracking_origin_is_required_only_with_the_demo() {
    let none = serde_yaml::Value::Null;
    assert!(tracking_origin(&none, false).unwrap().is_none());
    let err = tracking_origin(&none, true).unwrap_err().to_string();
    assert!(
        err.contains("senf.tracking.origin is required while demo d442a-senf-tracking"),
        "{err}"
    );
    let given: serde_yaml::Value =
        serde_yaml::from_str("senf: {tracking: {origin: {lat: 37.5665, lon: 126.978}}}").unwrap();
    for demo in [false, true] {
        let o = tracking_origin(&given, demo).unwrap().expect("used");
        assert_eq!((o.lat_deg, o.lon_deg, o.height_m), (37.5665, 126.978, 0.0));
    }
    let bad: serde_yaml::Value =
        serde_yaml::from_str("senf: {tracking: {origin: {lat: 91, lon: 0}}}").unwrap();
    for demo in [false, true] {
        let err = tracking_origin(&bad, demo).unwrap_err().to_string();
        assert!(err.starts_with("senf.tracking.origin: lat 91"), "{err}");
    }
}

/// A senfd listener on a fresh loopback port, built by `main`'s own functions
/// (`base_listener_config`, then `apply_oauth2_enforcement` when `jwks` is
/// given, with that JWKS inline instead of the NRF's), serving `main`'s handler
/// over an Nsenf with the test AF authorisation and its SEN2, the clock at
/// 2026-12-18T12:00:00Z.
async fn listener(jwks: Option<serde_json::Value>) -> (SbiServer, SbiClient) {
    let (tcp, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let mut cfg = base_listener_config(addr);
    if let Some(jwks) = jwks {
        cfg = apply_oauth2_enforcement(cfg, "");
        cfg.oauth2_jwks = Some(jwks);
    }
    let server = SbiServer::on_listener(cfg, tcp);
    let nsenf = test_nsenf();
    let sen2 = test_sen2(&nsenf);
    server
        .start(move |r| senf_sbi_request_handler(nsenf.clone(), sen2.clone(), r))
        .await
        .expect("senfd listener starts");
    let client = SbiClient::new(SbiClientConfig::new("127.0.0.1", addr.port()));
    (server, client)
}

fn post(path: &str, len: usize, bearer: Option<&str>) -> SbiRequest {
    let req = SbiRequest::post(path).with_body("a".repeat(len), "application/json");
    match bearer {
        Some(t) => req.with_header("Authorization", format!("Bearer {t}")),
        None => req,
    }
}

async fn send(client: &SbiClient, path: &str, bearer: Option<&str>) -> u16 {
    client
        .send_request(post(path, 2, bearer))
        .await
        .expect("answered")
        .status
}

/// The SEN2 of `main`: its SenEs ACTIVE while an Nsenf sensing window is open
/// (selection searching: no object is tracked here).
fn test_sen2(nsenf: &Arc<nsenf::Nsenf>) -> Arc<sen2::Sen2> {
    let n = nsenf.clone();
    Arc::new(sen2::Sen2::new(
        Arc::new(|| subscription::tests::NOW_S * 1000),
        Arc::new(move |now_ms| n.sensing_wanted(now_ms)),
        None,
        Arc::new(tracking::Tracking::new(
            tracker::TrackerConfig::default(),
            Arc::new(|| subscription::tests::NOW_S * 1000),
        )),
    ))
}

fn test_nsenf() -> Arc<nsenf::Nsenf> {
    Arc::new(nsenf::Nsenf::new(
        authz::tests::authorizer(),
        Arc::new(|| subscription::tests::NOW_S * 1000),
        notify::Notifier::new(notify::tests::recording(204).0),
    ))
}

/// The SBI transport `main` uses delivers a Notify to the URI's host, port and
/// path, counts an AF that refuses the connection as a failure, and never
/// retries it.
#[tokio::test]
async fn the_sbi_transport_posts_the_notify_to_the_target_uri() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let (tcp, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let sink = SbiServer::on_listener(base_listener_config(addr), tcp);
    let got = Arc::new(std::sync::Mutex::new(Vec::new()));
    let g = got.clone();
    sink.start(move |r: SbiRequest| {
        let g = g.clone();
        async move {
            nextgcore_sbi::test_support::assert_callback(&r, Some("Nsenf_SensingService_Notify"));
            let body = r.http.content.clone().unwrap_or_default();
            g.lock().unwrap().push((r.header.uri.clone(), body));
            SbiResponse::with_status(204)
        }
    })
    .await
    .expect("the AF sink starts");

    let notifier = notify::Notifier::new(notify::sbi_transport());
    let body =
        serde_json::json!({"notificationCorrelationId": "s-p-1", "reportId": 0, "objects": []});
    notifier.enqueue(
        "s1",
        notify::Notification {
            notification_uri: format!("http://127.0.0.1:{}/af/cb/notify", addr.port()),
            body: body.clone(),
            what: "report",
        },
    );
    // A port nobody listens on: the closed side of a fresh listener.
    let closed = nextgcore_sbi::test_support::bound_listener().into_parts().1;
    notifier.enqueue(
        "s2",
        notify::Notification {
            notification_uri: format!("http://127.0.0.1:{}/n", closed.port()),
            body: body.clone(),
            what: "report",
        },
    );
    let metrics = || {
        let mut m = String::new();
        notifier.render_metrics(&mut m);
        m
    };
    notify::tests::until(5000, || {
        let m = metrics();
        m.contains("senf_notify_sent_total 1") && m.contains("senf_notify_failed_total 1")
    })
    .await;
    let got = got.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "posted once");
    assert_eq!(got[0].0, "/af/cb/notify");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&got[0].1).unwrap(),
        body
    );
}

/// The body cap: one byte over 64 KiB is refused 413 before any handler; a body
/// of exactly 64 KiB reaches the handler (400 here: it is not JSON).
#[tokio::test]
async fn a_body_over_64_kib_is_refused_413() {
    let (server, client) = listener(None).await;
    let over = client
        .send_request(post(
            "/nsenf-sensing/v1/subscriptions",
            MAX_REQUEST_BODY + 1,
            None,
        ))
        .await
        .expect("answered");
    assert_eq!(over.status, 413);
    // TS 29.500 Table 5.2.7.2-1: 413's cause is MAX_JSON_SIZE_EXCEEDED (#2481).
    let problem: serde_json::Value =
        serde_json::from_str(over.http.content.as_deref().unwrap_or("")).expect("ProblemDetails");
    assert_eq!(problem["cause"], "MAX_JSON_SIZE_EXCEEDED", "{problem}");
    let at = client
        .send_request(post(
            "/nsenf-sensing/v1/subscriptions",
            MAX_REQUEST_BODY,
            None,
        ))
        .await
        .expect("answered");
    assert_eq!(at.status, 400, "the cap is inclusive");
    server.stop().await.unwrap();
}

/// Under OAuth2 enforcement, before any handler runs (TS 29.500 §6.7.3):
/// - no token: 401;
/// - a token minted for another producer: 403;
/// - a SENF token whose scope is another service: 403 (`insufficient_scope`);
///   so an Nsenf token cannot drive SEN2, nor a SEN2 token Nsenf;
/// - a SENF token for the path's own service passes: 400 on Nsenf and SEN2
///   (the probe body is not JSON), 404 on an unknown path.
///
/// Probed on the future Nsenf and SEN2 paths and on an unknown one, since the
/// gate is in front of every route.
#[tokio::test]
async fn under_oauth2_no_token_is_401_and_a_wrong_audience_or_scope_403_on_every_path() {
    let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).expect("test key");
    let (server, client) = listener(Some(jwks_for(&sk, TEST_NRF_KID))).await;
    for (path, service, other, through) in [
        (
            "/nsenf-sensing/v1/subscriptions",
            "nsenf-sensing",
            "sen2",
            400,
        ),
        ("/sen2/v0/setup", "sen2", "nsenf-sensing", 400),
        ("/sen2/v0/reports", "sen2", "nsenf-sensing", 400),
        ("/no/such/path", "no", "nsenf-sensing", 404),
    ] {
        let token = |aud: &str, scope: &str| es256_access_token(&sk, TEST_NRF_KID, aud, scope);
        assert_eq!(send(&client, path, None).await, 401, "{path}: no token");
        let oversize = client
            .send_request(post(path, MAX_REQUEST_BODY + 1, None))
            .await
            .expect("answered");
        assert_eq!(oversize.status, 413, "{path}: the body cap comes first");
        let amf = token("AMF", service);
        assert_eq!(
            send(&client, path, Some(&amf)).await,
            403,
            "{path}: aud AMF"
        );
        let wrong_scope = token("SENF", other);
        assert_eq!(
            send(&client, path, Some(&wrong_scope)).await,
            403,
            "{path}: scope {other}"
        );
        let right = token("SENF", service);
        assert_eq!(
            send(&client, path, Some(&right)).await,
            through,
            "{path}: through the gate"
        );
    }
    server.stop().await.unwrap();
}

/// The handler routes Nsenf and SEN2, and answers 404 for every other path.
/// The two meet in the directive: a SenE set up before any subscription is
/// IDLE, the AF's subscription (its sensing window open now) activates it at
/// its next report, and the unsubscription deactivates it.
#[tokio::test]
async fn the_handler_routes_nsenf_and_sen2_and_answers_404_elsewhere() {
    let n = test_nsenf();
    let s = test_sen2(&n);
    let fixture = |name: &str| -> serde_json::Value {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/sen2-v0")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    };
    let call = |path: &str, body: serde_json::Value| {
        senf_sbi_request_handler(
            n.clone(),
            s.clone(),
            SbiRequest::post(path).with_body(body.to_string(), "application/json"),
        )
    };
    let json = |r: SbiResponse| -> serde_json::Value {
        assert_eq!(r.status, 200, "{:?}", r.http.content);
        serde_json::from_str(r.http.content.as_deref().unwrap()).unwrap()
    };
    let setup = json(call(sen2::SETUP, fixture("setup-request.json")).await);
    assert_eq!(setup, fixture("setup-response-idle.json"));

    let created = call(nsenf::COLLECTION, subscription::tests::s_p()).await;
    assert_eq!(created.status, 201);
    let report = json(call(sen2::REPORTS, fixture("report-poll.json")).await);
    assert_eq!(report, fixture("directive-activate.json"));

    let loc = created.http.get_header("Location").unwrap().clone();
    let deleted = senf_sbi_request_handler(n.clone(), s.clone(), SbiRequest::delete(&loc)).await;
    assert_eq!(deleted.status, 204);
    let report = json(call(sen2::REPORTS, fixture("report.json")).await);
    assert_eq!(report, fixture("directive-deactivate.json"));

    for path in [
        "/sen2/v1/setup",
        "/sen2/v0",
        "/sen2/v0/setup/x",
        "/nsenf-sensing/v2/subscriptions",
        "/",
    ] {
        let r = senf_sbi_request_handler(n.clone(), s.clone(), SbiRequest::post(path)).await;
        assert_eq!(r.status, 404, "{path}");
    }
}

/// nextgsim#469 C5a2: the assistance route is the demo's. With demo d442a not
/// #3100: senfd selects by the requested areas; nextgsim#469 C5b2a: the d442a
/// demo by the tracked objects, and its `static-selection` mode not at all.
#[test]
fn selection_is_by_coverage_and_the_demos_choose_theirs_469_3100() {
    use selection::Mode;
    assert_eq!(
        selection_mode(),
        Mode::Coverage,
        "no demo is active in tests"
    );
    assert_eq!(selection_mode_for(None), Mode::Coverage);
    let modes = [
        "honest",
        "per-sene",
        "static-selection",
        "hold",
        "one-of-one",
    ];
    #[cfg(feature = "demo-d442a-senf-tracking")]
    assert_eq!(sensing_demo::MODES, modes);
    for mode in &modes {
        let want = if *mode == "static-selection" {
            Mode::Static
        } else {
            Mode::Dynamic
        };
        assert_eq!(selection_mode_for(Some(mode)), want, "{mode}");
    }
}

/// active, as here in every build (no test installs a demo), its path gets
/// senfd's generic 404, not the subscription's; with the route on, the router
/// hands it to Nsenf.
#[tokio::test]
async fn the_assistance_route_is_served_only_while_the_demo_is_active_469() {
    assert!(!assistance_route_enabled(), "no demo is active in tests");
    let truth = serde_json::json!({"truth": [
        {"tMs": subscription::tests::NOW_S * 1000, "positionEnuM": {"e": 35, "n": -30, "u": 40}}
    ]});
    let off = test_nsenf();
    let on = Arc::new(
        nsenf::Nsenf::new(
            authz::tests::authorizer(),
            Arc::new(|| subscription::tests::NOW_S * 1000),
            notify::Notifier::new(notify::tests::recording(204).0),
        )
        .with_assistance(true),
    );
    for (n, status, cause) in [(off, 404, "RESOURCE_NOT_FOUND"), (on, 204, "")] {
        let s = test_sen2(&n);
        let post = |path: &str, body: &serde_json::Value| {
            SbiRequest::post(path).with_body(body.to_string(), "application/json")
        };
        let created = senf_sbi_request_handler(
            n.clone(),
            s.clone(),
            post(nsenf::COLLECTION, &subscription::tests::s_p()),
        )
        .await;
        assert_eq!(created.status, 201);
        let loc = created.http.get_header("Location").unwrap().clone();
        let r = senf_sbi_request_handler(
            n.clone(),
            s.clone(),
            post(&format!("{loc}/assistance"), &truth),
        )
        .await;
        assert_eq!(r.status, status, "{:?}", r.http.content);
        if status == 404 {
            let p: serde_json::Value =
                serde_json::from_str(r.http.content.as_deref().unwrap()).unwrap();
            assert_eq!(p["cause"], cause);
        }
    }
}

/// End to end under OAuth2: the token subject the server verified owns the
/// subscription. Another AF instance's valid token cannot delete it; the
/// creator's can. A token-bound AF (`af-detect-only`) is refused under any
/// other subject.
#[tokio::test]
async fn under_oauth2_the_verified_token_subject_owns_the_subscription() {
    let sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).expect("test key");
    let (server, client) = listener(Some(jwks_for(&sk, TEST_NRF_KID))).await;
    let token = |sub: &str| es256_access_token_for(&sk, TEST_NRF_KID, "SENF", "nsenf-sensing", sub);
    let bearer = |r: SbiRequest, t: &str| r.with_header("Authorization", format!("Bearer {t}"));
    let body = subscription::tests::s_p().to_string();
    let created = client
        .send_request(bearer(
            SbiRequest::post(nsenf::COLLECTION).with_body(body, "application/json"),
            &token("af-instance-a"),
        ))
        .await
        .expect("answered");
    assert_eq!(created.status, 201, "{:?}", created.http.content);
    let loc = created
        .http
        .get_header("Location")
        .expect("Location")
        .clone();
    let by_b = client
        .send_request(bearer(SbiRequest::delete(&loc), &token("af-instance-b")))
        .await
        .expect("answered");
    assert_eq!(by_b.status, 403);
    assert!(by_b
        .http
        .content
        .as_deref()
        .unwrap_or("")
        .contains("NOT_SUBSCRIPTION_OWNER"));
    let by_a = client
        .send_request(bearer(SbiRequest::delete(&loc), &token("af-instance-a")))
        .await
        .expect("answered");
    assert_eq!(by_a.status, 204);

    let mut bound = subscription::tests::s_p();
    bound["afId"] = serde_json::json!("af-detect-only");
    bound["sensingType"] = serde_json::json!("OBJECT_DETECTION");
    bound["notificationTargetAddress"] = serde_json::json!("https://af.local/n");
    let post_bound = |t: String| {
        bearer(
            SbiRequest::post(nsenf::COLLECTION).with_body(bound.to_string(), "application/json"),
            &t,
        )
    };
    let refused = client
        .send_request(post_bound(token("af-instance-a")))
        .await
        .expect("answered");
    assert_eq!(refused.status, 403);
    assert!(refused
        .http
        .content
        .as_deref()
        .unwrap_or("")
        .contains("AF_NOT_ALLOWED"));
    let admitted = client
        .send_request(post_bound(token("5a1c0de0-0000-4000-8000-000000000001")))
        .await
        .expect("answered");
    assert_eq!(admitted.status, 201);
    server.stop().await.unwrap();
}

/// nextgsim#469 C7: docker/rust, where the D442A compose override and its
/// configs live.
fn d442a_compose_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docker/rust")
}

fn read_d442a(rel: &str) -> String {
    let path = d442a_compose_dir().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The one line the compose entrypoint rewrites for D442A_SENF_MODE.
const D442A_MODE_LINE: &str = "\n    mode: honest\n";

/// configs/demo-d442a/senf.yaml as the senf entrypoint renders it: the
/// compose stacks' renderer, configs/demo-d442a/senf-config.sh, run under `sh`
/// with D442A_SENF_MODE and D442S_SENF_MODE set as given (`None`: unset).
fn render_senf_yaml(d442a: Option<&str>, d442s: Option<&str>) -> String {
    let dir = d442a_compose_dir().join("configs/demo-d442a");
    let mut sh = std::process::Command::new("sh");
    sh.arg(dir.join("senf-config.sh"))
        .arg(dir.join("senf.yaml"))
        .env_remove("D442A_SENF_MODE")
        .env_remove("D442S_SENF_MODE");
    if let Some(m) = d442a {
        sh.env("D442A_SENF_MODE", m);
    }
    if let Some(m) = d442s {
        sh.env("D442S_SENF_MODE", m);
    }
    let out = sh.output().expect("sh runs senf-config.sh");
    assert!(
        out.status.success(),
        "senf-config.sh (D442A {d442a:?}, D442S {d442s:?}): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("UTF-8")
}

/// configs/demo-d442a/senf.yaml as the d442a stack's senf entrypoint writes it
/// for `mode` (D442S_SENF_MODE unset).
fn d442a_senf_yaml(mode: &str) -> String {
    render_senf_yaml(Some(mode), None)
}

/// C7's entrypoint before the renderer (nextgsim#451 N3), as it wrote the
/// config: sed `s/^    mode: honest$/    mode: <mode>/`, or for `off` sed
/// `/^demo:/,$d` (the file up to its `demo:` line). The renderer must keep it
/// byte for byte.
fn c7_sed_senf_yaml(mode: &str) -> String {
    let shipped = read_d442a("configs/demo-d442a/senf.yaml");
    assert_eq!(
        shipped.matches(D442A_MODE_LINE).count(),
        1,
        "senf.yaml: the entrypoint's sed needs exactly one `    mode: honest` line"
    );
    if mode == "off" {
        let (head, _) = shipped
            .split_once("\ndemo:")
            .expect("senf.yaml has a demo: block");
        return format!("{head}\n");
    }
    shipped.replace(D442A_MODE_LINE, &format!("\n    mode: {mode}\n"))
}

/// nextgsim#469 C7: the config docker-compose.demo-d442a.yml gives senfd
/// passes the start-up parsers it meets: the AF authorisation admits the
/// compose file's AF and only its Notify sink, the SEN2 allow-list names the
/// two gNBs, the SEN2 capture goes to the senf state volume, the tracking
/// origin is the story's (C4b), and with the demo `off` (the block cut) the
/// demo check passes with nothing active. The compose file and the config agree on the AF's id and
/// sink, and neither, nor any file beside the config, holds a private key.
///
/// REVERT-VERIFIED: each fails it: `notification_hosts` af:8091; a typo'd
/// seneId in `sene_ids`; a typo'd `--af-id` in the compose file; a file with a
/// `PRIVATE KEY` line planted in configs/demo-d442a; the `senf:` block moved
/// below `demo:` (the `off` cut then drops the AF); `capture_path` moved to
/// /var/log/nextgcore/sen2.jsonl; the origin's lat and lon swapped.
#[test]
fn the_d442a_compose_config_admits_its_af_and_senes() {
    let off: serde_yaml::Value =
        serde_yaml::from_str(&d442a_senf_yaml("off")).expect("off config parses");
    let active = nextgcore_demo::DemoConfig::from_root(&off)
        .and_then(|c| c.validate(&demos::registry()))
        .expect("off: the demo check passes");
    assert!(active.is_empty(), "off: no demo active");
    for (what, root) in [
        (
            "shipped",
            serde_yaml::from_str(&read_d442a("configs/demo-d442a/senf.yaml")).expect("parses"),
        ),
        ("off", off),
    ] {
        let authz = authz::Authorizer::from_root(&root).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(authz.entries.len(), 1, "{what}: one AF");
        let af = &authz.entries[0];
        assert_eq!(af.af_id, "d442a-af", "{what}");
        assert_eq!(
            af.notification_hosts,
            vec![("af".to_string(), Some(8090))],
            "{what}"
        );
        assert_eq!(
            af.allowed_sensing_types,
            vec![subscription::SensingType::ObjectTracking],
            "{what}"
        );
        assert!(
            af.token_subjects.is_empty(),
            "{what}: no OAuth2 in the stack"
        );
        let senes = sen2::allow_list_from_root(&root)
            .unwrap_or_else(|e| panic!("{what}: {e}"))
            .expect("an allow-list");
        let want: std::collections::HashSet<String> =
            ["west", "east"].map(String::from).into_iter().collect();
        assert_eq!(senes, want, "{what}");
        assert_eq!(
            sen2::capture_path_from_root(&root).unwrap_or_else(|e| panic!("{what}: {e}")),
            Some(std::path::PathBuf::from("/var/lib/nextgcore/sen2.jsonl")),
            "{what}: the SEN2 capture on the senf state volume"
        );
        let o = tracking_origin(&root, true)
            .unwrap_or_else(|e| panic!("{what}: {e}"))
            .expect("the origin");
        assert_eq!(
            (o.lat_deg, o.lon_deg, o.height_m),
            (37.5665, 126.978, 0.0),
            "{what}: the story's origin"
        );
    }

    let compose = read_d442a("docker-compose.demo-d442a.yml");
    for needle in [
        r#""--af-id", "d442a-af""#,
        r#""--notify-bind", "0.0.0.0:8090", "--notify-base", "http://af:8090""#,
        r#"--sbi-port 7820"#,
        r#""--senf", "http://senf:7820""#,
        r#"sh /usr/local/lib/nextgcore-demo/senf-config.sh /etc/d442a/senf.yaml > /tmp/senf.yaml"#,
        r#"- ./configs/demo-d442a/senf-config.sh:/usr/local/lib/nextgcore-demo/senf-config.sh:ro"#,
    ] {
        assert!(compose.contains(needle), "the compose file lost {needle}");
    }
    let mut files = vec![("docker-compose.demo-d442a.yml".to_string(), compose)];
    for entry in std::fs::read_dir(d442a_compose_dir().join("configs/demo-d442a")).expect("dir") {
        let path = entry.expect("entry").path();
        let text = std::fs::read(&path).expect("readable");
        files.push((
            path.display().to_string(),
            String::from_utf8_lossy(&text).into_owned(),
        ));
    }
    for (name, text) in &files {
        assert!(!text.contains("PRIVATE KEY"), "{name} holds a private key");
    }
}

/// nextgsim#469 C7: every D442A_SENF_MODE the compose entrypoint can write into
/// senf.yaml passes senfd's demo check with that mode active, and an unknown one
/// fails start-up (restart "no" keeps senf down: the plan's `invalid` arm).
///
/// REVERT-VERIFIED: each fails it: the shipped mode line changed to
/// `    mode: hold` (the entrypoint's sed would match nothing), and the demo
/// block's top-level `enabled: false` (no mode would be active).
#[cfg(feature = "demo-d442a-senf-tracking")]
#[test]
fn the_d442a_compose_config_starts_senfd_in_every_mode() {
    let check = |yaml: &str| {
        let root: serde_yaml::Value = serde_yaml::from_str(yaml).expect("parses");
        nextgcore_demo::DemoConfig::from_root(&root).and_then(|c| c.validate(&demos::registry()))
    };
    for mode in sensing_demo::MODES {
        let yaml = d442a_senf_yaml(mode);
        let active = check(&yaml).unwrap_or_else(|e| panic!("{mode}: {e}"));
        assert_eq!(active.mode(sensing_demo::DEMO_KEY), Some(*mode));
        // C4b2: the demo on needs the origin.
        let root: serde_yaml::Value = serde_yaml::from_str(&yaml).expect("parses");
        assert!(
            tracking_origin(&root, true)
                .unwrap_or_else(|e| panic!("{mode}: {e}"))
                .is_some(),
            "{mode}: the origin"
        );
    }
    assert!(check(&d442a_senf_yaml("bogus")).is_err(), "an unknown mode");
}

/// nextgsim#451 N3: senf-config.sh, which replaced C7's inline sed, writes
/// what that sed wrote, byte for byte, for every d442a mode (and a bogus one)
/// with D442S_SENF_MODE unset or `off`, and for D442A_SENF_MODE unset (the
/// compose default, honest).
#[test]
fn senf_config_sh_writes_c7s_config_byte_for_byte() {
    for mode in [
        "honest",
        "per-sene",
        "static-selection",
        "hold",
        "one-of-one",
        "off",
        "bogus",
    ] {
        let c7 = c7_sed_senf_yaml(mode);
        assert_eq!(render_senf_yaml(Some(mode), None), c7, "{mode}");
        assert_eq!(
            render_senf_yaml(Some(mode), Some("off")),
            c7,
            "{mode}, d442s off"
        );
    }
    assert_eq!(
        render_senf_yaml(None, None),
        c7_sed_senf_yaml("honest"),
        "D442A_SENF_MODE unset"
    );
}

/// nextgsim#451 N3: docker-compose.demo-d442s.yml's senf config, rendered for
/// each D442S_SENF_MODE, as senfd's demo check reads it: `hints` and
/// `no-hints` on with d442a honest and the origin; `off` and `off-disabled`
/// d442a alone; `off-kill` nothing; a bogus mode refused (UnknownMode); d442s
/// with D442A_SENF_MODE=off refused (MissingDependency).
#[cfg(feature = "demo-d442s-sense-to-connect")]
#[test]
fn the_d442s_compose_config_sets_each_d442s_mode() {
    use crate::sense_to_connect::{DEMO_KEY, MODES};
    use nextgcore_demo::DemoConfigError;
    let check = |d442a: Option<&str>, d442s: &str| {
        let yaml = render_senf_yaml(d442a, Some(d442s));
        let root: serde_yaml::Value =
            serde_yaml::from_str(&yaml).unwrap_or_else(|e| panic!("{d442s}: {e}\n{yaml}"));
        let checked = nextgcore_demo::DemoConfig::from_root(&root)
            .and_then(|c| c.validate(&demos::registry()));
        (root, checked)
    };
    for mode in MODES {
        let (root, active) = check(None, mode);
        let active = active.unwrap_or_else(|e| panic!("{mode}: {e}"));
        assert_eq!(active.mode(DEMO_KEY), Some(*mode));
        assert_eq!(
            active.mode(sensing_demo::DEMO_KEY),
            Some("honest"),
            "{mode}"
        );
        assert!(
            tracking_origin(&root, true)
                .unwrap_or_else(|e| panic!("{mode}: {e}"))
                .is_some(),
            "{mode}: the origin"
        );
    }
    for off in ["off", "off-disabled"] {
        let active = check(None, off).1.unwrap_or_else(|e| panic!("{off}: {e}"));
        assert_eq!(active.mode(DEMO_KEY), None, "{off}");
        assert_eq!(active.mode(sensing_demo::DEMO_KEY), Some("honest"), "{off}");
    }
    let active = check(None, "off-kill").1.expect("off-kill");
    assert!(active.is_empty(), "off-kill: every demo off");
    let active = check(Some("off"), "off-kill")
        .1
        .expect("d442a off, off-kill");
    assert!(active.is_empty(), "d442a off, off-kill");
    assert!(
        matches!(
            check(None, "bogus").1,
            Err(DemoConfigError::UnknownMode { .. })
        ),
        "bogus"
    );
    for mode in MODES {
        assert!(
            matches!(
                check(Some("off"), mode).1,
                Err(DemoConfigError::MissingDependency { .. })
            ),
            "d442a off, d442s {mode}"
        );
    }
}

/// nextgsim#451 N3: docker-compose.demo-d442s.yml overrides d442a's, sets
/// neither senf's nor the AF's command (both stay C7's, never copied), and its
/// AF entrypoint runs C7's command, with `--truth-offset-m <m>` after it only
/// when D442S_AF_TRUTH_OFFSET_M is set and not empty. The entrypoint runs
/// under `sh` as the container gets it (compose's `$$` is a literal `$`), with
/// a stub that prints its arguments, one a line, in place of the probe.
#[test]
fn the_d442s_compose_file_keeps_c7s_commands_and_adds_the_offset() {
    let root: serde_yaml::Value =
        serde_yaml::from_str(&read_d442a("docker-compose.demo-d442s.yml")).expect("parses");
    assert_eq!(
        root["x-nextg-overlay-of"].as_str(),
        Some("docker-compose.demo-d442a.yml")
    );
    for name in ["senf", "af"] {
        assert!(
            root["services"][name].get("command").is_none(),
            "{name}: the command is C7's"
        );
    }
    let entry: Vec<String> = root["services"]["af"]["entrypoint"]
        .as_sequence()
        .expect("the af entrypoint, a list")
        .iter()
        .map(|v| v.as_str().expect("a string").replace("$$", "$"))
        .collect();
    assert_eq!(entry[..2], ["/bin/sh", "-c"]);
    let script = entry[2].replace("/usr/local/bin/nf-binary", "printf '%s\\n'");
    assert_ne!(script, entry[2], "the entrypoint execs nf-binary");
    let c7_root: serde_yaml::Value =
        serde_yaml::from_str(&read_d442a("docker-compose.demo-d442a.yml")).expect("parses");
    let c7: Vec<String> = c7_root["services"]["af"]["command"]
        .as_sequence()
        .expect("C7's af command, a list")
        .iter()
        .map(|v| v.as_str().expect("a string").to_string())
        .collect();
    assert!(c7.iter().any(|a| a == "--truth"), "C7 passes --truth");
    let run = |offset: Option<&str>| -> Vec<String> {
        let mut sh = std::process::Command::new("sh");
        sh.arg("-c")
            .arg(&script)
            .args(&entry[3..])
            .args(&c7)
            .env_remove("D442S_AF_TRUTH_OFFSET_M");
        if let Some(m) = offset {
            sh.env("D442S_AF_TRUTH_OFFSET_M", m);
        }
        let out = sh.output().expect("sh runs");
        assert!(out.status.success(), "{offset:?}");
        String::from_utf8(out.stdout)
            .expect("UTF-8")
            .lines()
            .map(str::to_string)
            .collect()
    };
    assert_eq!(run(None), c7, "unset");
    assert_eq!(run(Some("")), c7, "empty");
    for m in ["15", "-2.5"] {
        let mut want = c7.clone();
        want.extend(["--truth-offset-m".to_string(), m.to_string()]);
        assert_eq!(run(Some(m)), want, "{m}");
    }
}

/// nextgcore#2499 / C4b2: the tracking origin configs/demo-d442a/senf.yaml
/// gives senfd, as senfd reads it.
fn d442a_origin() -> geo::GeoOrigin {
    let root: serde_yaml::Value =
        serde_yaml::from_str(&read_d442a("configs/demo-d442a/senf.yaml")).expect("parses");
    tracking_origin(&root, true)
        .expect("the origin parses")
        .expect("the origin is set")
}

/// A local ENU point (metres, x east, y north, on the origin's height) as
/// (lon, lat), by senfd's own conversion about the compose config's origin.
fn d442a_enu_to_lon_lat(x: f64, y: f64) -> (f64, f64) {
    let g = d442a_origin().to_geodetic([x, y, 0.0]);
    (g.lon_deg, g.lat_deg)
}

/// The ENU rectangle `x0..x1` by `y0..y1` (metres) the area file `name` must be
/// about the compose config's origin: its four vertices, counter-clockwise from
/// (x0, y0), each within 5 mm of the corner in senfd's own ENU (`polygon_enu`,
/// the frame senfd tests membership in).
fn d442a_area_is_rectangle(
    name: &str,
    (x0, x1): (f64, f64),
    (y0, y1): (f64, f64),
) -> area::Polygon {
    let v: serde_json::Value =
        serde_json::from_str(&read_d442a(&format!("configs/demo-d442a/{name}")))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    let got: Vec<(f64, f64)> = v["pointList"]
        .as_array()
        .unwrap_or_else(|| panic!("{name}: no pointList"))
        .iter()
        .map(|p| (p["lon"].as_f64().unwrap(), p["lat"].as_f64().unwrap()))
        .collect();
    assert_eq!(got.len(), 4, "{name}: four vertices");
    let poly = area::Polygon::from_geographic_area(&v).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let enu = geo::polygon_enu(&d442a_origin(), &poly);
    let want = [[x0, y0], [x1, y0], [x1, y1], [x0, y1]];
    for (i, (g, w)) in enu.iter().zip(&want).enumerate() {
        assert!(
            (g[0] - w[0]).abs() < 0.005 && (g[1] - w[1]).abs() < 0.005,
            "{name} vertex {i}: ENU {g:?}, want {w:?}"
        );
    }
    poly
}

/// nextgsim#469 C7: the AF's two areas are the story's rectangles about the
/// origin the compose config gives senfd (senf.tracking.origin, C4b), in
/// senfd's own ENU: no-fly-area.json the plan's no-fly zone (x 25..45, y -15..15) and
/// target-area.json x -40..160, y -60..60. Both pass senfd's GAD parser, the
/// no-fly zone lies in the target area (else the S-E subscription is refused),
/// and the story's points fall where the plan puts them: the route's start
/// (15, 0) and end (105, 0) outside the no-fly zone, (35, 0) inside it, and
/// both gNBs, (0, 22) and (120, -22), in the target area.
///
/// REVERT-VERIFIED: each fails it: no-fly x 25..46 (one vertex moved 1 m east);
/// the target area's lon and lat swapped in one vertex; senf.yaml's origin
/// moved to 37.5666 N; target-area.json reduced to three vertices.
#[test]
fn the_d442a_compose_areas_are_the_story_polygons() {
    let no_fly = d442a_area_is_rectangle("no-fly-area.json", (25.0, 45.0), (-15.0, 15.0));
    let target = d442a_area_is_rectangle("target-area.json", (-40.0, 160.0), (-60.0, 60.0));
    assert!(
        no_fly.within(&target),
        "the no-fly zone is in the target area"
    );
    for (x, y, in_no_fly) in [(15.0, 0.0, false), (35.0, 0.0, true), (105.0, 0.0, false)] {
        let p = d442a_enu_to_lon_lat(x, y);
        assert_eq!(
            no_fly.contains_point(p),
            in_no_fly,
            "route point ({x}, {y})"
        );
        assert!(
            target.contains_point(p),
            "route point ({x}, {y}) in the target area"
        );
    }
    for (x, y) in [(0.0, 22.0), (120.0, -22.0)] {
        assert!(
            target.contains_point(d442a_enu_to_lon_lat(x, y)),
            "gNB at ({x}, {y})"
        );
    }
}

/// #2519: the start-up line begins with the text demo d442a's senf-restart
/// arm matches, and it is true: a new pipeline holds no track.
#[test]
fn senfd_says_it_starts_with_no_track_state_2519() {
    assert_eq!(
        started_line(tracking::TrackingMode::Honest, true),
        "SENF started with no track state mode=Honest origin=set"
    );
    assert_eq!(
        started_line(tracking::TrackingMode::PerSene, false),
        "SENF started with no track state mode=PerSene origin=none"
    );
    let t = tracking::Tracking::with_mode(
        tracker::TrackerConfig::default(),
        tracking::TrackingMode::Honest,
        nsenf::system_clock(),
    );
    assert!(t.objects(u64::MAX).is_empty());
}
