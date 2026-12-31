//! #1458: the real pcfd binary gets its UDR policy-data subscription even when the
//! UDR registers after the PCF looks, and keeps it: re-created when the UDR loses it
//! or is replaced, and renewed before a confirmed expiry (TS 29.519 §5.2.10,
//! §5.2.11, §5.4.2.10).
//!
//! The NRF and the UDR are in-process stubs on loopback listeners. The NRF answers
//! the PCF's registration, heartbeat and UDR discovery, listing whichever UDRs the
//! test has "registered"; each UDR stub serves `policy-data/subs-to-notify` as udrd
//! does (POST, GET, PUT, DELETE on the individual resource).
//!
//! REVERT-VERIFIED:
//! - with `app::run` making one `policy_data_sub::subscribe_once()` call instead of
//!   spawning the maintainer, every test but `a_sigterm_deletes_the_subscription`
//!   fails (the late, lost, replaced and expiry cases are the point; the no-UDR
//!   SIGTERM test fails only because one attempt never reaches three discoveries);
//! - with `renew` never taken (always the audit), the expiry test fails;
//! - with the stop check removed from `wait_or_stop`,
//!   `a_sigterm_while_no_udr_is_registered_exits_promptly` fails.
//! - review round 1: without the DELETE on a switch, the replacement test fails;
//!   comparing against the first listed UDR instead of any, the reordered-result
//!   test fails; with a 30 s discovery bound, the hung-NRF test fails; with a 204
//!   renewal read as "unlimited", the 204 test fails; without the stop check between
//!   discovery and POST, the SIGTERM-during-discovery test fails.
//! - #1497: with no wait for the listener at all (the spawn as it was), a lost
//!   bind failed after 30 s with "the subscription within 30s". The spawn is now
//!   the shared `nextgcore_sbi::test_support::NfSpawn` (#1521), whose lost-bind
//!   tests, moved from here, are in `tests/nf_spawn.rs`.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::{NfProcess, NfSpawn};
use nextgcore_sbi::SbiServer;

/// Serve `handler` on a loopback listener. The handler answers a response and how
/// long to hold it before sending (zero for most).
fn serve(
    handler: impl Fn(SbiRequest) -> (Duration, SbiResponse) + Send + Sync + 'static,
) -> impl std::future::Future<Output = (SbiServer, SocketAddr)> {
    let handler = Arc::new(handler);
    async move {
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(nextgcore_sbi::SbiServerConfig::new(addr), listener);
        server
            .start(move |req: SbiRequest| {
                let handler = handler.clone();
                async move {
                    let (hold, resp) = handler(req);
                    if !hold.is_zero() {
                        tokio::time::sleep(hold).await;
                    }
                    resp
                }
            })
            .await
            .expect("stub server");
        (server, addr)
    }
}

/// What a stub UDR has seen, and how it answers.
#[derive(Default)]
struct UdrState {
    posts: usize,
    puts: Vec<Instant>,
    gets: usize,
    deletes: usize,
    held: HashSet<String>,
    next_id: u32,
    /// Confirm this many seconds of lifetime on every POST and PUT.
    expiry_secs: Option<u64>,
    /// Answer a renewal PUT 204 with no body, so it confirms no expiry.
    put_204: bool,
    /// Refuse every renewal PUT with a 500 (#3529).
    put_fail: bool,
    /// The latest expiry confirmed (epoch seconds), and when it was confirmed.
    confirmed: Option<(u64, Instant)>,
    /// The `notificationUri` of every POST and PUT, in order (#1518).
    notify_uris: Vec<(&'static str, String)>,
    /// Hold every POST's answer this long (#1518: a notification sent before the
    /// UDR answers the subscribe).
    post_hold: Duration,
    /// Refuse every POST with a 500 (#1518).
    post_fail: bool,
    /// The `AmPolicyData` of every UE, and how often it was read (#4002).
    am_data: Option<serde_json::Value>,
    am_reads: usize,
}

struct Udr {
    state: Arc<Mutex<UdrState>>,
    port: u16,
    server: SbiServer,
}

impl Udr {
    async fn start(expiry_secs: Option<u64>) -> Udr {
        let state = Arc::new(Mutex::new(UdrState {
            expiry_secs,
            ..Default::default()
        }));
        let s = state.clone();
        let (server, addr) = serve(move |req| {
            let hold = if req.header.method == "POST" {
                s.lock().unwrap().post_hold
            } else {
                Duration::ZERO
            };
            (hold, udr_answer(&s, &req))
        })
        .await;
        Udr {
            state,
            port: addr.port(),
            server,
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut UdrState) -> T) -> T {
        f(&mut self.state.lock().unwrap())
    }
}

fn udr_answer(state: &Mutex<UdrState>, req: &SbiRequest) -> SbiResponse {
    const BASE: &str = "/nudr-dr/v2/policy-data/subs-to-notify";
    let path = req.header.uri.split('?').next().unwrap_or("").to_string();
    let mut st = state.lock().unwrap();
    let body = |st: &mut UdrState| {
        let mut b: serde_json::Value = req
            .http
            .content
            .as_deref()
            .and_then(|c| serde_json::from_str(c).ok())
            .unwrap_or_default();
        if let Some(secs) = st.expiry_secs {
            let at = nextgcore_sbi::datetime::now_epoch_secs() + secs;
            b["expiry"] = nextgcore_sbi::datetime::epoch_to_rfc3339(at).into();
            st.confirmed = Some((at, Instant::now()));
        }
        b.to_string()
    };
    let notify_uri = req
        .http
        .content
        .as_deref()
        .and_then(|c| serde_json::from_str::<serde_json::Value>(c).ok())
        .and_then(|b| b.get("notificationUri")?.as_str().map(str::to_string));
    match (req.header.method.as_str(), notify_uri) {
        ("POST", Some(uri)) => st.notify_uris.push(("POST", uri)),
        ("PUT", Some(uri)) => st.notify_uris.push(("PUT", uri)),
        _ => {}
    }
    match (req.header.method.as_str(), path.as_str()) {
        ("GET", p) if p.ends_with("/am-data") && st.am_data.is_some() => {
            st.am_reads += 1;
            let body = st.am_data.as_ref().map(ToString::to_string);
            SbiResponse::with_status(200).with_body(body.unwrap_or_default(), "application/json")
        }
        ("POST", BASE) if st.post_fail => {
            st.posts += 1;
            SbiResponse::with_status(500)
        }
        ("POST", BASE) => {
            st.posts += 1;
            st.next_id += 1;
            let id = st.next_id.to_string();
            st.held.insert(id.clone());
            let b = body(&mut st);
            SbiResponse::with_status(201)
                .with_header("Location", format!("{BASE}/{id}"))
                .with_body(b, "application/json")
        }
        (method, p) if p.starts_with(&format!("{BASE}/")) => {
            let id = p[BASE.len() + 1..].to_string();
            let held = st.held.contains(&id);
            match method {
                "GET" => {
                    st.gets += 1;
                    SbiResponse::with_status(if held { 200 } else { 404 })
                }
                "PUT" => {
                    st.puts.push(Instant::now());
                    if st.put_fail {
                        SbiResponse::with_status(500)
                    } else if held && st.put_204 {
                        SbiResponse::with_status(204)
                    } else if held {
                        let b = body(&mut st);
                        SbiResponse::with_status(200).with_body(b, "application/json")
                    } else {
                        SbiResponse::with_status(404)
                    }
                }
                "DELETE" => {
                    st.deletes += 1;
                    st.held.remove(&id);
                    SbiResponse::with_status(if held { 204 } else { 404 })
                }
                _ => SbiResponse::with_status(405),
            }
        }
        _ => SbiResponse::with_status(404),
    }
}

/// A stub NRF: accepts the PCF's registration and heartbeat, and lists the UDRs in
/// `udrs` (ports on 127.0.0.1) for discovery.
struct Nrf {
    udrs: Arc<Mutex<Vec<u16>>>,
    udr_discoveries: Arc<Mutex<usize>>,
    /// Rotate the UDR list by one on every discovery: TS 29.510 gives a
    /// SearchResult no order, and nrfd's comes from a HashMap.
    rotate: Arc<Mutex<bool>>,
    /// Hold every UDR discovery answer this long.
    discovery_hold: Arc<Mutex<Duration>>,
    /// The `udrInfo` of the UDR at a port (#3529).
    infos: Arc<Mutex<HashMap<u16, serde_json::Value>>>,
    port: u16,
    _server: SbiServer,
}

impl Nrf {
    async fn start() -> Nrf {
        let udrs: Arc<Mutex<Vec<u16>>> = Arc::default();
        let udr_discoveries: Arc<Mutex<usize>> = Arc::default();
        let rotate: Arc<Mutex<bool>> = Arc::default();
        let discovery_hold: Arc<Mutex<Duration>> = Arc::default();
        let infos: Arc<Mutex<HashMap<u16, serde_json::Value>>> = Arc::default();
        let of_udrs = infos.clone();
        let (u, d, r, h) = (
            udrs.clone(),
            udr_discoveries.clone(),
            rotate.clone(),
            discovery_hold.clone(),
        );
        let (server, addr) = serve(move |req| {
            let uri = req.header.uri.clone();
            let resp = match req.header.method.as_str() {
                "PUT" if uri.starts_with("/nnrf-nfm/v1/nf-instances/") => {
                    SbiResponse::with_status(201).with_body(
                        req.http.content.clone().unwrap_or_else(|| "{}".into()),
                        "application/json",
                    )
                }
                "PATCH" | "DELETE" => SbiResponse::with_status(204),
                "GET" if uri.starts_with("/nnrf-disc/") => {
                    // The query may arrive in the URI or parsed into `params`.
                    let wants_udr = uri.contains("target-nf-type=UDR")
                        || req.http.params.get("target-nf-type").map(String::as_str) == Some("UDR");
                    if !wants_udr {
                        return (
                            Duration::ZERO,
                            SbiResponse::with_status(200)
                                .with_body(r#"{"nfInstances":[]}"#, "application/json"),
                        );
                    }
                    let n = {
                        let mut d = d.lock().unwrap();
                        *d += 1;
                        *d
                    };
                    let mut list = u.lock().unwrap().clone();
                    if *r.lock().unwrap() && !list.is_empty() {
                        let k = n % list.len();
                        list.rotate_left(k);
                    }
                    let infos = of_udrs.lock().unwrap();
                    let profile = |port: &u16| {
                        let mut profile = udr_profile(*port);
                        if let Some(info) = infos.get(port) {
                            profile["udrInfo"] = info.clone();
                        }
                        profile
                    };
                    let instances: Vec<serde_json::Value> = list.iter().map(profile).collect();
                    return (
                        *h.lock().unwrap(),
                        SbiResponse::with_status(200).with_body(
                            serde_json::json!({ "nfInstances": instances }).to_string(),
                            "application/json",
                        ),
                    );
                }
                _ => SbiResponse::with_status(404),
            };
            (Duration::ZERO, resp)
        })
        .await;
        Nrf {
            udrs,
            udr_discoveries,
            rotate,
            discovery_hold,
            infos,
            port: addr.port(),
            _server: server,
        }
    }

    fn register_only(&self, udr_port: u16) {
        *self.udrs.lock().unwrap() = vec![udr_port];
    }

    fn register_rotating(&self, udr_ports: &[u16]) {
        *self.udrs.lock().unwrap() = udr_ports.to_vec();
        *self.rotate.lock().unwrap() = true;
    }

    /// These UDRs with their `udrInfo`, in another order each time (#3529).
    fn register_divided(&self, udrs: &[(&Udr, serde_json::Value)]) {
        let infos = udrs.iter().map(|(udr, info)| (udr.port, info.clone()));
        *self.infos.lock().unwrap() = infos.collect();
        let ports: Vec<u16> = udrs.iter().map(|(udr, _)| udr.port).collect();
        self.register_rotating(&ports);
    }

    fn hold_discovery(&self, hold: Duration) {
        *self.discovery_hold.lock().unwrap() = hold;
    }

    fn udr_discoveries(&self) -> usize {
        *self.udr_discoveries.lock().unwrap()
    }
}

fn udr_profile(port: u16) -> serde_json::Value {
    serde_json::json!({
        "nfInstanceId": format!("00000000-0000-0000-0000-0000000{port:05}"),
        "nfType": "UDR",
        "nfStatus": "REGISTERED",
        "ipv4Addresses": ["127.0.0.1"],
        "nfServices": [{
            "serviceInstanceId": "nudr-dr",
            "serviceName": "nudr-dr",
            "versions": [{ "apiVersionInUri": "v2", "apiFullVersion": "2.3.0" }],
            "scheme": "http",
            "nfServiceStatus": "REGISTERED",
            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
        }],
    })
}

/// What pcfd logs once its SBI listener is bound (`app::run`).
const SBI_LISTENING: &str = "SBI HTTP/2 server listening on";

/// Spawn pcfd and return once its SBI listener is bound.
///
/// #1497 / #1521: the shared `NfSpawn` waits for the listener, respawns on fresh
/// ports when pcfd loses a bind (a sibling process's outbound connection can
/// take a probed port before pcfd binds it), and fails at once with pcfd's
/// stderr on any other exit. Its own tests are in `tests/nf_spawn.rs`.
async fn spawn_pcfd(name: &str, nrf: &Nrf, audit_secs: Option<u64>) -> NfProcess {
    let nrf_port = nrf.port;
    NfSpawn::new(env!("CARGO_BIN_EXE_nextgcore-pcfd"), &format!("pcfd-1458-{name}"))
        .ready_when_logged(SBI_LISTENING)
        .spawn_async(|cmd, sbi_port, dir| {
            let config = dir.join("pcf.yaml");
            std::fs::write(
                &config,
                format!(
                    "pcf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: {sbi_port}\n    \
                     client:\n      nrf:\n        - uri: http://127.0.0.1:{nrf_port}\n"
                ),
            )
            .unwrap();
            cmd.arg("-c")
                .arg(&config)
                .env("NEXTGCORE_SBI_PROFILE", "dev")
                .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
                // An ephemeral metrics port: /metrics is not under test here.
                .env("PCF_METRICS_PORT", "0");
            if let Some(secs) = audit_secs {
                cmd.env("PCF_POLICY_DATA_AUDIT_SECS", secs.to_string());
            }
        })
        .await
}

/// Wait on a condition, not a timer.
async fn eventually(within: Duration, what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + within;
    while !cond() {
        assert!(Instant::now() < deadline, "{what} within {within:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn sigterm(child: &Child) {
    let ok = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill -TERM")
        .success();
    assert!(ok);
}

async fn exits_within(child: &mut Child, within: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + within;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "pcfd exits within {within:?} of a SIGTERM"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The EKS race: the PCF discovers before the UDR has registered, so its first
/// attempt finds no UDR. The UDR then appears, and must be subscribed to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udr_that_registers_after_the_pcf_looked_is_subscribed_to() {
    let nrf = Nrf::start().await;
    let _pcfd = spawn_pcfd("late", &nrf, None).await;
    eventually(
        Duration::from_secs(30),
        "the PCF looks for a UDR before any is registered",
        || nrf.udr_discoveries() >= 1,
    )
    .await;

    let udr = Udr::start(None).await;
    nrf.register_only(udr.port);
    eventually(
        Duration::from_secs(20),
        "the late UDR receives the policy-data subscription",
        || udr.with(|s| s.posts) == 1,
    )
    .await;
    udr.server.stop().await.ok();
}

/// A UDR that restarted without its state answers 404 for the subscription; the
/// audit sees that and subscribes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udr_that_lost_the_subscription_gets_it_again() {
    let nrf = Nrf::start().await;
    let udr = Udr::start(None).await;
    nrf.register_only(udr.port);
    let _pcfd = spawn_pcfd("lost", &nrf, Some(1)).await;
    eventually(Duration::from_secs(30), "the first subscription", || {
        udr.with(|s| s.posts) == 1
    })
    .await;
    eventually(
        Duration::from_secs(10),
        "an audit GET of the held one",
        || udr.with(|s| s.gets) >= 1,
    )
    .await;

    udr.with(|s| s.held.clear());
    eventually(Duration::from_secs(10), "a second subscription", || {
        udr.with(|s| s.posts) == 2
    })
    .await;
    assert_eq!(
        udr.with(|s| s.held.len()),
        1,
        "the UDR holds exactly one again"
    );
    udr.server.stop().await.ok();
}

/// POST `body` to `path` at the PCF; the status of the answer.
async fn ask_pcf(port: u16, path: &str, body: serde_json::Value) -> u16 {
    let client = nextgcore_sbi::client::SbiClient::with_host_port("127.0.0.1", port);
    let request = SbiRequest::post(path).with_body(body.to_string(), "application/json");
    let answer = tokio::time::timeout(Duration::from_secs(10), client.send_request(request));
    let status = answer.await.expect("bounded").expect("response").status;
    client.close().await;
    status
}

/// #4002: a change of the policy data while the UDR has no subscription is notified to nobody.
/// The PCF reads the data of its open associations after each new subscription, the first one
/// too, and tells the AMF of what is new. What did not change is told to nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_without_a_subscription_reaches_the_open_association_4002() {
    let area = |id: &str| serde_json::json!({ "praInfos": { id: { "praId": id } } });
    let told: Arc<Mutex<Vec<String>>> = Arc::default();
    let heard = told.clone();
    let (_amf, amf) = serve(move |req| {
        let body = req.http.content.clone().unwrap_or_default();
        heard.lock().unwrap().push(body);
        (Duration::ZERO, SbiResponse::with_status(204))
    })
    .await;
    let of_area = |id: &str| {
        let told = told.lock().unwrap();
        let id = format!("\"praId\":\"{id}\"");
        told.iter().filter(|body| body.contains(&id)).count()
    };

    let nrf = Nrf::start().await;
    let udr = Udr::start(None).await;
    udr.with(|s| (s.post_fail, s.am_data) = (true, Some(area("11"))));
    nrf.register_only(udr.port);
    let pcfd = spawn_pcfd("gap", &nrf, Some(1)).await;
    let policy = serde_json::json!({
        "notificationUri": format!("http://{amf}/am-policy"),
        "supi": "imsi-001011518004002",
        "suppFeat": "",
    });
    let created = ask_pcf(pcfd.port(), "/npcf-am-policy-control/v1/policies", policy).await;
    assert_eq!(created, 201);

    // Before the first subscription.
    udr.with(|s| (s.post_fail, s.am_data) = (false, Some(area("12"))));
    let within = Duration::from_secs(30);
    eventually(
        within,
        "the change from before the first subscription",
        || of_area("12") == 1,
    )
    .await;

    // Lost, and nothing changed: read, and not told.
    let reads = udr.with(|s| {
        s.held.clear();
        s.am_reads
    });
    eventually(within, "a read after the second subscription", || {
        udr.with(|s| s.am_reads) > reads
    })
    .await;

    // Lost, and changed.
    udr.with(|s| {
        s.am_data = Some(area("13"));
        s.held.clear();
    });
    eventually(within, "the change from the time without one", || {
        of_area("13") == 1
    })
    .await;
    assert_eq!(told.lock().unwrap().len(), 2, "one for each change");
    // While the subscription is held, the data is not read.
    let (reads, gets) = udr.with(|s| (s.am_reads, s.gets));
    eventually(within, "two more looks", || {
        udr.with(|s| s.gets) >= gets + 2
    })
    .await;
    assert_eq!(udr.with(|s| s.am_reads), reads);
    udr.server.stop().await.ok();
}

/// The UDR is replaced by an instance at another endpoint (re-registration): the
/// new one gets the subscription.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_udr_gets_the_subscription() {
    let nrf = Nrf::start().await;
    let first = Udr::start(None).await;
    nrf.register_only(first.port);
    let _pcfd = spawn_pcfd("replaced", &nrf, Some(1)).await;
    eventually(
        Duration::from_secs(30),
        "the first UDR's subscription",
        || first.with(|s| s.posts) == 1,
    )
    .await;

    let second = Udr::start(None).await;
    nrf.register_only(second.port);
    eventually(
        Duration::from_secs(10),
        "the replacement UDR's subscription",
        || second.with(|s| s.posts) == 1,
    )
    .await;
    // The first UDR is still up: the subscription it holds is deleted there, not
    // left to send a second copy of every notification.
    eventually(
        Duration::from_secs(10),
        "a DELETE at the replaced UDR",
        || first.with(|s| s.deletes) == 1,
    )
    .await;
    assert!(
        first.with(|s| s.held.is_empty()),
        "the replaced UDR holds nothing"
    );
    first.server.stop().await.ok();
    second.server.stop().await.ok();
}

/// The UDR confirms a 4 s lifetime on every create and renewal. The PCF must renew
/// with a PUT on the individual resource before each confirmed expiry, more than
/// once, without re-creating it. The audit interval is the 30 s default, so only
/// the renewal can be what keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmed_expiry_is_renewed_before_it_lapses() {
    let nrf = Nrf::start().await;
    let udr = Udr::start(Some(4)).await;
    nrf.register_only(udr.port);
    let _pcfd = spawn_pcfd("expiry", &nrf, None).await;
    eventually(Duration::from_secs(30), "the subscription", || {
        udr.with(|s| s.posts) == 1
    })
    .await;
    let mut lifetimes_kept = 0;
    for _ in 0..2 {
        let (_, confirmed_at) = udr.with(|s| s.confirmed).expect("an expiry was confirmed");
        let puts_before = udr.with(|s| s.puts.len());
        eventually(
            Duration::from_secs(4),
            "a renewal before the 4 s expiry",
            || udr.with(|s| s.puts.len()) > puts_before,
        )
        .await;
        let put_at = *udr.with(|s| s.puts.last().cloned()).as_ref().unwrap();
        assert!(
            put_at.duration_since(confirmed_at) < Duration::from_secs(4),
            "renewed before the confirmed expiry"
        );
        lifetimes_kept += 1;
    }
    assert_eq!(lifetimes_kept, 2);
    assert_eq!(udr.with(|s| s.posts), 1, "renewed, not re-created");
    udr.server.stop().await.ok();
}

/// SIGTERM while subscribed: the subscription is deleted at the UDR it was made at,
/// and the process exits cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sigterm_deletes_the_subscription() {
    let nrf = Nrf::start().await;
    let udr = Udr::start(None).await;
    nrf.register_only(udr.port);
    let mut pcfd = spawn_pcfd("delete", &nrf, None).await;
    eventually(Duration::from_secs(30), "the subscription", || {
        udr.with(|s| s.posts) == 1
    })
    .await;
    sigterm(pcfd.child());
    let status = exits_within(pcfd.child(), Duration::from_secs(10)).await;
    assert!(status.success(), "{status:?}");
    assert_eq!(
        udr.with(|s| s.deletes),
        1,
        "DELETE on the held subscription"
    );
    assert!(udr.with(|s| s.held.is_empty()));
    udr.server.stop().await.ok();
}

/// SIGTERM while the maintainer waits out its backoff (no UDR registered) still
/// ends the process promptly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sigterm_while_no_udr_is_registered_exits_promptly() {
    let nrf = Nrf::start().await;
    let mut pcfd = spawn_pcfd("nosub", &nrf, None).await;
    // Several misses, so the backoff has grown past the stop poll.
    eventually(Duration::from_secs(30), "repeated UDR discoveries", || {
        nrf.udr_discoveries() >= 3
    })
    .await;
    sigterm(pcfd.child());
    let status = exits_within(pcfd.child(), Duration::from_secs(3)).await;
    assert!(status.success(), "{status:?}");
}

/// Two healthy UDRs, listed in a different order at every discovery. The
/// subscription's UDR is always listed, so it is kept: one POST over many audits,
/// and no DELETE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reordered_discovery_result_keeps_the_subscription() {
    let nrf = Nrf::start().await;
    let a = Udr::start(None).await;
    let b = Udr::start(None).await;
    nrf.register_rotating(&[a.port, b.port]);
    let _pcfd = spawn_pcfd("rotating", &nrf, Some(1)).await;
    let posts = || a.with(|s| s.posts) + b.with(|s| s.posts);
    eventually(Duration::from_secs(30), "the subscription", || posts() == 1).await;
    let seen = nrf.udr_discoveries();
    eventually(Duration::from_secs(15), "six more audits", || {
        nrf.udr_discoveries() >= seen + 6
    })
    .await;
    assert_eq!(posts(), 1, "one subscription across every reordering");
    assert_eq!(a.with(|s| s.deletes) + b.with(|s| s.deletes), 0);
    a.server.stop().await.ok();
    b.server.stop().await.ok();
}

/// A UDR that answers a renewal 204 confirms no new expiry; the lifetime it
/// confirmed on the POST still applies, so the PCF keeps renewing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_204_renewal_keeps_the_confirmed_lifetime() {
    let nrf = Nrf::start().await;
    let udr = Udr::start(Some(4)).await;
    udr.with(|s| s.put_204 = true);
    nrf.register_only(udr.port);
    let _pcfd = spawn_pcfd("put204", &nrf, None).await;
    eventually(Duration::from_secs(30), "the subscription", || {
        udr.with(|s| s.posts) == 1
    })
    .await;
    eventually(Duration::from_secs(4), "a first renewal", || {
        udr.with(|s| s.puts.len()) == 1
    })
    .await;
    let first_put = udr.with(|s| s.puts[0]);
    eventually(
        Duration::from_secs(4),
        "a second renewal within the lifetime",
        || udr.with(|s| s.puts.len()) >= 2,
    )
    .await;
    assert!(udr.with(|s| s.puts[1]).duration_since(first_put) < Duration::from_secs(4));
    assert_eq!(udr.with(|s| s.posts), 1, "renewed, not re-created");
    udr.server.stop().await.ok();
}

/// An NRF that stops answering discovery must not hold the audit past a due
/// renewal: discovery is bounded, so the PUT still lands within the 8 s lifetime.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_nrf_does_not_delay_a_due_renewal() {
    let nrf = Nrf::start().await;
    let udr = Udr::start(Some(8)).await;
    nrf.register_only(udr.port);
    let _pcfd = spawn_pcfd("hungnrf", &nrf, Some(1)).await;
    eventually(Duration::from_secs(30), "the subscription", || {
        udr.with(|s| s.posts) == 1
    })
    .await;
    nrf.hold_discovery(Duration::from_secs(25));
    let (_, confirmed_at) = udr.with(|s| s.confirmed).expect("an expiry");
    eventually(
        Duration::from_secs(8),
        "a renewal within the lifetime",
        || udr.with(|s| s.puts.iter().any(|p| *p > confirmed_at)),
    )
    .await;
    udr.server.stop().await.ok();
}

/// SIGTERM while the subscribe's discovery is in flight: no POST follows it, so
/// there is no subscription at the UDR that the PCF never recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sigterm_during_discovery_creates_no_subscription() {
    let nrf = Nrf::start().await;
    let udr = Udr::start(None).await;
    nrf.register_only(udr.port);
    nrf.hold_discovery(Duration::from_secs(2));
    let mut pcfd = spawn_pcfd("stopdisc", &nrf, None).await;
    eventually(Duration::from_secs(30), "the first UDR discovery", || {
        nrf.udr_discoveries() >= 1
    })
    .await;
    sigterm(pcfd.child());
    let status = exits_within(pcfd.child(), Duration::from_secs(8)).await;
    assert!(status.success(), "{status:?}");
    assert_eq!(
        udr.with(|s| s.posts),
        0,
        "no subscribe once shutdown was requested"
    );
    udr.server.stop().await.ok();
}

/// POST a PolicyDataChangeNotification to `uri` as the UDR would, and answer the
/// PCF's status.
async fn notify(uri: &str) -> u16 {
    let rest = uri
        .strip_prefix("http://")
        .expect("an http notification URI");
    let (authority, path) = rest.split_at(rest.find('/').expect("a path"));
    let (host, port) = authority.rsplit_once(':').expect("host:port");
    let client = nextgcore_sbi::client::SbiClient::with_host_port(host, port.parse().unwrap());
    let req = SbiRequest::post(path.to_string()).with_body(
        r#"{"ueId":"imsi-001011518000099"}"#.to_string(),
        "application/json",
    );
    let status = tokio::time::timeout(Duration::from_secs(5), client.send_request(req))
        .await
        .expect("bounded")
        .expect("response")
        .status;
    client.close().await;
    status
}

/// #1518: the subscription's `notificationUri` ends in a token minted for it, the
/// renewal PUTs the same URI, and the PCF acts on a notification only at that URI.
/// A subscription made after the UDR lost the first gets a new token, and the old
/// URI is then refused.
///
/// REVERT-VERIFIED: with `renew` minting a fresh token, the PUT's URI differs; with
/// the router's token check removed, the forged and token-less URIs answer 204;
/// with `set_current` not clearing the being-created token, the lost
/// subscription's URI answers 204 until the next subscribe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_notification_uri_keeps_its_token_across_renewals_1518() {
    let nrf = Nrf::start().await;
    let udr = Udr::start(Some(4)).await;
    nrf.register_only(udr.port);
    let _pcfd = spawn_pcfd("token", &nrf, None).await;
    eventually(
        Duration::from_secs(30),
        "a subscription and its renewal",
        || udr.with(|s| s.posts == 1 && !s.puts.is_empty()),
    )
    .await;
    let uris = udr.with(|s| s.notify_uris.clone());
    let (_, first) = uris[0].clone();
    let token = first
        .rsplit_once("/npcf-callback/v1/policy-data-change-notify/")
        .map(|(_, t)| t.to_string())
        .unwrap_or_else(|| panic!("a tokened notification URI: {first}"));
    assert!(
        token.len() == 32 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "{first}"
    );
    assert!(
        uris.iter().skip(1).all(|(m, u)| *m == "PUT" && *u == first),
        "the renewal keeps the URI: {uris:?}"
    );

    assert_eq!(notify(&first).await, 204, "the subscription's own URI");
    let base = first.trim_end_matches(&token).trim_end_matches('/');
    assert_eq!(
        notify(&format!("{base}/0123456789abcdef0123456789abcdef")).await,
        404,
        "a forged token"
    );
    assert_eq!(
        notify(base).await,
        404,
        "the token-less URI of before #1518"
    );

    // The UDR loses it while the NRF lists no UDR: the renewal is answered 404,
    // and no new subscription can be made yet. The lost one's URI is refused at once.
    *nrf.udrs.lock().unwrap() = Vec::new();
    let discoveries = nrf.udr_discoveries();
    udr.with(|s| s.held.clear());
    eventually(
        Duration::from_secs(10),
        "a rediscovery after the loss",
        || nrf.udr_discoveries() > discoveries + 1,
    )
    .await;
    assert_eq!(udr.with(|s| s.posts), 1);
    assert_eq!(notify(&first).await, 404, "the lost subscription's URI");

    nrf.register_only(udr.port);
    eventually(Duration::from_secs(10), "a second subscription", || {
        udr.with(|s| s.posts) == 2
    })
    .await;
    let (_, second) = udr
        .with(|s| {
            s.notify_uris
                .iter()
                .rev()
                .find(|(m, _)| *m == "POST")
                .cloned()
        })
        .unwrap();
    assert_ne!(second, first, "a new subscription, a new token");
    assert_eq!(notify(&second).await, 204);
    assert_eq!(notify(&first).await, 404, "the lost subscription's URI");
    udr.server.stop().await.ok();
}

/// #1518: a UDR may notify before it answers the subscribe (udrd records the
/// subscription before it responds). The token of the subscription being created is
/// admitted from the moment its POST is sent.
///
/// REVERT-VERIFIED: without the being-created token in `admits_notification`, the
/// notification sent while the POST is held answers 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notification_before_the_subscribe_answer_is_served_1518() {
    let nrf = Nrf::start().await;
    let udr = Udr::start(None).await;
    udr.with(|s| s.post_hold = Duration::from_secs(2));
    nrf.register_only(udr.port);
    let _pcfd = spawn_pcfd("creating", &nrf, None).await;
    eventually(Duration::from_secs(30), "the subscribe POST", || {
        udr.with(|s| s.posts) == 1
    })
    .await;
    let (_, uri) = udr.with(|s| s.notify_uris[0].clone());
    assert_eq!(notify(&uri).await, 204, "while the POST is unanswered");
    udr.server.stop().await.ok();
}

/// #1518: a subscribe the UDR refused leaves its token unadmitted; nothing holds
/// that subscription.
///
/// REVERT-VERIFIED: without the `set_creating(None)` on a refused POST, the refused
/// subscription's URI answers 204 until the next attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_subscribe_leaves_no_admitted_token_1518() {
    let nrf = Nrf::start().await;
    let udr = Udr::start(None).await;
    udr.with(|s| s.post_fail = true);
    nrf.register_only(udr.port);
    let _pcfd = spawn_pcfd("refused", &nrf, None).await;
    eventually(Duration::from_secs(30), "a refused subscribe POST", || {
        udr.with(|s| s.posts) == 1
    })
    .await;
    let (_, uri) = udr.with(|s| s.notify_uris[0].clone());
    // The next attempt is a 1 s backoff away, and it would replace the token anyway:
    // the refusal must be seen before it.
    let mut refused = false;
    while udr.with(|s| s.posts) == 1 {
        if notify(&uri).await == 404 {
            refused = udr.with(|s| s.posts) == 1;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        refused,
        "the refused subscription's URI is 404 before the retry"
    );
    udr.server.stop().await.ok();
}

fn group(id: &str) -> serde_json::Value {
    serde_json::json!({ "groupId": id })
}

fn range(start: &str, end: &str) -> serde_json::Value {
    serde_json::json!({ "supiRanges": [{ "start": start, "end": end }] })
}

/// The URI of the last subscription that `udr` was asked for.
fn last_uri(udr: &Udr) -> String {
    udr.with(|s| s.notify_uris.last().expect("a subscription").1.clone())
}

fn posts(udrs: &[&Udr]) -> Vec<usize> {
    udrs.iter().map(|udr| udr.with(|s| s.posts)).collect()
}

/// #3529: one subscription in each UDR group, whichever UDR of the group has it. Each has its own
/// token and lifetime, and all are deleted at the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_udr_group_has_one_subscription_3529() {
    let nrf = Nrf::start().await;
    let (a, b) = (Udr::start(Some(4)).await, Udr::start(Some(4)).await);
    let c = Udr::start(None).await;
    nrf.register_divided(&[(&a, group("g1")), (&b, group("g1")), (&c, group("g2"))]);
    let mut pcfd = spawn_pcfd("groups", &nrf, Some(1)).await;
    let in_first = || a.with(|s| s.posts) + b.with(|s| s.posts);
    eventually(Duration::from_secs(30), "one in each group", || {
        in_first() == 1 && c.with(|s| s.posts) == 1
    })
    .await;
    let seen = nrf.udr_discoveries();
    eventually(Duration::from_secs(20), "six more audits", || {
        nrf.udr_discoveries() >= seen + 6
    })
    .await;
    assert_eq!((in_first(), c.with(|s| s.posts)), (1, 1), "no other one");
    let puts = |udr: &Udr| udr.with(|s| s.puts.len());
    assert!(puts(&a) + puts(&b) > 0, "renewed where it has an expiry");
    assert_eq!(puts(&c), 0, "and only there");

    let first = if a.with(|s| s.posts) == 1 { &a } else { &b };
    let uris = [last_uri(first), last_uri(&c)];
    assert_ne!(uris[0], uris[1]);
    for uri in &uris {
        assert_eq!(notify(uri).await, 204);
    }

    sigterm(pcfd.child());
    let status = exits_within(pcfd.child(), Duration::from_secs(10)).await;
    assert!(status.success(), "{status:?}");
    for udr in [&a, &b, &c] {
        assert!(udr.with(|s| s.held.is_empty()), "deleted at the end");
        udr.server.stop().await.ok();
    }
}

/// #3529: a group that appears gets a subscription, one that goes loses it, and the one that
/// stays keeps its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_that_comes_or_goes_changes_only_its_own_subscription_3529() {
    let nrf = Nrf::start().await;
    let (a, b) = (Udr::start(None).await, Udr::start(None).await);
    nrf.register_divided(&[(&a, group("g1"))]);
    let _pcfd = spawn_pcfd("comes", &nrf, Some(1)).await;
    eventually(Duration::from_secs(30), "the first group's", || {
        posts(&[&a, &b]) == [1, 0]
    })
    .await;

    nrf.register_divided(&[(&a, group("g1")), (&b, group("g2"))]);
    eventually(Duration::from_secs(10), "the new group's", || {
        posts(&[&a, &b]) == [1, 1]
    })
    .await;
    assert_eq!(a.with(|s| s.deletes), 0);

    nrf.register_divided(&[(&b, group("g2"))]);
    let gone = last_uri(&a);
    eventually(Duration::from_secs(10), "a DELETE in the group", || {
        a.with(|s| s.held.is_empty())
    })
    .await;
    // The PCF forgets it when the DELETE is answered.
    let deadline = Instant::now() + Duration::from_secs(5);
    while notify(&gone).await != 404 {
        assert!(Instant::now() < deadline, "its URI is not served any more");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(notify(&last_uri(&b)).await, 204);
    assert_eq!(posts(&[&a, &b]), [1, 1], "the other one is kept");
    assert_eq!(b.with(|s| s.deletes), 0);
    a.server.stop().await.ok();
    b.server.stop().await.ok();
}

/// #3529: a group whose UDR refuses is tried again and holds up no other group. UDRs that name
/// no group are divided by their ranges, as the PCF chooses the UDR of a subscriber by them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_udr_holds_up_no_other_3529() {
    let nrf = Nrf::start().await;
    let (a, b) = (Udr::start(None).await, Udr::start(None).await);
    a.with(|s| s.post_fail = true);
    let (low, high) = (
        range("001010000000000", "001010000000499"),
        range("001010000000500", "001010000000899"),
    );
    nrf.register_divided(&[(&a, low), (&b, high)]);
    let _pcfd = spawn_pcfd("fails", &nrf, Some(1)).await;
    eventually(Duration::from_secs(30), "the other one's", || {
        a.with(|s| s.posts) >= 3 && b.with(|s| s.held.len()) == 1
    })
    .await;
    assert_eq!(b.with(|s| s.posts), 1, "it is not made again");
    a.with(|s| s.post_fail = false);
    eventually(Duration::from_secs(10), "the one that failed", || {
        a.with(|s| s.held.len()) == 1
    })
    .await;
    assert_eq!(b.with(|s| s.posts), 1);
    a.server.stop().await.ok();
    b.server.stop().await.ok();
}

/// #3529: a renewal that the UDR refuses is tried again with the next checks, not at once and
/// again. When the lifetime is over the subscription is made anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udr_that_refuses_a_renewal_gets_few_requests_3529() {
    let nrf = Nrf::start().await;
    let udr = Udr::start(Some(8)).await;
    udr.with(|s| s.put_fail = true);
    nrf.register_only(udr.port);
    let _pcfd = spawn_pcfd("refuses", &nrf, Some(1)).await;
    eventually(Duration::from_secs(30), "the subscription", || {
        udr.with(|s| s.posts) == 1
    })
    .await;
    let old = last_uri(&udr);
    eventually(Duration::from_secs(20), "a new subscription", || {
        udr.with(|s| s.posts) == 2
    })
    .await;
    let puts = udr.with(|s| s.puts.len());
    assert!((1..=8).contains(&puts), "{puts} renewals in 4 s");
    assert_eq!(notify(&old).await, 404, "the token of the one that is over");
    udr.server.stop().await.ok();
}

/// #3529: a UDR that has no policy data gets no subscription, and does not keep the others from
/// being complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udr_without_policy_data_gets_no_subscription_3529() {
    let nrf = Nrf::start().await;
    let (a, b) = (Udr::start(None).await, Udr::start(None).await);
    let with_sets = |id: &str, sets: &[&str]| {
        let mut info = group(id);
        info["supportedDataSets"] = serde_json::json!(sets);
        info
    };
    nrf.register_divided(&[
        (&a, with_sets("g1", &["SUBSCRIPTION"])),
        (&b, with_sets("g2", &["SUBSCRIPTION", "POLICY"])),
    ]);
    let _pcfd = spawn_pcfd("sets", &nrf, Some(1)).await;
    eventually(Duration::from_secs(30), "the one with policies", || {
        posts(&[&a, &b]) == [0, 1]
    })
    .await;
    let seen = nrf.udr_discoveries();
    eventually(Duration::from_secs(20), "three more looks", || {
        nrf.udr_discoveries() >= seen + 3
    })
    .await;
    assert_eq!(posts(&[&a, &b]), [0, 1]);
    a.server.stop().await.ok();
    b.server.stop().await.ok();
}
