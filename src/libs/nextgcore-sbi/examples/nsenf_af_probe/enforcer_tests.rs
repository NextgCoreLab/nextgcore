//! The geofence policy end to end: the probe between a stub SENF and a stub PCF.

use super::tests::*;
use super::*;
use std::collections::VecDeque;

const NO_FLY: &str = r#"{"shape":"POLYGON","pointList":[{"lat":0.0,"lon":0.0},{"lat":0.0,"lon":0.001},{"lat":0.001,"lon":0.001},{"lat":0.001,"lon":0.0}]}"#;
/// Metres east of the origin, as a longitude at the equator.
fn lon(east_m: f64) -> f64 {
    (east_m / 6_378_137.0).to_degrees()
}

/// What the stub PCF answers: `(status, delay)` for successive creates and
/// deletes; 201 and 204 at once when empty.
#[derive(Default)]
struct PcfScript {
    create: VecDeque<(u16, u64)>,
    delete: VecDeque<(u16, u64)>,
    created: u32,
}

struct Pcf {
    /// `(method and path, body, bearer)` in order of arrival.
    seen: Arc<Mutex<Vec<(String, Value, Option<String>)>>>,
    port: u16,
    _server: SbiServer,
}

impl Pcf {
    fn paths(&self) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.iter().map(|(p, _, _)| p.clone()).collect()
    }
}

const CREATE: &str = "POST /npcf-policyauthorization/v1/app-sessions";
fn delete_of(n: u32) -> String {
    format!("{CREATE}/app{n}/delete")
}

async fn start_pcf(script: PcfScript) -> Pcf {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (listener, _) = nextgcore_sbi::test_support::bound_listener().into_parts();
    let port = listener.local_addr().unwrap().port();
    let server = SbiServer::on_listener(SbiServerConfig::default(), listener);
    let (seen2, script) = (seen.clone(), Arc::new(Mutex::new(script)));
    server
        .start(move |req: SbiRequest| {
            let (seen, script) = (seen2.clone(), script.clone());
            async move {
                let path = format!("{} {}", req.header.method, req.header.uri);
                let body = req.http.content.as_deref().unwrap_or("null");
                seen.lock().unwrap().push((
                    path.clone(),
                    serde_json::from_str(body).expect("JSON"),
                    req.http.get_header("authorization").cloned(),
                ));
                let creates = path == CREATE;
                let (status, delay) = {
                    let mut s = script.lock().unwrap();
                    if creates {
                        s.create.pop_front().unwrap_or((201, 0))
                    } else {
                        s.delete.pop_front().unwrap_or((204, 0))
                    }
                };
                tokio::time::sleep(Duration::from_millis(delay)).await;
                let answer = SbiResponse::with_status(status);
                if status != 201 {
                    return answer;
                }
                let mut s = script.lock().unwrap();
                s.created += 1;
                let at = format!("http://pcf{}/app{}", enforcer::APP_SESSIONS, s.created);
                answer
                    .with_header("Location", at)
                    .with_body("{}".to_string(), "application/json")
            }
        })
        .await
        .expect("stub PCF");
    Pcf {
        seen,
        port,
        _server: server,
    }
}

struct Run {
    dir: PathBuf,
    port: u16,
    pcf: Pcf,
    senf: Stub,
    p: String,
    e: String,
    reports: u64,
    /// The time of the last position in the truth log.
    truth_ms: u64,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<i32>,
}

impl Run {
    async fn start(name: &str, script: PcfScript) -> Self {
        Self::start_with(name, script, "", Duration::from_secs(10)).await
    }

    async fn start_with(name: &str, script: PcfScript, extra: &str, hold: Duration) -> Self {
        let senf = start_stub_senf(Script::default()).await;
        let pcf = start_pcf(script).await;
        let dir = temp_dir(name);
        let ue = if extra.contains("--geofence-ue-ipv4") {
            ""
        } else {
            "--geofence-ue-ipv4 10.45.0.2"
        };
        let (mut cfg, listener, port) = probe_with_area(
            &dir,
            senf.port,
            &format!(
                "--truth {}/truth.jsonl --geofence-pcf http://127.0.0.1:{} --geofence-origin 0,0 {ue} {extra}",
                dir.display(),
                pcf.port
            ),
            NO_FLY,
        );
        cfg.geofence.as_mut().expect("on").hold = hold;
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(run(cfg, listener, stop_rx));
        until("both subscriptions", || {
            actions(&dir, "subscribed").len() == 2
        })
        .await;
        Self {
            p: correlation(&senf, "PERIODIC"),
            e: correlation(&senf, "EVENT_TRIGGERED"),
            dir,
            port,
            pcf,
            senf,
            reports: 0,
            truth_ms: 0,
            stop,
            task,
        }
    }

    /// The drone is at `east` m, and a report lists `objects` (id, east).
    async fn report(&mut self, east: f64, objects: &[(&str, f64)]) {
        // The probe drops a position that is not later than the last one.
        while now_ms() <= self.truth_ms {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        self.truth_ms = now_ms();
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("truth.jsonl"))
            .unwrap();
        writeln!(
            f,
            r#"{{"t_ms":{},"x":{east},"y":50.0,"z":30}}"#,
            self.truth_ms
        )
        .unwrap();
        let north = 0.000_452_2; // 50 m
        let objects: Vec<Value> = objects
            .iter()
            .map(|(id, e)| {
                json!({"objectId": id, "location": {"shape": "POINT_ALTITUDE_UNCERTAINTY",
                       "point": {"lat": north, "lon": lon(*e)}, "altitude": 30.0}})
            })
            .collect();
        let body = json!({"notificationCorrelationId": self.p, "reportId": self.reports,
                          "objects": objects});
        self.reports += 1;
        assert_eq!(notify(self.port, "/s-p", &body.to_string()).await, 204);
    }

    async fn event(&self, direction: &str, object: &str) {
        let body = json!({"notificationCorrelationId": self.e, "reportId": 0,
            "event": {"type": format!("OBJECT_{direction}_AREA"), "objectId": object,
                      "eventTime": "2026-12-23T10:00:00.000Z"}});
        assert_eq!(notify(self.port, "/s-e", &body.to_string()).await, 204);
    }

    async fn enter(&mut self) {
        self.report(5.0, &[("7", 5.5)]).await;
        self.event("ENTERING", "7").await;
    }

    async fn pcf_saw(&self, want: &[String]) {
        until(&format!("{want:?}"), || {
            self.pcf.paths().len() >= want.len()
        })
        .await;
        assert_eq!(self.pcf.paths(), want);
    }

    fn reasons(&self) -> Vec<Value> {
        actions(&self.dir, "geofence-lift")
            .iter()
            .map(|a| a["reason"].clone())
            .collect()
    }

    /// SIGTERM, and the exit status.
    async fn stop(&mut self) -> i32 {
        self.stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(20), &mut self.task)
            .await
            .expect("ends")
            .unwrap()
    }
}

fn script(create: &[(u16, u64)], delete: &[(u16, u64)]) -> PcfScript {
    PcfScript {
        create: create.iter().copied().collect(),
        delete: delete.iter().copied().collect(),
        created: 0,
    }
}

#[tokio::test]
async fn entering_creates_one_app_session_and_leaving_deletes_it_798() {
    let mut r = Run::start("gf-story", PcfScript::default()).await;
    r.report(-20.0, &[("7", -20.0)]).await;
    r.enter().await;
    r.event("ENTERING", "7").await;
    r.pcf_saw(&[CREATE.into()]).await;
    until("the id", || {
        !actions(&r.dir, "app-session-created").is_empty()
    })
    .await;
    assert_eq!(
        r.pcf.seen.lock().unwrap()[0].1,
        json!({"ascReqData": {"afAppId": "d442f-no-fly", "suppFeat": "0",
               "notifUri": format!("http://127.0.0.1:{}/npcf", r.port),
               "ueIpv4": "10.45.0.2"}})
    );
    r.event("LEAVING", "7").await;
    r.pcf_saw(&[CREATE.into(), delete_of(1)]).await;
    assert_eq!(r.stop().await, EXIT_OK);
    assert_eq!(r.reasons(), ["leaving"]);
    assert_eq!(r.pcf.paths().len(), 2, "nothing more at the end");
    let end = &actions(&r.dir, "geofence-ended")[0];
    assert_eq!(
        (&end["entering"], &end["rejected"], &end["clean"]),
        (&json!(2), &json!(0), &json!(true))
    );
}

#[tokio::test]
async fn another_object_creates_nothing_and_is_counted_798() {
    let mut r = Run::start("gf-other", PcfScript::default()).await;
    r.report(-50.0, &[("7", -50.0), ("9", 20.0)]).await;
    r.event("ENTERING", "9").await;
    until("the rejection", || {
        !actions(&r.dir, "geofence-reject").is_empty()
    })
    .await;
    let reject = &actions(&r.dir, "geofence-reject")[0];
    assert_eq!(
        (&reject["object"], &reject["reason"]),
        (&json!("9"), &json!("not-the-drone"))
    );
    assert_eq!(r.stop().await, EXIT_OK);
    assert_eq!(r.pcf.paths(), Vec::<String>::new());
    assert_eq!(actions(&r.dir, "geofence-ended")[0]["rejected"], 1);
}

/// The id to delete is known only from the create's answer.
#[tokio::test]
async fn a_leaving_during_the_create_deletes_after_its_answer_798() {
    let mut r = Run::start("gf-race", script(&[(201, 700)], &[])).await;
    r.enter().await;
    r.pcf_saw(&[CREATE.into()]).await;
    r.event("LEAVING", "7").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(r.pcf.paths().len(), 1, "the create is unanswered");
    r.pcf_saw(&[CREATE.into(), delete_of(1)]).await;
    assert_eq!(r.stop().await, EXIT_OK);
}

#[tokio::test]
async fn an_entering_during_the_delete_creates_again_798() {
    let mut r = Run::start("gf-again", script(&[], &[(204, 700)])).await;
    r.enter().await;
    until("the id", || {
        !actions(&r.dir, "app-session-created").is_empty()
    })
    .await;
    r.event("LEAVING", "7").await;
    r.pcf_saw(&[CREATE.into(), delete_of(1)]).await;
    r.enter().await;
    r.pcf_saw(&[CREATE.into(), delete_of(1), CREATE.into()])
        .await;
    assert_eq!(r.stop().await, EXIT_OK);
    assert_eq!(
        r.pcf.paths().last(),
        Some(&delete_of(2)),
        "the end lifts it"
    );
    assert_eq!(r.reasons(), ["leaving", "stopping"]);
}

#[tokio::test]
async fn a_5xx_is_tried_again_and_a_4xx_is_not_798() {
    let mut r = Run::start("gf-5xx", script(&[(503, 0)], &[(503, 0)])).await;
    r.enter().await;
    r.pcf_saw(&[CREATE.into(), CREATE.into()]).await;
    until("the id", || {
        !actions(&r.dir, "app-session-created").is_empty()
    })
    .await;
    r.event("LEAVING", "7").await;
    let all = [CREATE.into(), CREATE.into(), delete_of(1), delete_of(1)];
    r.pcf_saw(&all).await;
    assert_eq!(r.stop().await, EXIT_OK);

    let mut r = Run::start("gf-4xx", script(&[(403, 0)], &[])).await;
    r.enter().await;
    until("the refusal", || {
        !actions(&r.dir, "app-session-create-failed").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(r.pcf.paths(), [CREATE], "not tried again");
    assert_eq!(
        actions(&r.dir, "app-session-create-failed")[0]["retry"],
        false
    );
    assert_eq!(r.stop().await, EXIT_OK);
}

/// The PCF that restarted without its state no longer has the app session.
#[tokio::test]
async fn a_404_to_the_delete_is_a_success_798() {
    let mut r = Run::start("gf-404", script(&[], &[(404, 0)])).await;
    r.enter().await;
    until("the id", || {
        !actions(&r.dir, "app-session-created").is_empty()
    })
    .await;
    r.event("LEAVING", "7").await;
    until("the end", || {
        !actions(&r.dir, "app-session-deleted").is_empty()
    })
    .await;
    assert_eq!(r.stop().await, EXIT_OK);
    assert_eq!(r.pcf.paths().len(), 2);
}

#[tokio::test]
async fn a_lost_track_deletes_with_its_reason_after_the_hold_798() {
    let hold = Duration::from_millis(1500);
    let mut r = Run::start_with("gf-lost", PcfScript::default(), "", hold).await;
    r.enter().await;
    r.pcf_saw(&[CREATE.into()]).await;
    let last_seen = Instant::now();
    r.report(20.0, &[]).await;
    r.pcf_saw(&[CREATE.into(), delete_of(1)]).await;
    assert!(
        last_seen.elapsed() > Duration::from_millis(1000),
        "held first"
    );
    assert_eq!(r.reasons(), ["track-lost"]);
    assert_eq!(r.stop().await, EXIT_OK);
}

#[tokio::test]
async fn a_new_object_id_inside_keeps_the_app_session_798() {
    let mut r = Run::start("gf-rebind", PcfScript::default()).await;
    r.enter().await;
    r.pcf_saw(&[CREATE.into()]).await;
    r.report(20.0, &[]).await;
    r.report(30.0, &[("8", 30.0)]).await;
    r.event("ENTERING", "8").await;
    until("the new id", || {
        !actions(&r.dir, "geofence-rebind").is_empty()
    })
    .await;
    r.event("LEAVING", "8").await;
    r.pcf_saw(&[CREATE.into(), delete_of(1)]).await;
    assert_eq!(r.reasons(), ["leaving"]);
    assert_eq!(r.stop().await, EXIT_OK);
}

/// TS 29.514 §4.2.5.3: the AF answers 204, then deletes the app session.
#[tokio::test]
async fn a_termination_is_answered_and_the_app_session_deleted_798() {
    let mut r = Run::start("gf-term", PcfScript::default()).await;
    let end = |id: &str| {
        json!({"termCause": "PDU_SESSION_TERMINATION",
               "resUri": format!("http://pcf{}/{id}", enforcer::APP_SESSIONS)})
        .to_string()
    };
    let to = "/npcf/terminate";
    assert_eq!(notify(r.port, to, &end("app1")).await, 404, "none is held");
    r.enter().await;
    until("the id", || {
        !actions(&r.dir, "app-session-created").is_empty()
    })
    .await;
    assert_eq!(notify(r.port, to, &end("other")).await, 404);
    assert_eq!(notify(r.port, to, "{}").await, 400);
    assert_eq!(r.pcf.paths().len(), 1);
    assert_eq!(notify(r.port, to, &end("app1")).await, 204);
    r.pcf_saw(&[CREATE.into(), delete_of(1)]).await;
    assert_eq!(r.reasons(), ["terminated"]);
    assert_eq!(r.stop().await, EXIT_OK);
}

/// The pod's grace period is short: a slow SENF must not use it up first.
#[tokio::test]
async fn a_signal_lifts_before_senf_has_answered_798() {
    let mut r = Run::start("gf-slow-senf", PcfScript::default()).await;
    r.enter().await;
    until("the id", || {
        !actions(&r.dir, "app-session-created").is_empty()
    })
    .await;
    r.senf.script.lock().unwrap().delete_delay = Duration::from_secs(2);
    let asked = Instant::now();
    r.stop.send(true).unwrap();
    r.pcf_saw(&[CREATE.into(), delete_of(1)]).await;
    assert!(asked.elapsed() < Duration::from_millis(1500));
    assert!(!r.task.is_finished(), "SENF has not answered yet");
    assert_eq!((&mut r.task).await.unwrap(), EXIT_OK);
}

#[tokio::test]
async fn an_app_session_left_behind_is_exit_6_798() {
    let mut r = Run::start("gf-left", script(&[], &[(503, 0); 100])).await;
    r.enter().await;
    until("the id", || {
        !actions(&r.dir, "app-session-created").is_empty()
    })
    .await;
    assert_eq!(r.stop().await, EXIT_APP_SESSION_LEFT);
    assert!(r.pcf.paths().len() > 3, "tried again until the end");
    assert_eq!(actions(&r.dir, "geofence-ended")[0]["clean"], false);
}

/// The UE gets its address after this AF starts.
#[tokio::test]
async fn the_ue_address_file_is_read_at_the_create_798() {
    let at = temp_dir("gf-ue").join("ue-ipv4");
    let extra = format!("--geofence-ue-ipv4 @{}", at.display());
    let hold = Duration::from_secs(10);
    let mut r = Run::start_with("gf-file", PcfScript::default(), &extra, hold).await;
    r.enter().await;
    until("the first try", || {
        !actions(&r.dir, "app-session-create-failed").is_empty()
    })
    .await;
    assert_eq!(r.pcf.paths().len(), 0);
    std::fs::write(&at, "10.45.0.9\n").unwrap();
    r.pcf_saw(&[CREATE.into()]).await;
    assert_eq!(
        r.pcf.seen.lock().unwrap()[0].1["ascReqData"]["ueIpv4"],
        "10.45.0.9"
    );
    assert_eq!(r.stop().await, EXIT_OK);
}

#[test]
fn the_geofence_flags_are_checked_798() {
    let area = NO_FLY;
    let base = "--senf http://10.0.0.5:7820 --af-id a --notify-bind 0.0.0.0:9000 --notify-base \
                http://h:1 --target-area {} --window-s 60 --out-dir /tmp/x";
    let full = format!(
        "{base} --event-area {area} --truth /t --geofence-pcf http://pcf:80 \
         --geofence-ue-ipv4 @/f --geofence-origin 0,0"
    );
    let parse = |s: &str| {
        let argv: Vec<String> = s.split_whitespace().map(str::to_string).collect();
        parse_args(&argv)
    };
    let g = parse(&full).expect("valid").geofence.expect("on");
    assert_eq!((g.hold.as_secs(), g.gate_m), (10, 10.0));
    assert_eq!(g.af_app_id, "d442f-no-fly");
    assert!(parse(base).expect("valid").geofence.is_none());
    for (args, needle) in [
        (
            format!("{base} --geofence-hold-s 5"),
            "needs --geofence-pcf",
        ),
        (full.replace("--truth /t", ""), "needs --truth"),
        (
            full.replace(&format!("--event-area {area}"), ""),
            "needs --event-area",
        ),
        (full.replace(area, r#"{"shape":"POINT"}"#), "POLYGON"),
        (full.replace("0,0", "0;0"), "--geofence-origin"),
        (full.replace("@/f", "10.45.0"), "--geofence-ue-ipv4"),
        (format!("{full} --geofence-hold-s 2.9"), "from 3 to 60"),
        (format!("{full} --geofence-hold-s 61"), "from 3 to 60"),
        (format!("{full} --geofence-hold-s NaN"), "from 3 to 60"),
        (format!("{full} --geofence-gate-m 0"), "from 1 to 100"),
    ] {
        let e = parse(&args).expect_err(needle);
        assert!(e.contains(needle), "{e:?} lacks {needle:?}");
    }
}
