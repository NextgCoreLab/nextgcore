//! The dashboard, the API and the readers of the core on one subscriber record (#3930): the
//! script of the page runs in `node` and talks to the router, whose store is a stand-in.

use std::sync::{Arc, Mutex};

use nextgcore_dbi::fake_mongo::FakeMongo;
use nextgcore_dbi::mongodb::bson::{doc, oid::ObjectId, Bson, Document};
use nextgcore_dbi::store::Store;
use nextgcore_dbi::{nextgcore_dbi_session_data, nextgcore_dbi_subscription_data, test_store};
use serde_json::{json, Value};

use crate::{build_router, db_delete_subscriber, AppState, SharedState, DASHBOARD_HTML};

const IMSI: &str = "999700000000001";
const K: &str = "465B5CE8B199B49FAA5F0A2EE238A6BC";
const OPC: &str = "E8ED289DEBA952E4283B54E88E6D834D";
const NEW_K: &str = "00112233445566778899AABBCCDDEEFF";

type Record = Arc<Mutex<Option<Document>>>;

/// The member of `path`, whose steps are divided by dots, and the document that has it.
fn holder<'a, 'b>(record: &'a mut Document, path: &'b str) -> (&'a mut Document, &'b str) {
    match path.split_once('.') {
        Some((outer, rest)) => {
            let inner = record.entry(outer.to_string()).or_insert(doc! {}.into());
            holder(inner.as_document_mut().expect("a document"), rest)
        }
        None => (record, path),
    }
}

/// A store with at most one subscriber, whose SQN is `after_read` once it was read.
fn store_of(record: Record, after_read: Arc<Mutex<Option<i64>>>) -> FakeMongo {
    FakeMongo::start(move |command| {
        let mut record = record.lock().unwrap();
        let change = |list: &str| command.get_array(list).ok()?[0].as_document();
        let name = command.keys().next()?.as_str();
        let filter = match name {
            "find" => command.get_document("filter").ok(),
            "update" => change("updates").and_then(|u| u.get_document("q").ok()),
            "delete" => change("deletes").and_then(|d| d.get_document("q").ok()),
            _ => None,
        };
        let imsi = filter.and_then(|f| f.get("imsi"));
        let asked = |r: &Document| imsi.is_none_or(|imsi| r.get("imsi") == Some(imsi));
        let there = i32::from(record.as_ref().is_some_and(asked));
        match name {
            "count" => Some(doc! { "ok": 1, "n": there }),
            "find" => {
                let batch: Vec<Bson> = record
                    .iter()
                    .filter(|r| asked(r))
                    .cloned()
                    .map(Bson::from)
                    .collect();
                if let (Some(record), Some(sqn)) = (&mut *record, after_read.lock().unwrap().take())
                {
                    let (security, member) = holder(record, "security.sqn");
                    security.insert(member, sqn);
                }
                let cursor =
                    doc! { "id": 0i64, "ns": "nextgcore.subscribers", "firstBatch": batch };
                Some(doc! { "ok": 1, "cursor": cursor })
            }
            "delete" => {
                record.take_if(|r| asked(r));
                Some(doc! { "ok": 1, "n": there })
            }
            "update" => {
                let update = change("updates")?;
                let change = update.get_document("u").ok()?;
                if let (None, Ok(new)) = (&*record, change.get_document("$setOnInsert")) {
                    let mut new = new.clone();
                    new.extend(update.get_document("q").ok()?.clone());
                    *record = Some(new);
                    let upserted = vec![doc! { "index": 0, "_id": 1 }];
                    return Some(doc! { "ok": 1, "n": 1, "nModified": 0, "upserted": upserted });
                }
                if let Some(record) = record.as_mut().filter(|_| there == 1) {
                    for (path, value) in change.get_document("$set").into_iter().flatten() {
                        let (of, member) = holder(record, path);
                        of.insert(member, value.clone());
                    }
                    for (path, _) in change.get_document("$unset").into_iter().flatten() {
                        let (of, member) = holder(record, path);
                        of.remove(member);
                    }
                }
                Some(doc! { "ok": 1, "n": there, "nModified": there })
            }
            _ => None,
        }
    })
}

/// The page on a store that has `record`.
struct Dashboard {
    record: Record,
    after_read: Arc<Mutex<Option<i64>>>,
    base: String,
    _store: FakeMongo,
}

impl Dashboard {
    async fn new(record: Option<Document>) -> Self {
        let record: Record = Arc::new(Mutex::new(record));
        let after_read = Arc::default();
        let store = store_of(Arc::clone(&record), Arc::clone(&after_read));
        let state = AppState::new(store.uri("socketTimeoutMS=5000"), "nextgcore".into(), None);
        let state: SharedState = Arc::new(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, build_router(state)).await });
        Self {
            record,
            after_read,
            base,
            _store: store,
        }
    }

    /// Load the page and do `steps` in it. `None` without `node`, which the CI has.
    async fn run(&self, steps: &str) -> Option<Value> {
        let name = format!("nextgcore-webui-{}.html", ObjectId::new());
        let page = std::env::temp_dir().join(name);
        std::fs::write(&page, DASHBOARD_HTML).unwrap();
        let output = tokio::process::Command::new("node")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/dashboard_tests.js"
            ))
            .args([page.as_os_str(), self.base.as_ref(), steps.as_ref()])
            .output()
            .await;
        let _ = std::fs::remove_file(&page);
        let output = match output {
            Err(e) if std::env::var_os("CI").is_none() => {
                eprintln!("not run, node does not start: {e}");
                return None;
            }
            output => output.expect("node starts"),
        };
        let text = String::from_utf8_lossy(&output.stdout);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{text}{errors}");
        Some(serde_json::from_str(text.lines().last().unwrap()).unwrap())
    }

    fn record(&self) -> Document {
        self.record.lock().unwrap().clone().expect("a subscriber")
    }

    /// Send `body` without the page.
    async fn send(&self, method: &str, path: &str, body: Value) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let address = self.base.trim_start_matches("http://");
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let body = body.to_string();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        let status = answer.split(' ').nth(1).unwrap().parse().unwrap();
        let body = answer.split_once("\r\n\r\n").unwrap().1;
        (status, body.to_string())
    }
}

/// A record as the other tools write it, with more than the form shows.
fn full_record() -> Document {
    let rate = |value: i32, unit: i32| doc! { "value": value, "unit": unit };
    let ambr = |value, unit| doc! { "downlink": rate(value, unit), "uplink": rate(value, unit) };
    let arp =
        doc! { "priority_level": 3, "pre_emption_capability": 2, "pre_emption_vulnerability": 2 };
    let lan = doc! {
        "_id": ObjectId::new(), "name": "lan", "type": 5, "ambr": ambr(500, 2),
        "qos": { "index": 7, "arp": arp }, "lbo_roaming_allowed": true,
        "allowed_mac_addresses": ["02-00-00-00-00-0a"],
        "allowed_vlan_tags": [{ "vlanTagValue": "0007" }],
        "pcc_rule": [{ "flow": [], "qos": { "index": 1 } }],
    };
    let ims =
        doc! { "name": "ims", "type": 2, "ambr": ambr(9, 1), "ue": { "ipv6": "2001:db8::9" } };
    doc! {
        "_id": ObjectId::new(), "imsi": IMSI, "msisdn": ["491700000001"],
        "security": { "k": K, "opc": OPC, "amf": "9001", "sqn": 4096i64, "nswoAllowed": true },
        "ambr": ambr(20, 3), "subscriber_status": 1, "access_restriction_data": 32,
        "slice": [
            { "_id": ObjectId::new(), "sst": 0, "sd": "00000a", "default_indicator": false,
              "nssrg": [1, 2], "session": [lan, ims] },
            { "sst": 2, "default_indicator": true, "session": [{ "name": "iot", "type": 1 }] },
        ],
    }
}

fn slice(record: &mut Document, index: usize) -> &mut Document {
    let slices = record.get_array_mut("slice").unwrap();
    slices[index].as_document_mut().unwrap()
}

fn session(record: &mut Document, index: usize) -> &mut Document {
    let sessions = slice(record, 0).get_array_mut("session").unwrap();
    sessions[index].as_document_mut().unwrap()
}

/// What the page sends is what the API takes.
#[tokio::test]
async fn the_page_saves_a_subscriber_3930() {
    let page = Dashboard::new(None).await;
    let steps = format!(
        "openAdd(); set('fImsi','{IMSI}'); set('fK','{K}'); set('fOPc','{OPC}'); await saveSub();"
    );
    let Some(done) = page.run(&steps).await else {
        return;
    };
    assert_eq!(done["alerts"], json!([]));
    let mut record = page.record();
    assert_eq!(session(&mut record, 0).get_i32("type"), Ok(1));
}

/// A subscriber that the form creates is one that the readers of the core understand.
#[tokio::test]
async fn a_subscriber_of_the_form_is_stored_as_the_core_reads_it_3930() {
    let page = Dashboard::new(None).await;
    let steps = format!(
        "openAdd(); set('fImsi','{IMSI}'); set('fMsisdn','491700000001, 491700000002');
         set('fK','{K}'); set('fOPc','{OPC}'); set('fSST','0'); set('fDNN','lan');
         set('fSessType','5'); set('fDL','250'); set('fDLUnit','2'); set('fUL','3');
         await saveSub(); await load(); return open();"
    );
    let Some(done) = page.run(&steps).await else {
        return;
    };
    assert_eq!(done["alerts"], json!([]));
    assert_eq!(done["result"], json!(false), "the form is closed");
    let row = json!([
        IMSI,
        "491700000001, 491700000002",
        "provisioned",
        "0",
        "8000",
        "SST:0 lan (Ethernet)",
        "Edit| |Delete"
    ]);
    assert_eq!(done["table"], json!([row]));

    let record = page.record();
    let _one = test_store::TEST_STORE_LOCK.lock().await;
    let supi = format!("imsi-{IMSI}");
    test_store::enable();
    test_store::provision_subscriber_document(&supi, record.clone());
    let read = nextgcore_dbi_subscription_data(&supi).unwrap();
    let session = nextgcore_dbi_session_data(&supi, None, "lan")
        .unwrap()
        .session;
    test_store::disable();
    let msisdn: Vec<_> = read.msisdn.iter().map(|m| m.bcd.as_str()).collect();
    assert_eq!(msisdn, ["491700000001", "491700000002"]);
    assert_eq!(
        (read.ambr.downlink, read.ambr.uplink),
        (1_000_000_000, 1_000_000_000)
    );
    let slice = &read.slice[0];
    assert_eq!(slice.s_nssai.sst, 0);
    assert!(slice.default_indicator);
    for session in [&session, &slice.session[0]] {
        assert_eq!(session.session_type, 5);
        assert_eq!(session.ambr.downlink, 250_000_000);
        assert_eq!(session.ambr.uplink, 3_000_000_000);
        assert_eq!(session.qos.index, 9);
        assert_eq!(session.qos.arp.priority_level, 8);
    }
    let security = record.get_document("security").unwrap();
    let expected = doc! { "k": K, "opc": OPC, "amf": "8000", "sqn": 0i64 };
    assert_eq!(security, &expected, "no empty OP");
    assert!(!record.get_array("slice").unwrap()[0]
        .as_document()
        .unwrap()
        .contains_key("sd"));
}

/// Saving a form in which nothing was changed changes nothing of the record.
#[tokio::test]
async fn an_unchanged_form_changes_nothing_3930() {
    let page = Dashboard::new(Some(full_record())).await;
    let before = page.record();
    let steps = format!(
        "openEdit('{IMSI}');
         const seen=['fMsisdn','fK','fOPc','fAMF','fSQN','fSST','fSD','fDNN','fSessType',
           'fDL','fDLUnit','fUL','fULUnit'].map(get);
         const more=document.getElementById('fMore').textContent;
         await saveSub(); return [seen, more];"
    );
    let Some(done) = page.run(&steps).await else {
        return;
    };
    assert_eq!(done["alerts"], json!([]));
    let seen = json!([
        "491700000001",
        "",
        "",
        "9001",
        "4096",
        "0",
        "00000a",
        "lan",
        "5",
        "500",
        "2",
        "500",
        "2"
    ]);
    assert_eq!(done["result"][0], seen);
    let more = done["result"][1].as_str().unwrap();
    assert!(more.contains("slice 1 of 2, session 1 of 2"), "{more}");
    assert_eq!(page.record(), before);
}

/// What is changed in the form is changed in the record, and only that; the SQN that the core
/// counted on in the meantime stays.
#[tokio::test]
async fn a_changed_form_changes_only_what_it_shows_3930() {
    let page = Dashboard::new(Some(full_record())).await;
    let mut expected = page.record();
    let steps = format!(
        "openEdit('{IMSI}'); set('fMsisdn',''); set('fK','{NEW_K}'); set('fOPc','{OPC}');
         set('fAMF','8000'); set('fSST','1'); set('fSD',''); set('fDNN','internet');
         set('fSessType','3'); set('fDLUnit','3'); set('fUL','70');
         await saveSub();"
    );
    // The core does this when the page has read the record.
    *page.after_read.lock().unwrap() = Some(8192);
    let Some(done) = page.run(&steps).await else {
        return;
    };
    assert_eq!(done["alerts"], json!([]));

    expected.insert("msisdn", Vec::<Bson>::new());
    let security = expected.get_document_mut("security").unwrap();
    security.extend(doc! { "k": NEW_K, "amf": "8000", "sqn": 8192i64 });
    slice(&mut expected, 0).insert("sst", 1);
    slice(&mut expected, 0).remove("sd");
    session(&mut expected, 0).extend(doc! {
        "name": "internet", "type": 3,
        "ambr": { "downlink": { "value": 500, "unit": 3 }, "uplink": { "value": 70, "unit": 2 } },
    });
    assert_eq!(page.record(), expected);
}

/// What the API refuses, the form shows, and it stays open.
#[tokio::test]
async fn an_error_of_the_api_is_shown_3930() {
    let page = Dashboard::new(Some(full_record())).await;
    let before = page.record();
    let steps = format!(
        "openEdit('{IMSI}'); set('fDL',''); await saveSub(); const edit=open(); closeModal();
         openAdd(); set('fImsi','{IMSI}'); set('fK','{K}'); set('fOPc','{OPC}');
         await saveSub(); const add=open(); await deleteSub('999700000000002');
         return [edit, add];"
    );
    let Some(done) = page.run(&steps).await else {
        return;
    };
    assert_eq!(done["result"], json!([true, true]));
    let alerts = done["alerts"].as_array().unwrap();
    assert!(alerts[0].as_str().unwrap().contains("value"), "{alerts:?}");
    let conflict = "there is a subscriber with this IMSI";
    assert!(alerts[1].as_str().unwrap().contains(conflict), "{alerts:?}");
    assert_eq!(page.record(), before);
}

/// The values of a record are shown as text, whatever wrote them. Such a record can be opened,
/// and deleted; saving it says which member is wrong, without its value.
#[tokio::test]
async fn values_are_shown_as_text_3930() {
    const TEXT: &str = "<b onclick='x'>\"&amp;</b>";
    let mut record = full_record();
    record.insert("imsi", TEXT);
    record.insert("msisdn", vec![TEXT]);
    let security = record.get_document_mut("security").unwrap();
    security.extend(doc! { "amf": TEXT, "sqn": TEXT });
    slice(&mut record, 0).extend(doc! { "sst": TEXT, "sd": TEXT });
    session(&mut record, 0).extend(doc! { "name": TEXT, "type": TEXT });
    session(&mut record, 1).remove("type");
    slice(&mut record, 1).extend(doc! { "session": TEXT });
    let page = Dashboard::new(Some(record)).await;
    let steps = "click('Edit'); const seen=['fImsi','fMsisdn','fAMF','fSD','fDNN'].map(get);
         await saveSub(); return [seen, open()];";
    let Some(done) = page.run(steps).await else {
        return;
    };
    assert_eq!(
        done["result"],
        json!([[TEXT, TEXT, TEXT, TEXT, TEXT], true])
    );
    let slices = format!("SST:{TEXT}/SD:{TEXT} {TEXT} (type {TEXT}), ims (IPv4v6)|SST:2");
    let row = json!([
        TEXT,
        TEXT,
        "provisioned",
        "-",
        TEXT,
        slices,
        "Edit| |Delete"
    ]);
    assert_eq!(done["table"], json!([row]));
    let alert = done["alerts"][0].as_str().unwrap();
    assert!(alert.contains("imsi") && !alert.contains("<b"), "{alert}");

    let steps = "await deleteSub(allSubs[0].imsi); await load();";
    let done = page.run(steps).await.unwrap();
    assert_eq!(done["table"], json!([]));
    assert!(page.record.lock().unwrap().is_none());
}

/// A record of which nothing but the IMSI can be read is shown and can be put right.
#[tokio::test]
async fn a_record_in_another_form_is_shown_3930() {
    let odd = doc! { "imsi": IMSI, "msisdn": 7, "security": "x", "ambr": 1,
    "slice": [3, { "sst": 1, "session": [7, { "name": "a", "ambr": 9 }] }] };
    let page = Dashboard::new(Some(odd)).await;
    let Some(done) = page.run("click('Edit'); return open();").await else {
        return;
    };
    assert_eq!(done["result"], json!(true));
    let slices = "SST:1 - (IPv4v6), a (IPv4v6)";
    let row = json!([IMSI, "", "MISSING", "-", "8000", slices, "Edit| |Delete"]);
    assert_eq!(done["table"], json!([row]));
}

/// #3947: the page shows whether a session needs a secondary authentication, keeps it, and
/// refuses to save a value that is no answer.
#[tokio::test]
async fn a_secondary_authentication_is_shown_and_kept_3947() {
    let with = |value: Bson| {
        let mut record = full_record();
        session(&mut record, 0).insert("secondary_auth", value);
        record
    };
    for (value, shown, saved) in [
        (
            Bson::Boolean(true),
            "lan (Ethernet, secondary authentication)",
            true,
        ),
        (Bson::Boolean(false), "lan (Ethernet)", true),
        (
            "yes".into(),
            "lan (Ethernet, secondary_auth cannot be read)",
            false,
        ),
        (
            0.into(),
            "lan (Ethernet, secondary_auth cannot be read)",
            false,
        ),
    ] {
        let page = Dashboard::new(Some(with(value.clone()))).await;
        let steps = format!("openEdit('{IMSI}'); set('fMsisdn','491700000009'); await saveSub();");
        let Some(done) = page.run(&steps).await else {
            return;
        };
        let slices = done["table"][0][5].as_str().unwrap();
        assert!(slices.contains(&format!("{shown},")), "{slices}");
        let mut record = page.record();
        let numbers = vec![if saved {
            "491700000009"
        } else {
            "491700000001"
        }];
        let numbers: Bson = numbers.into();
        assert_eq!(record.get("msisdn"), Some(&numbers), "{value:?}");
        assert_eq!(session(&mut record, 0).get("secondary_auth"), Some(&value));
        let alerts = done["alerts"].to_string();
        assert_eq!(
            alerts.contains("session[0].secondary_auth"),
            !saved,
            "{alerts}"
        );
    }
}

/// The API says which member is wrong, for a create and an update.
#[tokio::test]
async fn a_member_that_the_core_cannot_read_is_refused_3930() {
    let page = Dashboard::new(None).await;
    let subscriber = |session: Value| {
        json!({ "imsi": IMSI, "security": { "k": K, "opc": OPC },
                "slice": [{ "sst": 1, "session": [session] }] })
    };
    let one = format!("/api/subscribers/{IMSI}");
    let good = || subscriber(json!({ "name": "a", "type": 1 }));
    let set = |pointer: &str, value: Value| {
        let mut of = good();
        let (outer, member) = pointer.rsplit_once('/').unwrap();
        of.pointer_mut(outer).unwrap()[member] = value;
        of
    };
    let in_session = |member: &str, value| set(&format!("/slice/0/session/0/{member}"), value);
    let rate = |value: Value, unit: Value| {
        in_session(
            "ambr",
            json!({ "downlink": { "value": value, "unit": unit } }),
        )
    };
    for (wrong, says) in [
        (in_session("type", json!(6)), "slice[0].session[0].type"),
        (
            in_session("type", json!("VALUE")),
            "slice[0].session[0].type",
        ),
        (
            in_session("name", json!("VALUE <b>")),
            "slice[0].session[0].name",
        ),
        (
            in_session("name", json!("-VALUE")),
            "slice[0].session[0].name",
        ),
        (
            in_session("name", json!("a..VALUE")),
            "slice[0].session[0].name",
        ),
        (in_session("name", json!(" ")), "slice[0].session[0].name"),
        (in_session("name", json!(null)), "slice[0].session[0].name"),
        (
            in_session("qos", json!({ "index": "VALUE" })),
            "session[0].qos.index",
        ),
        (
            in_session("qos", json!({ "arp": "VALUE" })),
            "session[0].qos.arp",
        ),
        (
            in_session("secondary_auth", json!("VALUE")),
            "slice[0].session[0].secondary_auth",
        ),
        (
            in_session("secondary_auth", json!(1)),
            "slice[0].session[0].secondary_auth",
        ),
        (rate(json!(-1), json!(3)), "ambr.downlink.value"),
        (rate(json!(1), json!(5)), "ambr.downlink.unit"),
        (rate(json!(1.5), json!(3)), "ambr.downlink.value"),
        (
            rate(json!(3_000_000_000u64), json!(0)),
            "ambr.downlink.value",
        ),
        (rate(json!(null), json!(3)), "ambr.downlink.value"),
        (set("/slice/0/sst", json!(256)), "slice[0].sst"),
        (set("/slice/0/sst", json!(null)), "slice[0].sst"),
        (set("/slice/0/sd", json!("VALUE0")), "slice[0].sd"),
        (set("/slice/0/sd", json!(7)), "slice[0].sd"),
        (set("/slice/0/session", json!("VALUE")), "slice[0].session"),
        (set("/slice", json!("VALUE")), "slice"),
        (set("/ambr", json!("VALUE")), "ambr"),
        (set("/msisdn", json!(["VALUE"])), "msisdn"),
        (set("/msisdn", json!(["+49"])), "msisdn"),
        (set("/msisdn", json!([4917])), "msisdn"),
        (set("/imsi", json!("VALUE")), "imsi"),
        (set("/imsi", json!(["VALUE"])), "imsi"),
        (set("/security/k", json!("VALUE")), "security.k"),
        (
            set("/security/opc", json!({ "a": "VALUE" })),
            "security.opc",
        ),
        (set("/security/op", json!("VALUE")), "security.op"),
        (set("/security/amf", json!("VALUE")), "security.amf"),
        (set("/security/sqn", json!("VALUE")), "security.sqn"),
        (json!("VALUE"), "JSON object"),
        (json!(["VALUE"]), "JSON object"),
    ] {
        for (method, path) in [("POST", "/api/subscribers"), ("PUT", one.as_str())] {
            let (status, body) = page.send(method, path, wrong.clone()).await;
            assert_eq!(status, 400, "{method} {wrong}: {body}");
            assert!(body.contains(says), "{method} {wrong}: {body}");
            assert!(!body.contains("VALUE"), "{method} {wrong}: {body}");
        }
    }
    // The old name of the page for the type: only an update can be without one.
    let misspelt = subscriber(json!({ "name": "a", "session_type": 1 }));
    let (status, body) = page.send("POST", "/api/subscribers", misspelt).await;
    assert_eq!((status, body.contains("type")), (400, true), "{body}");
    assert!(page.record.lock().unwrap().is_none());
}

/// An update is for the subscriber of the path, leaves what it does not have (#3988), and takes
/// the OPc of a subscriber that gets an OP.
#[tokio::test]
async fn an_update_leaves_what_it_does_not_have_3930() {
    let page = Dashboard::new(Some(full_record())).await;
    let mut expected = page.record();
    let one = format!("/api/subscribers/{IMSI}");
    let mut update = json!({ "imsi": "999700000000002", "security": { "k": NEW_K, "op": OPC } });
    let (status, body) = page.send("PUT", &one, update.clone()).await;
    assert_eq!((status, body.contains("imsi")), (400, true), "{body}");
    assert_eq!(page.record(), expected);

    update["imsi"] = json!(IMSI);
    let (status, body) = page.send("PUT", &one, update).await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("sqn"), "{body}");
    let security = expected.get_document_mut("security").unwrap();
    security.remove("opc");
    security.extend(doc! { "k": NEW_K, "op": OPC });
    assert_eq!(page.record(), expected);

    // What it has is taken, an empty list too.
    let update = json!({ "imsi": IMSI, "security": { "amf": "" }, "msisdn": [], "slice": [] });
    let (status, body) = page.send("PUT", &one, update).await;
    assert_eq!(status, 200, "{body}");
    let security = expected.get_document_mut("security").unwrap();
    security.insert("amf", "8000");
    expected.extend(doc! { "msisdn": [], "slice": [] });
    assert_eq!(page.record(), expected);
}

/// #3988: a new subscriber has no `slice` and no `msisdn` when the request has none.
#[tokio::test]
async fn a_new_subscriber_has_no_empty_lists_3988() {
    let page = Dashboard::new(None).await;
    let new = json!({ "imsi": IMSI, "security": { "k": NEW_K, "opc": OPC } });
    let (status, body) = page.send("POST", "/api/subscribers", new).await;
    assert_eq!(status, 201, "{body}");
    let record = page.record();
    assert!(!record.contains_key("slice") && !record.contains_key("msisdn"));
    let security = record.get_document("security").unwrap();
    assert_eq!(security.get_str("amf"), Ok("8000"));
    assert!(record.contains_key("ambr"));
    let read = page
        .send("GET", &format!("/api/subscribers/{IMSI}"), json!(null))
        .await;
    let read: serde_json::Value = serde_json::from_str(&read.1).unwrap();
    assert_eq!((&read["slice"], &read["msisdn"]), (&json!([]), &json!([])));
}

/// What the UDR keeps about the slices of a subscriber, and the HSS about the registration in
/// the IMS, goes with the subscriber, and only then.
#[test]
fn the_kept_slices_go_with_the_subscriber_3971() {
    for deleted in [0, 1] {
        let store = FakeMongo::start(move |command| {
            let is_delete = command.contains_key("delete");
            is_delete.then(|| doc! { "ok": 1, "n": deleted })
        });
        let of = Store::connect(&store.uri("")).expect("connects");
        let done = db_delete_subscriber(&of.collection("subscribers"), "001010000003971");
        assert_eq!(done.expect("answered"), deleted == 1);
        let commands = store.commands();
        for kept in ["given_slices", "ims_registrations"] {
            let of_it = commands
                .iter()
                .filter(|c| c.get_str("delete") == Ok(kept))
                .map(|c| c.get_array("deletes").expect("one")[0].as_document());
            let of_it: Vec<_> = of_it
                .map(|one| {
                    one.expect("one")
                        .get_document("q")
                        .expect("a filter")
                        .clone()
                })
                .collect();
            let wanted = vec![doc! { "_id": "imsi-001010000003971" }; deleted as usize];
            assert_eq!(of_it, wanted, "{kept}");
        }
    }
}
