//! The report at the NSSF, against a stand-in for the NSSF.

use super::*;
use crate::context::{PlmnId, Tai5gs};
use nextgcore_sbi::message::SbiResponse;
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::{sbi_server_on_free_port, use_dev_profile};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const S1: SNssai = SNssai { sst: 1, sd: None };
const S2: SNssai = SNssai {
    sst: 2,
    sd: Some(0xA),
};

fn served(tac: u32, slices: &[SNssai], groups: &[(u8, &[SNssai])]) -> ServedArea {
    ServedArea {
        area: Tai5gs {
            plmn_id: PlmnId::new("001", "01"),
            tac,
        },
        slices: slices.to_vec(),
        groups: groups.iter().map(|(id, s)| (*id, s.to_vec())).collect(),
    }
}

/// An NSSF that answers with a status, and what it got: method, path, body.
struct Nssf {
    _server: SbiServer,
    at: Producer,
    status: Arc<Mutex<u16>>,
    got: Arc<Mutex<Vec<(String, String, Value)>>>,
}

impl Nssf {
    async fn start() -> Self {
        use_dev_profile();
        let status = Arc::new(Mutex::new(200));
        let got: Arc<Mutex<Vec<(String, String, Value)>>> = Arc::default();
        let (answers, sink) = (Arc::clone(&status), Arc::clone(&got));
        let (server, addr) = sbi_server_on_free_port(move |request: SbiRequest| {
            let body = request.http.content.as_deref().unwrap_or_default();
            sink.lock().expect("sink").push((
                request.header.method.to_string(),
                request.header.uri.clone(),
                serde_json::from_str(body).unwrap_or_default(),
            ));
            let status = *answers.lock().expect("status");
            async move { SbiResponse::with_status(status) }
        })
        .await;
        Self {
            _server: server,
            at: Producer::At("127.0.0.1".to_string(), addr.port()),
            status,
            got,
        }
    }

    fn answers(&self, status: u16) {
        *self.status.lock().expect("status") = status;
    }

    fn got(&self) -> Vec<(String, String, Value)> {
        std::mem::take(&mut *self.got.lock().expect("sink"))
    }

    /// Whether the report changed what this NSSF knows, and the methods it got.
    async fn after(
        &self,
        ours: &mut Report,
        served: &[ServedArea],
        now: Instant,
    ) -> (bool, Vec<String>) {
        let find = || async { Ok(self.at.clone()) };
        let is_changed = ours.maintain(served, "amf-3716", now, find).await;
        let methods = self.got().into_iter().map(|(method, _, _)| method);
        (is_changed, methods.collect())
    }
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn nothing() -> (bool, Vec<String>) {
    (false, vec![])
}

/// It got one request, which changed what it knows, or not.
fn sent(method: &str, is_changed: bool) -> (bool, Vec<String>) {
    (is_changed, vec![method.to_string()])
}

/// The document has an entry for each area with a slice, and the groups of those with groups.
#[test]
fn the_document_follows_the_schema() {
    let areas = [
        served(1, &[S1, S2], &[(7, &[S2]), (9, &[S1, S2])]),
        served(2, &[], &[]),
        served(0xABCDEF, &[S1], &[]),
    ];
    let tai = |tac: &str| json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": tac });
    let (s1, s2) = (json!({ "sst": 1 }), json!({ "sst": 2, "sd": "00000A" }));
    let mut got = document(&areas).expect("a document").to_string();
    got.make_ascii_lowercase();
    let wanted = json!({
        "supportedNssaiAvailabilityData": [
            {
                "tai": tai("000001"),
                "supportedSnssaiList": [s1, s2],
                "nsagInfos": [
                    { "nsagIds": [7], "snssaiList": [s2] },
                    { "nsagIds": [9], "snssaiList": [s1, s2] },
                ],
            },
            { "tai": tai("abcdef"), "supportedSnssaiList": [s1] },
        ],
        "supportedFeatures": "5",
    });
    let wanted = wanted.to_string().to_ascii_lowercase();
    assert_eq!(got, wanted);
    assert_eq!(document(&areas[1..2]), None);
    assert_eq!(document(&[]), None);
}

/// The NSSF is told once, again when something changed and after five minutes, and that it is
/// over when the AMF ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nssf_is_told_what_changed() {
    let nssf = Nssf::start().await;
    let (mut ours, start) = (Report::default(), Instant::now());
    let one = [served(1, &[S1], &[])];
    let grouped = [served(1, &[S1], &[(7, &[S1])])];
    assert_eq!(nssf.after(&mut ours, &[], start).await, nothing());

    let find = || async { Ok(nssf.at.clone()) };
    assert!(ours.maintain(&one, "amf-3716", start, find).await);
    let got = nssf.got();
    let [(method, path, body)] = &got[..] else {
        panic!("{got:?}");
    };
    let ours_there = format!("{PATH}/amf-3716");
    assert_eq!((&method[..], &path[..]), ("PUT", &*ours_there));
    assert_eq!(Some(body), document(&one).as_ref());

    for (at, areas, expected) in [
        (299, &one, nothing()),
        // Perhaps it was started again. It knows the same then.
        (300, &one, sent("PUT", false)),
        (599, &one, nothing()),
        (599, &grouped, sent("PUT", true)),
        (600, &grouped, nothing()),
    ] {
        let got = nssf.after(&mut ours, areas, start + secs(at)).await;
        assert_eq!(got, expected, "{at}");
    }
    ours.make_again(start + secs(610));
    let got = nssf.after(&mut ours, &grouped, start + secs(610)).await;
    assert_eq!(got, sent("PUT", false), "the NSSF was started again");

    nssf.answers(204);
    ours.end().await;
    let [(method, path, _)] = &nssf.got()[..] else {
        panic!("one DELETE");
    };
    assert_eq!((&method[..], &path[..]), ("DELETE", &*ours_there));
    ours.end().await;
    assert_eq!(nssf.got(), []);
}

/// What a gNB serves no more is taken back after a minute, and what one serves more is told at
/// once. A gNB that is back in that time changes nothing. When there is no area left the report
/// is deleted: the list of areas in it cannot be empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gnb_that_is_away_for_a_moment_changes_nothing() {
    let nssf = Nssf::start().await;
    let (mut ours, start) = (Report::default(), Instant::now());
    let both = [
        served(1, &[S1, S2], &[(7, &[S1])]),
        served(2, &[S1], &[(8, &[S1])]),
    ];
    let first = [served(1, &[S1], &[])];
    let more = [served(1, &[S1], &[]), served(3, &[S2], &[(9, &[S2])])];
    let all = [both[0].clone(), both[1].clone(), more[1].clone()];
    let steps: [(u64, &[ServedArea], _, &[ServedArea]); 12] = [
        (0, &both, sent("PUT", true), &both),
        (10, &[], nothing(), &both),
        (59, &[], nothing(), &both),
        (59, &both, nothing(), &both),
        (100, &first, nothing(), &both),
        (110, &more, sent("PUT", true), &all),
        (118, &more, nothing(), &all),
        (119, &more, sent("PUT", true), &more),
        (130, &[], nothing(), &more),
        (178, &[], nothing(), &more),
        (179, &[], sent("DELETE", true), &[]),
        (190, &[], nothing(), &[]),
    ];
    for (at, areas, expected, known) in steps {
        let got = nssf.after(&mut ours, areas, start + secs(at)).await;
        assert_eq!(got, expected, "{at}");
        let sent = ours.sent.as_ref().map(|sent| sent.document.clone());
        assert_eq!(sent, document(known), "{at}");
    }
    let without = [served(1, &[], &[])];
    let got = nssf.after(&mut ours, &without, start + secs(200)).await;
    assert_eq!(got, nothing(), "an area without a slice");
}

/// A refused report is tried again later, seldom without the service, and so is the end of one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_report_is_tried_again() {
    let nssf = Nssf::start().await;
    let start = Instant::now();
    let one = [served(1, &[S1], &[])];
    for (status, wait) in [(403, 30), (503, 30), (404, 3600), (501, 3600)] {
        let mut ours = Report::default();
        nssf.answers(status);
        let (is_changed, got) = nssf.after(&mut ours, &one, start).await;
        assert_eq!((is_changed, got.len()), (false, 1), "{status}");
        nssf.answers(200);
        let early = nssf.after(&mut ours, &one, start + secs(wait - 1)).await;
        assert_eq!(early, nothing(), "{status}");
        assert!(
            nssf.after(&mut ours, &one, start + secs(wait)).await.0,
            "{status}"
        );

        nssf.answers(500);
        assert!(!nssf.after(&mut ours, &[], start + secs(3661)).await.0);
        nssf.answers(404);
        let later = nssf.after(&mut ours, &[], start + secs(3691)).await;
        assert_eq!(later, (true, vec!["DELETE".to_string()]), "it has nothing");
        assert!(ours.sent.is_none());
    }

    let mut ours = Report::default();
    let nowhere = || async { Err(SbiError::NfInstanceNotFound) };
    assert!(!ours.maintain(&one, "amf-3716", start, nowhere).await);
    let find = || async { Ok(nssf.at.clone()) };
    nssf.answers(200);
    assert!(
        !ours
            .maintain(&one, "amf-3716", start + secs(29), find)
            .await
    );
    assert!(
        ours.maintain(&one, "amf-3716", start + secs(30), find)
            .await
    );
}
