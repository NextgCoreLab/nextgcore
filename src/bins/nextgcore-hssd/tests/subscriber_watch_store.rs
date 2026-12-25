//! The subscriber watch with a store that stops answering. In a program of its own, because the
//! store is one for the process and the other tests of hssd expect none.

use nextgcore_dbi::{fake_mongo::FakeMongo, mongodb::bson::doc, mongodb::bson::Document};

/// #2930: the store stops answering in the middle of a read, at the next batch or at the read
/// of one subscriber. The subscribers that were not read are not taken for deleted ones, which
/// would get a Cancel Location each.
#[test]
fn a_read_that_ends_early_is_no_view_2930() {
    let next_batch = |c: &Document| c.contains_key("getMore");
    let one = |c: &Document| {
        c.get_document("filter")
            .is_ok_and(|f| !f.contains_key("mme_host"))
    };
    for hangs in [next_batch, one] {
        let store = FakeMongo::start(move |command: &Document| {
            if hangs(command) {
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
            let first = doc! { "imsi": "001010000002930", "mme_host": "mme1", "slice": [] };
            Some(doc! { "ok": 1, "cursor": {
            "id": 7_i64, "ns": "nextgcore.subscribers", "firstBatch": vec![first] } })
        });
        nextgcore_dbi::nextgcore_dbi_init(&store.uri("socketTimeoutMS=300")).unwrap();
        let view = nextgcore_hssd::subscriber_watch::read_current_view();
        nextgcore_dbi::nextgcore_dbi_final();
        assert!(view.unwrap_err().contains("did not answer"));
    }
}
