//! #3117: a broadcast session has a context at one AMF of each set that serves its area,
//! through the SBI handler and against stand-in AMFs.

use crate::n4mb_change_test::{area, containers, has_tunnels, json_of, patch};
use crate::n4mb_change_test::{response_transfer, tunnel};
use crate::n4mb_restore_test::{wait, with_mb_upf};
use crate::n4mb_session_test::{create, send, NEF};
use crate::{mbsmf_self, namf_client};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::SbiServer;
use nextgcore_sbi::test_support::sbi_server_on_free_port;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

/// What the AMFs have received, each with the number of the AMF.
type Received = Arc<Mutex<Vec<(u8, SbiRequest)>>>;

/// The AMF `n`: it creates the context `ctx-n`, and its NG-RAN node `n` names a tunnel.
async fn amf(n: u8, info: Value, log: Received) -> (SbiServer, Value) {
    let (server, addr) = sbi_server_on_free_port(move |r: SbiRequest| {
        let create = r.header.uri.ends_with("/mbs-contexts");
        log.lock().unwrap().push((n, r));
        async move {
            if !create {
                return SbiResponse::with_status(204);
            }
            let gnb = format!("{n:06}");
            let entry = ("MBS_SES_RSP", gnb.as_str(), response_transfer(n, n));
            let (list, parts) = containers(&[entry]);
            let answer = json!({ "mbsContextRef": format!("ctx-{n}"), "n2MbsSmInfoList": list });
            let rsp = SbiResponse::with_status(201).with_json_body(&answer);
            parts.into_iter().fold(rsp.unwrap(), SbiResponse::with_part)
        }
    })
    .await;
    let endpoint = json!({ "ipv4Address": "127.0.0.1", "port": addr.port() });
    let service = json!({ "serviceName": "namf-mbs-bc", "ipEndPoints": [endpoint] });
    let id = format!("cccccccc-3117-4000-8000-{n:012}");
    let profile = json!({ "nfInstanceId": id, "priority": n, "amfInfo": info,
                          "nfServices": [service] });
    (server, profile)
}

fn info(set: &str, of_area: Value) -> Value {
    let plmn = json!({ "mcc": "001", "mnc": "01" });
    let mut info = json!({ "amfRegionId": "01", "amfSetId": set,
                           "guamiList": [{ "plmnId": plmn, "amfId": "010041" }] });
    info["taiList"] = of_area["taiList"].clone();
    info
}

/// The AMFs that got requests with `method` and a path with `part`, in the order of their
/// numbers.
fn asked(log: &Received, method: &str, part: &str) -> Vec<u8> {
    let log = log.lock().unwrap();
    let matching = |r: &SbiRequest| r.header.method == method && r.header.uri.contains(part);
    let mut amfs: Vec<u8> = log
        .iter()
        .filter(|(_, r)| matching(r))
        .map(|(n, _)| *n)
        .collect();
    amfs.sort_unstable();
    amfs
}

async fn released_by(n: u8) {
    let token = {
        let ctx = mbsmf_self();
        let ctx = ctx.read().unwrap();
        let contexts = ctx.amf_contexts_of(ctx.all_sessions()[0].id);
        let of_amf = contexts
            .iter()
            .find(|c| c.context_ref == format!("ctx-{n}"));
        of_amf.expect("a context").notify_token.clone()
    };
    let uri = format!("{}/{token}", namf_client::AMF_NOTIFY_PREFIX);
    let body = json!({ "mbsSessionId": {}, "releasedInd": true });
    let request = SbiRequest::post(uri).with_json_body(&body).unwrap();
    let rsp = crate::mbsmf_sbi_request_handler(request).await;
    assert_eq!(rsp.status, 204, "{:?}", rsp.http.content);
}

/// The create goes to one AMF of each set with an AMF for the area. An AMF that releases its
/// context takes its own NG-RAN nodes only. A larger area goes to the AMFs that have the
/// session as an update and to the others as a create. The release ends every context.
#[tokio::test]
async fn each_amf_set_of_the_area_gets_the_session_3117() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let log = Received::default();
    let mut servers = Vec::new();
    let mut profiles = Vec::new();
    for (n, set, tac) in [
        (1, "001", "000001"),
        (2, "001", "000001"),
        (3, "002", "000001"),
        (4, "003", "000002"),
    ] {
        let (server, profile) = amf(n, info(set, area(tac)), log.clone()).await;
        servers.push(server);
        profiles.push(profile);
    }
    let (_nrf, nrf) = sbi_server_on_free_port(move |_| {
        let found = json!({ "nfInstances": profiles });
        async move {
            SbiResponse::with_status(200)
                .with_json_body(&found)
                .unwrap()
        }
    })
    .await;

    let test = with_mb_upf(|upf, _| async move {
        let ctx = mbsmf_self();
        ctx.read()
            .unwrap()
            .set_amf_notify_base("http://127.0.0.1:1");
        let more = json!({ "mbsServiceArea": area("000001"), "snssai": { "sst": 1 } });
        let rsp = create("311701", "BROADCAST", more).await;
        assert_eq!(rsp.status, 201, "{:?}", rsp.http.content);
        let session = rsp.http.get_header("location").unwrap().to_string();
        has_tunnels(&upf, &[tunnel(1, 1), tunnel(3, 3)]).await;
        assert_eq!(asked(&log, "POST", "/mbs-contexts"), [1, 3]);

        released_by(3).await;
        has_tunnels(&upf, &[tunnel(1, 1)]).await;

        let mut larger = area("000001");
        larger["taiList"]
            .as_array_mut()
            .unwrap()
            .push(area("000002")["taiList"][0].clone());
        log.lock().unwrap().clear();
        let operation = json!([{ "op": "replace", "path": "/mbsServiceArea", "value": larger }]);
        assert_eq!(patch(&session, operation).await.status, 204);
        has_tunnels(&upf, &[tunnel(1, 1), tunnel(3, 3), tunnel(4, 4)]).await;
        wait(|| asked(&log, "POST", "/mbs-contexts").len() >= 3).await;
        assert_eq!(asked(&log, "POST", "/update"), [1]);
        for (n, r) in log.lock().unwrap().iter() {
            assert_eq!(json_of(r)["mbsServiceArea"], larger, "AMF {n}");
        }
        assert_eq!(asked(&log, "POST", "/mbs-contexts"), [1, 3, 4]);

        assert_eq!(send(SbiRequest::delete(session), NEF).await.status, 204);
        wait(|| asked(&log, "DELETE", "/ctx-").len() >= 3).await;
        assert_eq!(asked(&log, "DELETE", "/ctx-"), [1, 3, 4]);
    });
    let nrf = format!("http://{nrf}");
    namf_client::TEST_NRF_URI.scope(nrf, test).await;
}
