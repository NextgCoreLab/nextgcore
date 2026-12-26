//! #2966: the `PolicyDataChangeNotification` of TS 29.519 §5.4.2.11.

use super::*;

const BASE: &str = "/nudr-dr/v2/policy-data";

/// Wait until the callback `id` gets `body`. A change of `sm-data` is also told to the
/// subscription for the usage monitoring document below it, and the other way round, so
/// others may come before it.
async fn told(
    rx: &mut mpsc::UnboundedReceiver<(String, String)>,
    id: &str,
    body: serde_json::Value,
) {
    let mut others = Vec::new();
    let end = tokio::time::Instant::now() + Duration::from_secs(5);
    while let Ok(Some((to, told))) = tokio::time::timeout_at(end, rx.recv()).await {
        let told: serde_json::Value = serde_json::from_str(&told).expect("JSON");
        if to == format!("/cb/{id}") && told == body {
            return;
        }
        others.push((to, told));
    }
    panic!("{id} was not told {body}, but {others:?}");
}

/// Every policy data resource, with a body the API file allows and what its notification has
/// beside the `notifId`: written, changed by a PATCH where there is one, and deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_policy_data_resource_is_told_in_its_member_2966() {
    let (udr, client, listener, cb, mut rx) = start_udr_and_listener().await;
    let ue = "imsi-001010000002966";
    let slice = json!({ "01": { "snssai": { "sst": 1 } } });
    let plmn = json!({ "mcc": "001", "mnc": "012" });
    let sponsor = json!({ "sponsorId": "s-2966" });
    let bdt = json!({ "bdtRefId": "b-2966" });
    let whose = json!({ "ueId": ue });
    let usage = json!({ "ueId": ue, "usageMonId": "u-2966" });
    // (path, the members that say which resource it is, that of the document, the document,
    // whether it has a PATCH and a DELETE)
    let resources = [
        (
            format!("ues/{ue}/am-data"),
            &whose,
            "amPolicyData",
            json!({ "subscCats": ["a"] }),
            true,
            false,
        ),
        (
            format!("ues/{ue}/ue-policy-set"),
            &whose,
            "uePolicySet",
            json!({ "upsis": ["1"] }),
            true,
            false,
        ),
        (
            format!("ues/{ue}/sm-data"),
            &whose,
            "smPolicyData",
            json!({ "smPolicySnssaiData": slice }),
            true,
            false,
        ),
        (
            format!("ues/{ue}/sm-data/u-2966"),
            &usage,
            "usageMonData",
            json!({ "limitId": "u-2966" }),
            false,
            true,
        ),
        (
            "plmns/001012/ue-policy-set".into(),
            &json!({ "plmnId": plmn }),
            "plmnUePolicySet",
            json!({ "upsis": ["2"] }),
            true,
            false,
        ),
        (
            "sponsor-connectivity-data/s-2966".into(),
            &sponsor,
            "SponsorConnectivityData",
            json!({ "aspIds": ["x"] }),
            false,
            false,
        ),
        (
            "bdt-data/b-2966".into(),
            &bdt,
            "bdtData",
            json!({ "aspId": "x", "transPolicy": { "transPolicyId": 1 }, "bdtRefId": "b-2966" }),
            true,
            true,
        ),
    ];
    let mut subs = Vec::new();
    for (path, ..) in &resources {
        let id = path.replace('/', "_");
        let body = json!({
            "notificationUri": format!("http://127.0.0.1:{cb}/cb/{id}"),
            "notifId": id,
            "monitoredResourceUris": [format!("http://udr{BASE}/{path}")],
        });
        let to = format!("{BASE}/subs-to-notify");
        let resp = client.post_json(&to, &body).await.unwrap();
        assert_eq!(resp.status, 201);
        subs.push(resp.http.get_header("Location").unwrap().clone());
    }
    for (path, whose, member, doc, patch, delete) in resources {
        let id = path.replace('/', "_");
        let uri = format!("{BASE}/{path}");
        let holds = |doc: &serde_json::Value| {
            let mut item = whose.clone();
            item["notifId"] = json!(id);
            item[member] = doc.clone();
            json!([item])
        };
        assert_eq!(client.put_json(&uri, &doc).await.unwrap().status, 201);
        told(&mut rx, &id, holds(&doc)).await;
        if member == "SponsorConnectivityData" {
            let changed = json!({ "aspIds": ["x", "y"] });
            let resp = client.put_json(&uri, &changed).await.unwrap();
            assert!(resp.is_success());
            told(&mut rx, &id, holds(&changed)).await;
        }
        if patch {
            let mut changed = doc.clone();
            changed["suppFeat"] = json!("1");
            let merge = json!({ "suppFeat": "1" });
            assert!(client.patch_json(&uri, &merge).await.unwrap().is_success());
            told(&mut rx, &id, holds(&changed)).await;
            assert!(client.patch_json(&uri, &merge).await.unwrap().is_success());
            let mut more = told_within(&mut rx, Duration::from_millis(300)).await;
            more.retain(|(to, _)| *to == format!("/cb/{id}"));
            assert_eq!(more, [], "{path}: nothing changed");
        }
        if delete {
            assert_eq!(client.delete(&uri).await.unwrap().status, 204);
            let gone = json!([{ "delResources": [uri], "notifId": id }]);
            told(&mut rx, &id, gone).await;
        }
    }
    for sub in subs {
        assert_eq!(client.delete(&sub).await.unwrap().status, 204);
    }
    udr.stop().await.expect("stop");
    listener.stop().await.expect("stop");
}
