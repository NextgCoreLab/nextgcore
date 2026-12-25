//! #2873: the UsageMonData resources (TS 29.519 §5.2.6) and `umData` of the SmPolicyData are
//! the same data.

use super::*;

/// Both ways, through the real router: PUT, PATCH and DELETE of the one are seen in the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_usage_of_a_ue_is_in_its_sm_policy_data_2873() {
    let (udr, client, listener, _, _rx) = start_udr_and_listener().await;
    let sm = "/nudr-dr/v2/policy-data/ues/imsi-001010000002873/sm-data";
    let of = |id: &str| format!("{sm}/{id}");
    let left =
        |id: &str, octets: u64| json!({ "limitId": id, "allowedUsage": { "totalVolume": octets } });
    let slices = json!({ "01": {
        "snssai": { "sst": 1 },
        "smPolicyDnnData": { "internet": { "dnn": "internet" } },
    }});
    let read = |path: String| {
        let client = &client;
        async move { json_of(&client.get(&path).await.expect("GET")) }
    };

    let limits = json!({ "a": { "limitId": "a", "usageLimit": { "totalVolume": 9 } } });
    let provisioned = json!({ "smPolicySnssaiData": slices, "umDataLimits": limits });
    assert_eq!(client.put_json(sm, &provisioned).await.unwrap().status, 201);
    assert_eq!(read(sm.into()).await, provisioned, "nothing used yet");

    let put = client.put_json(&of("a"), &left("a", 5)).await.unwrap();
    assert_eq!(put.status, 201);
    let put = client.put_json(&of("a"), &left("a", 4)).await.unwrap();
    assert_eq!(put.status, 204);
    let filtered = format!("{sm}?snssai=%7B%22sst%22%3A1%7D&dnn=internet");
    assert_eq!(read(filtered).await["umData"], json!({ "a": left("a", 4) }));

    // A PATCH creates, changes and removes resources, and leaves the others.
    let patch =
        json!({ "umData": { "b": left("b", 7), "a": { "allowedUsage": { "totalVolume": 3 } } } });
    assert_eq!(client.patch_json(sm, &patch).await.unwrap().status, 204);
    assert_eq!(read(of("a")).await, left("a", 3));
    assert_eq!(read(of("b")).await, left("b", 7));
    let patch = json!({ "umData": { "a": null } });
    assert_eq!(client.patch_json(sm, &patch).await.unwrap().status, 204);
    assert_eq!(client.get(&of("a")).await.unwrap().status, 404);
    assert_eq!(
        read(sm.into()).await["umData"],
        json!({ "b": left("b", 7) })
    );

    // What is provisioned anew does not give the used volume back.
    assert_eq!(client.put_json(sm, &provisioned).await.unwrap().status, 204);
    assert_eq!(read(of("b")).await, left("b", 7));

    // Refused, and nothing is changed.
    for (body, cause) in [
        (json!({}), "MANDATORY_IE_MISSING"),
        (json!({ "limitId": "a" }), "MANDATORY_IE_INCORRECT"),
        (json!([1]), "INVALID_MSG_FORMAT"),
    ] {
        let resp = client.put_json(&of("b"), &body).await.unwrap();
        assert_eq!(
            (resp.status, &json_of(&resp)["cause"]),
            (400, &json!(cause))
        );
    }
    let patch = json!({ "suppFeat": "1", "umData": { "c": { "umLevel": "SESSION_LEVEL" } } });
    assert_eq!(client.patch_json(sm, &patch).await.unwrap().status, 400);
    let now = read(sm.into()).await;
    assert_eq!(
        (&now["suppFeat"], &now["umData"]),
        (&json!(null), &json!({ "b": left("b", 7) }))
    );

    assert_eq!(client.delete(&of("b")).await.unwrap().status, 204);
    assert_eq!(read(sm.into()).await, provisioned);
    udr.stop().await.expect("stop");
    listener.stop().await.expect("stop");
}

/// A document stored by an earlier release has `umData` of its own: it is served, and a
/// changed or deleted resource does not come back out of it.
#[test]
fn the_usage_in_a_stored_document_counts_until_its_resource_changes_2873() {
    let ds = nextgcore_udrd::data_store::store();
    let ue = "imsi-0010100000028731";
    ds.policy_sm_put(
        ue,
        json!({ "umData": { "a": { "limitId": "a" }, "b": { "limitId": "b" } } }),
    );
    assert_eq!(ds.usage_mon(ue).len(), 2);
    assert!(ds.usage_mon_set(
        ue,
        "a",
        Some(json!({ "limitId": "a", "umLevel": "SESSION_LEVEL" }))
    ));
    assert_eq!(ds.usage_mon(ue)["a"]["umLevel"], "SESSION_LEVEL");
    assert!(ds.usage_mon_set(ue, "a", None));
    assert!(ds.usage_mon_set(ue, "b", None));
    assert!(ds.usage_mon(ue).is_empty());
    assert!(!ds.usage_mon_set(ue, "b", None), "gone already");
    // Another UE whose SUPI starts the same has its own.
    ds.usage_mon_set(
        "imsi-00101000002873123",
        "a",
        Some(json!({ "limitId": "a" })),
    );
    assert!(ds.usage_mon("imsi-0010100000287312").is_empty());
}
