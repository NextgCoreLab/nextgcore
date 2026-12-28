//! #2813: the SMF of a new PDU session, against a stand-in NRF. In a process of its own, as the
//! discovery cache is one for the process.

use nextgcore_amfd::context::{PlmnId, SNssai, Tai5gs};
use nextgcore_amfd::sbi_path::{call_smf_create_sm_context, SbiError, SmContextIdentity};
use nextgcore_amfd::smf_selection::{select, SessionToServe};
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::{down_port, sbi_server_on_free_port};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

fn session(sst: u8, dnn: &str) -> SessionToServe {
    SessionToServe {
        s_nssai: SNssai {
            sst,
            sd: Some(0x0000AB),
        },
        dnn: Some(dnn.to_string()),
        tai: Tai5gs {
            plmn_id: PlmnId::new("999", "70"),
            tac: 0x10,
        },
        non_3gpp: false,
        instances: Vec::new(),
        nrfs: Vec::new(),
    }
}

/// An SMF for "internet" in the slice `sst`-0000ab, with the `priority` of its SmfInfo.
fn smf(id: &str, port: u16, sst: u8, priority: u16) -> Value {
    json!({
        "nfInstanceId": id, "nfType": "SMF", "nfStatus": "REGISTERED",
        "ipv4Addresses": ["127.0.0.1"],
        "smfInfo": {
            "sNssaiSmfInfoList": [{ "sNssai": { "sst": sst, "sd": "0000ab" },
                                    "dnnSmfInfoList": [{ "dnn": "internet" }] }],
            "priority": priority,
        },
        "nfServices": [{
            "serviceInstanceId": "1", "serviceName": "nsmf-pdusession",
            "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }],
        }],
    })
}

#[tokio::test]
async fn the_nrf_is_asked_for_an_smf_that_serves_the_session_2813() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    let listed: Arc<Mutex<Vec<Value>>> = Arc::default();
    let asked: Arc<Mutex<Vec<SbiRequest>>> = Arc::default();
    let (answer, sink) = (Arc::clone(&listed), Arc::clone(&asked));
    let (_nrf, nrf) = sbi_server_on_free_port(move |request: SbiRequest| {
        let mut profiles = answer.lock().expect("listed").clone();
        let status = if profiles.is_empty() { 503 } else { 200 };
        if request.http.params.get("dnn").is_some_and(|d| d == "late") {
            profiles.clear();
        }
        sink.lock().expect("asked").push(request);
        async move {
            let result = json!({ "validityPeriod": 3600, "nfInstances": profiles });
            SbiResponse::with_status(status).with_body(result.to_string(), "application/json")
        }
    })
    .await;
    let ctx = global_context();
    ctx.set_nrf_uri(format!("http://{nrf}")).await;
    ctx.clear_nf_instances().await;
    nextgcore_amfd::sbi_path::register_rediscovery_hook();
    let port_of = |found: Result<nextgcore_amfd::smf_selection::SelectedSmf, SbiError>| {
        found
            .map(|smf| smf.endpoint().expect("found here").1)
            .map_err(|e| e.to_string())
    };

    // No SMF is known, and none comes from the NRF: the configured one.
    std::env::set_var("SMF_SBI_ADDR", "127.0.0.1");
    std::env::set_var("SMF_SBI_PORT", "4001");
    assert_eq!(
        port_of(select(session(1, "internet"), false).await),
        Ok(4001)
    );
    let query = asked.lock().expect("asked").remove(0).http.params;
    let param = |name: &str| query.get(name).map(String::as_str);
    let json_param = |name: &str| serde_json::from_str::<Value>(param(name).expect(name)).ok();
    assert_eq!(param("target-nf-type"), Some("SMF"));
    assert_eq!(param("dnn"), Some("internet"));
    assert_eq!(param("access-type"), None);
    assert_eq!(
        json_param("snssais"),
        Some(json!([{ "sst": 1, "sd": "0000ab" }]))
    );
    let tai = json!({ "plmnId": { "mcc": "999", "mnc": "70" }, "tac": "000010" });
    assert_eq!(json_param("tai"), Some(tai));

    // Two that serve it, and one of another slice. The priority of the SmfInfo decides.
    let dead = down_port();
    *listed.lock().expect("listed") = vec![
        smf("smf-low", 4003, 1, 9),
        smf("smf-high", dead.port(), 1, 1),
        smf("smf-other", 4004, 2, 0),
    ];
    let port = dead.port();
    // Equal ones of the cache come in any order, so one look proves little.
    for _ in 0..20 {
        assert_eq!(
            port_of(select(session(1, "internet"), false).await),
            Ok(port)
        );
    }
    asked.lock().expect("asked").clear();
    assert_eq!(
        port_of(select(session(2, "internet"), false).await),
        Ok(4004)
    );
    assert!(asked.lock().expect("asked").is_empty(), "it is known");

    // Known SMFs, and none for it: the NRF is asked, and the configured one is not used.
    // For a slice of which none is known it is asked once more, for any DNN.
    let none = [
        (session(1, "ims"), true, 1),
        (session(3, "internet"), false, 2),
    ];
    for (session, dnn, times) in none {
        let error = select(session, false).await.expect_err("none");
        assert!(
            matches!(error, SbiError::NoSmfServes { dnn: d } if d == dnn),
            "{error}"
        );
        assert_eq!(asked.lock().expect("asked").drain(..).count(), times);
    }

    // The only one of the slice does not serve the DNN, and comes with that second question.
    listed
        .lock()
        .expect("listed")
        .push(smf("smf-4", 4005, 4, 0));
    let error = select(session(4, "late"), false).await.expect_err("none");
    assert!(
        matches!(error, SbiError::NoSmfServes { dnn: true }),
        "{error}"
    );
    let second = asked.lock().expect("asked").pop().expect("asked");
    assert!(!second.http.params.contains_key("dnn"));

    // The NRF does not answer: that is not a refusal, as it may know one.
    let listed_before = std::mem::take(&mut *listed.lock().expect("listed"));
    let error = select(session(3, "internet"), false).await;
    assert!(
        matches!(error, Err(SbiError::NfInstanceNotFound)),
        "{error:?}"
    );
    *listed.lock().expect("listed") = listed_before;

    // The selected SMF cannot be reached. The request goes to no SMF of another slice, but to
    // one that serves the session.
    let creates: Arc<Mutex<u32>> = Arc::default();
    let count = Arc::clone(&creates);
    let (_other, other) = sbi_server_on_free_port(move |_: SbiRequest| {
        *count.lock().expect("creates") += 1;
        async { SbiResponse::with_status(403) }
    })
    .await;
    for (sst_of_other, expected) in [(2, 0), (1, 1)] {
        ctx.clear_nf_instances().await;
        ctx.clear_endpoint_failure("127.0.0.1", port);
        *listed.lock().expect("listed") = vec![
            smf("smf-dead", port, 1, 1),
            smf("smf-live", other.port(), sst_of_other, 9),
        ];
        let selected = select(session(1, "internet"), false).await.expect("one");
        assert_eq!(selected.endpoint().expect("found here").1, port);
        let identity = SmContextIdentity::default();
        let n1 = [0x2E, 5, 1, 0xC1, 0xFF, 0xFF];
        let slice = (1, Some(0xAB));
        let dnn = Some("internet");
        call_smf_create_sm_context(&selected, 5, slice.0, slice.1, dnn, &n1, false, &identity)
            .await
            .expect_err("dead, or 403");
        assert_eq!(
            *creates.lock().expect("creates"),
            expected,
            "sst {sst_of_other}"
        );
    }
}
