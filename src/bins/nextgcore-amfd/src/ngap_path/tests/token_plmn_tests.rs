//! #3286: an AMF that serves several PLMNs asks the AUSF for a UE with the access token of the
//! UE's serving PLMN. The token client is one for the whole process, so
//! [`in_a_process_of_its_own_3286`] runs alone in one.

use std::sync::Mutex;

use nextgcore_sbi::delegated::{Factor, Producer, Wanted};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::test_support::divided::Peer;
use nextgcore_sbi::types::{NfType, SbiServiceType};
use nextgcore_sbi::uri_encode::decode_form_value;
use serde_json::json;

use super::connection_end_tests::{rig, uplink, ASSOC};
use super::plain_5gmm_gate_tests::{authentication_response, hxres_star, RAND};
use super::unconfirmed_identity_tests::{as_itself, Rig};
use super::*;

#[tokio::test]
async fn the_ausf_gets_the_token_of_the_serving_plmn_3286() {
    let run = tokio::task::spawn_blocking(|| {
        let test = "ngap_path::tests::token_plmn_tests::in_a_process_of_its_own_3286";
        std::process::Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", test, "--ignored", "--nocapture"])
            .env("NEXTGCORE_SBI_PROFILE", "dev")
            .output()
            .expect("it runs")
    })
    .await
    .unwrap();
    let out = String::from_utf8_lossy(&run.stdout);
    let err = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{out}{err}");
    assert!(out.contains("1 passed"), "{out}");
}

/// The path of each request to the AUSF, with the token that came with it.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// An NRF whose tokens say which PLMNs were named for them, and the AUSF.
async fn nrf_and_ausf() -> (Peer, Seen) {
    let seen = Seen::default();
    let sink = seen.clone();
    let peer = Peer::start(move |request: &SbiRequest| {
        let answer = |status, body: serde_json::Value| {
            SbiResponse::with_status(status)
                .with_json_body(&body)
                .unwrap()
        };
        let uri = request.header.uri.as_str();
        if uri.contains("/oauth2/token") {
            let form = request.http.content.clone().unwrap_or_default();
            let field = |name: &str| {
                let mut fields = form.split('&').filter_map(|f| f.split_once('='));
                let value = fields.find(|(n, _)| *n == name)?.1;
                let plmn: serde_json::Value =
                    serde_json::from_str(&decode_form_value(value)).ok()?;
                Some(format!(
                    "{}-{}",
                    plmn["mcc"].as_str()?,
                    plmn["mnc"].as_str()?
                ))
            };
            assert_eq!(field("targetPlmn"), None, "the AUSF is not in another PLMN");
            let token = field("requesterPlmn").unwrap_or("no-plmn".to_string());
            return answer(
                200,
                json!({ "access_token": token, "token_type": "Bearer", "expires_in": 3600 }),
            );
        }
        if !uri.starts_with("/nausf-auth/") {
            return SbiResponse::with_status(404);
        }
        let bearer = request.http.get_header("authorization").cloned();
        let token = bearer.unwrap_or_default().replace("Bearer ", "");
        let what = uri.rsplit('/').next().unwrap_or_default().to_string();
        let what = format!("{} {what}", request.header.method);
        sink.lock().unwrap().push((what, token));
        match request.header.method.as_str() {
            "POST" if uri.ends_with("/ue-authentications") => answer(
                201,
                json!({ "authType": "5G_AKA", "5gAuthData": {
                    "rand": hex::encode(RAND), "autn": "00".repeat(16),
                    "hxresStar": hex::encode(hxres_star()),
                }}),
            )
            .with_header("Location", format!("{uri}/ctx-3286")),
            "PUT" => answer(
                200,
                json!({ "authResult": "AUTHENTICATION_SUCCESS",
                        "supi": "imsi-001010000003286", "kseaf": "77".repeat(32) }),
            ),
            _ => SbiResponse::with_status(204),
        }
    })
    .await;
    (peer, seen)
}

fn taken(seen: &Seen) -> Vec<(String, String)> {
    std::mem::take(&mut *seen.lock().unwrap())
}

fn expected(what: &str, token: &str) -> (String, String) {
    (what.to_string(), token.to_string())
}

/// Start the authentication of a UE that `plmn` serves.
async fn start(rig: &mut Rig, id: u64, plmn: &PlmnId) {
    let mut ue = UeNasContext::new(id, id as u32, ASSOC, false);
    ue.suci = "suci-0-001-01-0-0-0-3286".to_string();
    ue.amf_ue.nr_tai.plmn_id = plmn.clone();
    rig.server.ue_auth_state.insert(id, ue);
    rig.server.start_authentication(id, None);
    rig.server.settle_steps().await;
}

/// Set the PLMNs of this AMF beside the 001/01 of its GUAMI.
fn serve(of_slices: &[PlmnId], of_areas: &[PlmnId]) {
    let ctx = crate::context::amf_self();
    let mut ctx = ctx.write().unwrap();
    let support = |plmn: &PlmnId| crate::context::PlmnSupport {
        plmn_id: plmn.clone(),
        ..Default::default()
    };
    ctx.plmn_support = of_slices.iter().map(support).collect();
    ctx.served_tai = vec![crate::context::ServedTai::default()];
    ctx.served_tai[0].list2.tai = of_areas
        .iter()
        .map(|plmn| crate::context::Tai5gs {
            plmn_id: plmn.clone(),
            tac: 1,
        })
        .collect();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the_ausf_gets_the_token_of_the_serving_plmn_3286 runs it"]
async fn in_a_process_of_its_own_3286() {
    let mut rig = rig().await;
    let (peer, seen) = nrf_and_ausf().await;
    std::env::set_var("AUSF_SBI_ADDR", "127.0.0.1");
    std::env::set_var("AUSF_SBI_PORT", peer.addr.port().to_string());
    let sbi = nextgcore_sbi::context::global_context();
    sbi.set_nrf_uri(format!("http://{}", peer.addr)).await;
    crate::apply_oauth2_enforcement(Default::default()).await;

    let [own, second, third, other] = [("001", "01"), ("999", "70"), ("001", "010"), ("208", "93")]
        .map(|(mcc, mnc)| PlmnId::new(mcc, mnc));
    let profile = || crate::sbi_path::amf_nf_profile_json("amf", "192.0.2.7", 7777);
    let ids = |list: &[&PlmnId]| {
        let list = list
            .iter()
            .map(|p| json!({ "mcc": p.mcc(), "mnc": p.mnc() }));
        serde_json::Value::from(list.collect::<Vec<_>>())
    };
    let mut id = 32_860_001..;

    // One PLMN: the profile has it, and a request need not name it.
    let only = std::slice::from_ref(&own);
    serve(only, only);
    assert_eq!(profile()["plmnList"], ids(&[&own]));
    start(&mut rig, id.next().unwrap(), &own).await;
    let begun = "POST ue-authentications";
    assert_eq!(taken(&seen), [expected(begun, "no-plmn")]);

    // Several. The NRF gives no token for one that is not of this AMF.
    serve(
        &[own.clone(), second.clone()],
        &[third.clone(), own.clone()],
    );
    assert_eq!(profile()["plmnList"], ids(&[&own, &second, &third]));
    for (plmn, token) in [
        (&own, "001-01"),
        (&second, "999-70"),
        (&third, "001-010"),
        (&other, "no-plmn"),
        (&second, "999-70"),
    ] {
        start(&mut rig, id.next().unwrap(), plmn).await;
        assert_eq!(taken(&seen), [expected(begun, token)]);
        let ausf = ("127.0.0.1", peer.addr.port());
        // The answer is no EAP packet; what counts is the request.
        let _ = crate::sbi_path::call_ausf_eap_session(ausf, plmn, "ctx", None).await;
        assert_eq!(taken(&seen), [expected("POST eap-session", token)]);
    }

    // The rest of an authentication.
    let (last, ran) = rig.connect(ASSOC, 3286, as_itself(32)).await;
    uplink(&mut rig.server, last, ran, &authentication_response()).await;
    rig.server.settle_steps().await;
    let ue = rig.server.ue_auth_state.get(last).expect("UE");
    assert!(ue.authentication_result.is_some());
    let cell = &ue.amf_ue.nr_tai.plmn_id;
    let token = format!("{}-{}", cell.mcc(), cell.mnc());
    let confirmed = "PUT 5g-aka-confirmation";
    assert_eq!(
        taken(&seen),
        [expected(begun, &token), expected(confirmed, &token)]
    );
    rig.server.remove_authentication_result(last);
    let removed = [expected("DELETE 5g-aka-confirmation", &token)];
    for _ in 0..200 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(taken(&seen), removed);

    // The SCP requests the token, so it is told the PLMN.
    let wanted = || Wanted::new(NfType::Ausf, SbiServiceType::NausfAuth);
    let found = |plmn| crate::sbi_path::found_on_behalf_of(&Producer::Delegated(wanted()), plmn);
    let named = wanted().with(Factor::RequesterPlmnList, ids(&[&second]).to_string());
    assert_eq!(found(&second), Producer::Delegated(named));
    assert_eq!(found(&other), Producer::Delegated(wanted()));
}
