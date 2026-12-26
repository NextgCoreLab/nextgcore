//! #2271: the Application Layer IDs the 5GC maps to a UE, resolved through the
//! NEF.
//!
//! TS 23.586 §4.3.5 and §4.3.10: an AF provisions, or the operator
//! pre-provisions, the mapping between a Ranging/Sidelink Positioning
//! Application Layer ID and a GPSI. TS 23.586 §4.3.7 and §4.3.9 NOTE have the
//! NEF provide it, resolved through `Nnef_UEId` (TS 23.502 §5.2.6.27.3,
//! `Nnef_UEId_UeIdMappingGet`). TS 29.591 serves it as the
//! `UEIDMappingInfoRetrieval` custom operation, `POST
//! {apiRoot}/nnef-ueid/v1/get-ueid-mapping` with a `MapUeIdInfo` (§5.6.4.3,
//! §5.6.6.2.4): a GPSI in, the Application Layer ID out, or the other way
//! round; 204 when there is none.
//!
//! lmfd asks the NEF (discovered through the NRF by `nnef-ueid`) for the ID
//! mapped to the GPSI of the UE it ranges, so it holds an SL-RTT half only under
//! an ID the network maps to that UE. It then asks for the GPSI of that ID, and
//! takes the ID only when the answer is the same GPSI (#2260, R48 on #2265:
//! defence in depth, an ID mapped to another GPSI too is no one's). Any failure
//! fails closed: no ID is authorised and no SLPP is sent.
//!
//! Stated deviation: TS 29.591 §4.7.1.3.2 names the GMLC as the consumer; this
//! tree has no GMLC, so lmfd calls the NEF itself (TS 23.586 §4.3.9 has the GMLC
//! resolve the mapping on the LMF's behalf). The UDR is no longer read
//! directly (#2260 did, for want of Nnef_UEId).

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::context::global_context;
use nextgcore_sbi::delegated::{Producer, Wanted};
use nextgcore_sbi::types::{NfType, SbiServiceType};
use serde_json::Value;
use std::time::Duration;

/// The NF service name (TS 29.510 Table 6.1.6.3.11-1).
pub const SERVICE_NAME: &str = "nnef-ueid";

/// The custom operation's path (TS 29.591 Table 5.6.4.1-1).
pub const GET_UEID_MAPPING_PATH: &str = "/nnef-ueid/v1/get-ueid-mapping";

/// The NEF's `nnef-ueid` endpoint (scheme, host, port) in an NRF search result.
pub fn parse_nef_search_result(json: &Value) -> Option<(String, String, u16)> {
    nextgcore_sbi::selection::order_profiles(
        json.get("nfInstances")?.as_array()?,
        SERVICE_NAME,
        nextgcore_sbi::selection::Among::ByCapacity,
    )
    .into_iter()
    .find_map(|nf| {
        let svc = nf
            .get("nfServices")?
            .as_array()?
            .iter()
            .find(|s| s.get("serviceName").and_then(Value::as_str) == Some(SERVICE_NAME))?;
        let host = nextgcore_sbi::nf_addressing::service_host(nf, Some(svc))?;
        let port = nextgcore_sbi::nf_addressing::service_port(Some(svc)).unwrap_or(80);
        let scheme = svc
            .get("scheme")
            .and_then(Value::as_str)
            .unwrap_or("http")
            .to_string();
        Some((scheme, host, port))
    })
}

/// What one `UEIDMappingInfoRetrieval` answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mapped {
    /// 200: the other identifier (§5.6.6.2.4).
    To(String),
    /// 204: no mapping for the input.
    Nothing,
}

/// The identifier a 200 `MapUeIdInfo` gives for a request by `asked` (`gpsi`
/// or `appLayerId`): the other attribute, which is the only one it may carry
/// (§5.6.6.2.4). `None` when the body is not that.
pub fn other_id(body: &Value, asked: &str) -> Option<String> {
    let give = if asked == "gpsi" {
        "appLayerId"
    } else {
        "gpsi"
    };
    if body.get(asked).is_some() {
        return None;
    }
    body.get(give)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Ask the NEF at `client` for the mapping of `asked` = `value`. `None` when it
/// cannot be asked or answers anything but a well-formed 200 or a 204.
async fn retrieve(client: &SbiClient, asked: &str, value: &str) -> Option<Mapped> {
    let body = serde_json::json!({ asked: value });
    match client.post_json(GET_UEID_MAPPING_PATH, &body).await {
        Ok(r) if r.status == 204 => Some(Mapped::Nothing),
        Ok(r) if r.status == 200 => {
            let v: Value = serde_json::from_str(r.http.content.as_deref()?).ok()?;
            match other_id(&v, asked) {
                Some(id) => Some(Mapped::To(id)),
                None => {
                    log::warn!(
                        "#2271: the NEF's UE ID mapping answer is no MapUeIdInfo for {asked}"
                    );
                    None
                }
            }
        }
        Ok(r) => {
            log::warn!(
                "#2271: the NEF answered {} to the UE ID mapping retrieval",
                r.status
            );
            None
        }
        Err(e) => {
            log::warn!("#2271: the UE ID mapping retrieval failed: {e}");
            None
        }
    }
}

/// The NEF with `nnef-ueid`: the SCP finds it, or the NRF names it. `None`, logged, when the
/// NRF cannot be asked or knows none.
async fn discovered_nef() -> Option<Producer> {
    if nextgcore_sbi::delegated::delegates() {
        let wanted = Wanted::new(NfType::Nef, SbiServiceType::NnefUeid);
        return Some(Producer::Delegated(wanted));
    }
    let ctx = global_context();
    let Some(nrf_uri) = ctx.get_nrf_uri().await else {
        log::warn!("#2271: no NRF URI configured; cannot discover the NEF");
        return None;
    };
    let (nrf_host, nrf_port) = crate::parse_host_port(&nrf_uri)?;
    let nrf = ctx.get_client(&nrf_host, nrf_port).await;
    let search = match nrf
        .get(&format!(
            "/nnrf-disc/v1/nf-instances?target-nf-type=NEF&requester-nf-type=LMF&service-names={SERVICE_NAME}"
        ))
        .await
    {
        Ok(r) if r.status == 200 => r,
        Ok(r) => {
            log::warn!("#2271: NEF discovery answered {}", r.status);
            return None;
        }
        Err(e) => {
            log::warn!("#2271: NEF discovery failed: {e}");
            return None;
        }
    };
    let json: Value = serde_json::from_str(search.http.content.as_deref()?).ok()?;
    let Some((_scheme, host, port)) = parse_nef_search_result(&json) else {
        log::warn!("#2271: the NRF knows no NEF with {SERVICE_NAME}");
        return None;
    };
    Some(Producer::At(host, port))
}

/// The Application Layer IDs the NEF maps to `gpsi`, as the SLPP octets they
/// stand for (UTF-8, the #557 mapping of a JSON `ApplicationlayerId`). `None`
/// when the NEF cannot be discovered or reached, or answers anything but what
/// TS 29.591 allows, so the caller fails closed; `Some(empty)` when no ID is
/// mapped to the GPSI, or the one mapped does not map back to it.
pub async fn authorised_app_layer_ids(gpsi: &str) -> Option<Vec<Vec<u8>>> {
    let nef = discovered_nef().await?;
    let config = |host: &str, port| {
        nextgcore_sbi::security::sbi_peer_client_config(host, port)
            .with_connect_timeout(Duration::from_secs(2))
            .with_request_timeout(Duration::from_secs(3))
    };
    let client = match &nef {
        Producer::At(host, port) => SbiClient::new(config(host, *port)),
        // The host is not used.
        Producer::Delegated(wanted) => {
            SbiClient::delegated_with(config("producer.invalid", 0), wanted.clone())
        }
    };
    let client = crate::attach_oauth2(client, NfType::Nef);
    let id = match retrieve(&client, "gpsi", gpsi).await? {
        Mapped::Nothing => return Some(Vec::new()),
        Mapped::To(id) => id,
    };
    // #2260 (R48 on #2265), defence in depth: the ID must map back to this GPSI
    // and to nothing else (the NEF answers no single GPSI for a 1:N ID).
    match retrieve(&client, "appLayerId", &id).await? {
        Mapped::To(back) if back == gpsi => Some(vec![id.into_bytes()]),
        other => {
            log::warn!(
                "#2271: an Application Layer ID does not map back to the target's GPSI ({}); \
                 not authorised",
                match other {
                    Mapped::Nothing => "it maps to none",
                    Mapped::To(_) => "it maps to another one",
                }
            );
            Some(Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// TS 29.591 §5.6.6.2.4: the answer carries only the other identifier; one
    /// that echoes the asked one, or carries neither, is no answer.
    #[test]
    fn the_answer_is_the_other_identifier_only_2271() {
        assert_eq!(
            other_id(&json!({"appLayerId": "ue-a"}), "gpsi"),
            Some("ue-a".to_string())
        );
        assert_eq!(
            other_id(&json!({"gpsi": "msisdn-1"}), "appLayerId"),
            Some("msisdn-1".to_string())
        );
        assert_eq!(
            other_id(&json!({"gpsi": "msisdn-1", "appLayerId": "a"}), "gpsi"),
            None
        );
        assert_eq!(other_id(&json!({}), "gpsi"), None);
        assert_eq!(other_id(&json!({"appLayerId": ""}), "gpsi"), None);
    }

    #[test]
    fn the_nef_endpoint_is_its_nnef_ueid_service_2271() {
        let search = json!({"nfInstances": [{
            "nfInstanceId": "nef-1",
            "nfServices": [
                {"serviceName": "nnef-eventexposure", "ipEndPoints": [{"ipv4Address": "10.0.0.9", "port": 1}]},
                {"serviceName": "nnef-ueid", "scheme": "http", "ipEndPoints": [{"ipv4Address": "10.0.0.8", "port": 7777}]}
            ]
        }]});
        assert_eq!(
            parse_nef_search_result(&search),
            Some(("http".to_string(), "10.0.0.8".to_string(), 7777))
        );
    }

    /// #2931: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the NEF. The setting is read
    /// once in a process, so [`in_a_process_of_its_own_2931`] runs alone in one.
    #[test]
    fn the_scp_finds_the_nef_2931() {
        let own = std::env::current_exe().expect("this program");
        let test = "nnef_client::tests::in_a_process_of_its_own_2931";
        let run = std::process::Command::new(own)
            .args(["--exact", test, "--ignored", "--nocapture"])
            .output()
            .expect("it runs");
        let out = String::from_utf8_lossy(&run.stdout);
        let err = String::from_utf8_lossy(&run.stderr);
        assert!(run.status.success(), "{out}{err}");
        assert!(out.contains("1 passed"), "{out}");
    }

    #[tokio::test]
    #[ignore = "the_scp_finds_the_nef_2931 runs it"]
    async fn in_a_process_of_its_own_2931() {
        use nextgcore_sbi::message::{SbiRequest, SbiResponse};
        use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
        use std::sync::{Arc, Mutex};

        let answers = |body: Value| SbiResponse::ok().with_json_body(&body).expect("JSON");
        let from_scp = |status: u16, cause: &str| {
            SbiResponse::with_status(status)
                .with_body(
                    json!({"status": status, "cause": cause}).to_string(),
                    "application/problem+json",
                )
                .with_header("Server", "SCP-scp1.5gc.local")
        };
        let next = Arc::new(Mutex::new(Vec::<SbiResponse>::new()));
        let got = Arc::new(Mutex::new(Vec::<SbiRequest>::new()));
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let scp = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let (to_send, kept) = (next.clone(), got.clone());
        scp.start(move |request: SbiRequest| {
            kept.lock().unwrap().push(request);
            let answer = to_send.lock().unwrap().remove(0);
            async move { answer }
        })
        .await
        .expect("start");
        std::env::set_var("NEXTGCORE_SBI_PROFILE", "dev");
        std::env::set_var("NEXTGCORE_SBI_SCP", format!("http://{addr}"));
        std::env::set_var("NEXTGCORE_SBI_SCP_DISCOVERY", "scp");
        let own_id = nextgcore_sbi::nf_instance_id::nf_instance_id(NfType::Lmf);

        // There is no NRF here: this NF asks none.
        *next.lock().unwrap() = vec![
            answers(json!({"appLayerId": "ue-a"})),
            answers(json!({"gpsi": "msisdn-1"})),
        ];
        let ids = authorised_app_layer_ids("msisdn-1").await;
        assert_eq!(ids, Some(vec![b"ue-a".to_vec()]));
        {
            let got = got.lock().unwrap();
            assert_eq!(got.len(), 2);
            for request in got.iter() {
                let header = |name: &str| request.http.get_header(name).map(String::as_str);
                let discovery = |name: &str| header(&format!("3gpp-Sbi-Discovery-{name}"));
                assert_eq!(request.header.uri, GET_UEID_MAPPING_PATH);
                assert_eq!(discovery("target-nf-type"), Some("NEF"));
                assert_eq!(discovery("service-names"), Some(SERVICE_NAME));
                assert_eq!(discovery("requester-nf-type"), Some("LMF"));
                assert_eq!(discovery("requester-nf-instance-id"), Some(own_id));
                assert_eq!(header("3gpp-Sbi-Target-apiRoot"), None);
            }
        }

        // "No mapping" is what a NEF says. An error of the SCP authorises nothing either, and
        // is no such answer.
        let no_mapping = SbiResponse::with_status(204);
        for (answer, expected) in [
            (no_mapping, Some(Vec::new())),
            (from_scp(400, "NF_DISCOVERY_FAILURE"), None),
            (from_scp(504, "TARGET_NF_NOT_REACHABLE"), None),
        ] {
            *next.lock().unwrap() = vec![answer];
            assert_eq!(authorised_app_layer_ids("msisdn-1").await, expected);
        }
    }
}
