//! #2271: Nnef_UEId, UE ID mapping information retrieval for NF consumers.
//!
//! TS 23.502 §5.2.6.27.3 names the stage-2 operation `Nnef_UEId_UeIdMappingGet`:
//! the consumer gives a GPSI or an Application Layer ID and gets the other. TS
//! 29.591 serves it as the `Nnef_UEId_Get` service operation's
//! `UEIDMappingInfoRetrieval` custom operation (§4.7.2.2.3, §5.6.4.3;
//! `TS29591_Nnef_UEId.yaml` 1.1.1), whose spelling this route uses:
//!
//! - `POST {apiRoot}/nnef-ueid/v1/get-ueid-mapping`, body `MapUeIdInfo` with
//!   exactly one of `appLayerId` and `gpsi` (§5.6.6.2.4 NOTE: mutually
//!   exclusive, one of them present);
//! - 200 with a `MapUeIdInfo` carrying the other one: `appLayerId` only when the
//!   request had `gpsi`, and `gpsi` only when it had `appLayerId`
//!   (§5.6.6.2.4);
//! - 204 when no UE ID mapping exists for the input (Table 5.6.4.3.2-2).
//!
//! The mappings are the ones TS 29.522 UE ID Mapping Information Provisioning
//! stored in the UDR (#2260, [`crate::ueid_mapping`]). The NEF reads them back as
//! application data (TS 29.519 §6.2.26, `GET
//! /nudr-dr/v2/application-data/ueid-mappings`, filtered by `gpsis` or
//! `app-layer-ids`; TS 23.586 §4.3.7: "the NEF provides the mapping ... from
//! UDR").
//!
//! - **1:1 or nothing.** The mapping is 1:1 (TS 29.522 §4.4.32.1 NOTE), and
//!   `MapUeIdInfo` can carry one identifier. A UDR answer naming more than one
//!   counterpart breaks that, so no UE is named: 500 SYSTEM_FAILURE, which a
//!   consumer treats as a failure (lmfd fails closed).
//! - **Consumers.** TS 29.591 §4.7.1.3.2 names the GMLC as the consumer of the
//!   mapping retrieval. This tree has no GMLC; lmfd resolves the mapping for the
//!   SL-RTT ranging it performs (TS 23.586 §4.3.9 has the GMLC do it on its
//!   behalf), so the LMF is admitted too, a stated stand-in. Any other caller is
//!   refused (403), on the verified NF type (the rule of
//!   [`nextgcore_sbi::owner_binding::nf_type_refusal`], for either type, in one
//!   pass: [`consumer_refusal`]), before the body is read.
//! - **Not served:** the `fetch` custom operation (§5.6.4.2, a V-NEF fetching a
//!   roaming UE's SUPI), which #2271 does not ask for: the router answers 404.
//! - **Errors:** an unparseable body is 400 (INVALID_MSG_FORMAT), a body with
//!   none or both identifiers 400 (MANDATORY_IE_INCORRECT). TS 29.591 defines no
//!   application errors for this API (Table 5.6.7.3-1), so a UDR failure gets the
//!   TS 29.500 Table 5.2.7.2-1 cause that says what happened (R1 on #2300): the
//!   UDR answered 5xx, 502 INBOUND_SERVER_ERROR; it could not be reached, 504
//!   TARGET_NF_NOT_REACHABLE; no UDR is configured, or it answered anything else
//!   but 200 or 404, 500 SYSTEM_FAILURE.
//! - **Supported features:** Table 5.6.8-1 defines none. A request that offers
//!   `suppFeat` (a hex bitmask, TS 29.571 `SupportedFeatures`) gets the common
//!   ones back, `"0"` (TS 29.500 §6.6.2); a malformed one is 400.

use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_bad_request, send_error, send_method_not_allowed};
use nextgcore_sbi::types::NfType;
use serde_json::Value;

/// The NF service name (TS 29.510 Table 6.1.6.3.11-1).
pub const SERVICE_NAME: &str = "nnef-ueid";

/// The custom operation's URI segment (Table 5.6.4.1-1).
pub const GET_UEID_MAPPING: &str = "get-ueid-mapping";

/// The NF types admitted to the mapping retrieval: the GMLC (TS 29.591
/// §4.7.1.3.2), and the LMF as this tree's stand-in for it (module docs). The
/// NEF profile offers the service to the same types
/// ([`nextgcore_sbi::nf_profiles::NEF_UEID_CONSUMERS`]), so the NRF mints the
/// `nnef-ueid` scope for them.
pub const CONSUMERS: &[NfType] = &[NfType::Gmlc, NfType::Lmf];

/// What a `MapUeIdInfo` request asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapUeIdQuery {
    /// The Application Layer ID mapped to this GPSI.
    ByGpsi(String),
    /// The GPSI mapped to this Application Layer ID.
    ByAppLayerId(String),
}

/// Parse a `MapUeIdInfo` request body (§5.6.6.2.4): exactly one of
/// `appLayerId` and `gpsi`. Both are identifiers this core can carry in a
/// query (the identity character set), and the GPSI is one it can name
/// (`msisdn-` or `extid-`, TS 29.571 `Gpsi`), as for the provisioning
/// ([`crate::ueid_mapping::mapping_of`]). Also whether it offered `suppFeat`.
/// `Err((cause, detail))`.
pub fn parse_map_ue_id_info(
    body: Option<&str>,
) -> Result<(MapUeIdQuery, bool), (&'static str, String)> {
    let raw = body.ok_or(("MANDATORY_IE_MISSING", "missing request body".to_string()))?;
    let v: Value = serde_json::from_str(raw)
        .ok()
        .filter(Value::is_object)
        .ok_or((
            "INVALID_MSG_FORMAT",
            "the body is not a JSON object".to_string(),
        ))?;
    let field = |name: &str| -> Result<Option<String>, (&'static str, String)> {
        match v.get(name) {
            None => Ok(None),
            Some(Value::String(s)) if crate::valid_ue_identity(s) => Ok(Some(s.clone())),
            Some(_) => Err((
                "MANDATORY_IE_INCORRECT",
                format!("{name} is not an identifier this NEF can look up"),
            )),
        }
    };
    // TS 29.571 SupportedFeatures: a hex bitmask. Offered, it is answered with
    // the common features (TS 29.500 §6.6.2).
    let supp_feat = match v.get("suppFeat") {
        None => false,
        Some(Value::String(f)) if f.chars().all(|c| c.is_ascii_hexdigit()) => true,
        Some(_) => {
            return Err((
                "MANDATORY_IE_INCORRECT",
                "suppFeat is not a SupportedFeatures hex string (TS 29.571)".to_string(),
            ))
        }
    };
    let query = match (field("appLayerId")?, field("gpsi")?) {
        (Some(_), Some(_)) => Err((
            "MANDATORY_IE_INCORRECT",
            "appLayerId and gpsi are mutually exclusive (TS 29.591 §5.6.6.2.4)".to_string(),
        )),
        (None, None) => Err((
            "MANDATORY_IE_INCORRECT",
            "one of appLayerId and gpsi is mandatory (TS 29.591 §5.6.6.2.4)".to_string(),
        )),
        (Some(app), None) => Ok(MapUeIdQuery::ByAppLayerId(app)),
        (None, Some(gpsi)) if gpsi.starts_with("msisdn-") || gpsi.starts_with("extid-") => {
            Ok(MapUeIdQuery::ByGpsi(gpsi))
        }
        (None, Some(gpsi)) => Err((
            "MANDATORY_IE_INCORRECT",
            format!("gpsi {gpsi:?} is not a GPSI (msisdn- or extid-)"),
        )),
    }?;
    Ok((query, supp_feat))
}

/// The features this NEF supports for Nnef_UEId: none, Table 5.6.8-1 defines
/// none (TS 29.571 `SupportedFeatures`, "0").
pub const SUPPORTED_FEATURES: &str = "0";

/// The counterparts a TS 29.519 `array(UeIdMappingInfo)` gives `query`: the
/// distinct Application Layer IDs mapped to its GPSI, or the distinct GPSIs
/// mapped to its Application Layer ID. Entries for other identifiers, and
/// entries without a Ranging/SL mapping, are skipped.
pub fn counterparts(body: &Value, query: &MapUeIdQuery) -> Vec<String> {
    let (key, want, give) = match query {
        MapUeIdQuery::ByGpsi(g) => ("gpsi", g.as_str(), "appLayerId"),
        MapUeIdQuery::ByAppLayerId(a) => ("appLayerId", a.as_str(), "gpsi"),
    };
    let mut out: Vec<String> = Vec::new();
    for m in body
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("rsUeIdMappingInfo"))
        .filter(|m| m.get(key).and_then(Value::as_str) == Some(want))
    {
        if let Some(other) = m.get(give).and_then(Value::as_str) {
            if !out.iter().any(|o| o == other) {
                out.push(other.to_string());
            }
        }
    }
    out
}

/// Why the UDR's mappings could not be read: the TS 29.500 Table 5.2.7.2-1
/// status, title and cause, and the detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdrFailure {
    pub status: u16,
    pub title: &'static str,
    pub cause: &'static str,
    pub detail: String,
}

impl UdrFailure {
    fn system(detail: impl Into<String>) -> Self {
        Self {
            status: 500,
            title: "Internal Server Error",
            cause: "SYSTEM_FAILURE",
            detail: detail.into(),
        }
    }
}

/// The UDR's UE ID mappings for `query`, as its JSON array, or why there are
/// none to read ([`UdrFailure`]).
async fn udr_read(query: &MapUeIdQuery) -> Result<Value, UdrFailure> {
    let udr = crate::producer::of_mappings().await;
    let udr = udr.map_err(|e| UdrFailure::system(e.to_string()))?;
    let client = udr.client(NfType::Udr).map_err(UdrFailure::system)?;
    let filter = match query {
        MapUeIdQuery::ByGpsi(g) => {
            format!("gpsis={}", nextgcore_sbi::uri_encode::encode_query_value(g))
        }
        MapUeIdQuery::ByAppLayerId(a) => {
            format!(
                "app-layer-ids={}",
                nextgcore_sbi::uri_encode::encode_query_value(a)
            )
        }
    };
    let resp = client
        .get(&format!(
            "/nudr-dr/v2/application-data/ueid-mappings?{filter}"
        ))
        .await
        .map_err(|e| UdrFailure {
            status: 504,
            title: "Gateway Timeout",
            cause: "TARGET_NF_NOT_REACHABLE",
            detail: format!("UDR read failed: {e}"),
        })?;
    match resp.status {
        200 => serde_json::from_str::<Value>(resp.http.content.as_deref().unwrap_or(""))
            .ok()
            .filter(Value::is_array)
            .ok_or_else(|| UdrFailure::system("the UDR's answer is not a JSON array")),
        // TS 29.519 §6.2.26: no mapping held for the filter.
        404 => Ok(Value::Array(Vec::new())),
        s @ 500..=599 => Err(UdrFailure {
            status: 502,
            title: "Bad Gateway",
            cause: "INBOUND_SERVER_ERROR",
            detail: format!("UDR read answered {s}"),
        }),
        s => Err(UdrFailure::system(format!("UDR read answered {s}"))),
    }
}

/// The 403 for a caller that is neither a GMLC nor an LMF, or `None` to go on
/// (#2271; R1 on #2300: one pass for both types, one refusal).
///
/// The rule is `owner_binding::nf_type_refusal_with`'s, for a set of types:
/// - a caller whose credentials are no identity is refused;
/// - a typed, non-relay client certificate decides by its own NF types;
/// - otherwise the token's verified subject must be one the NRF lists as one of
///   the types (cached by `owner_binding`), and a failed lookup refuses;
/// - under the dev profile, a caller with neither a token nor a typed
///   certificate (plaintext, nothing to verify) is admitted, as there.
pub async fn consumer_refusal(request: &SbiRequest) -> Option<SbiResponse> {
    use nextgcore_sbi::owner_binding as ob;
    const OPERATION: &str = "Nnef_UEId UE ID mapping retrieval";
    let production = ob::identity_required();
    let forbidden = |why: &str| {
        log::debug!("{OPERATION} refused: {why}");
        Some(nextgcore_sbi::server::send_forbidden(
            &format!("{OPERATION}: {why}"),
            None,
        ))
    };
    if let Err(why) = ob::verified_consumer_id_with(request, production) {
        return forbidden(&why);
    }
    let types = &request.peer_cert_nf_types;
    let typed_certificate = !types.is_empty() && !ob::is_relay_certificate(types);
    let token = request
        .oauth2_subject
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if !production && !token && !typed_certificate {
        return None;
    }
    let mut why = Vec::new();
    for nf_type in CONSUMERS {
        match ob::verified_nf_type_with(request, *nf_type, production).await {
            Ok(()) => return None,
            Err(e) => why.push(e),
        }
    }
    forbidden(&why.join("; "))
}

/// `/nnef-ueid/v1/get-ueid-mapping`, as dispatched by the router.
pub async fn route(method: &str, request: &SbiRequest) -> SbiResponse {
    if method != "POST" {
        return send_method_not_allowed(method, GET_UEID_MAPPING);
    }
    // The consumer's NF type first, before anything is read (module docs).
    if let Some(r) = consumer_refusal(request).await {
        return r;
    }
    let (query, supp_feat) = match parse_map_ue_id_info(request.http.content.as_deref()) {
        Ok(q) => q,
        Err((cause, detail)) => return send_bad_request(&detail, Some(cause)),
    };
    let body = match udr_read(&query).await {
        Ok(b) => b,
        Err(f) => {
            log::warn!("Nnef_UEId UE ID mapping retrieval: {}", f.detail);
            return send_error(f.status, f.title, &f.detail, Some(f.cause));
        }
    };
    let found = counterparts(&body, &query);
    match found.as_slice() {
        [] => SbiResponse::with_status(204),
        [one] => {
            let mut answer = match query {
                MapUeIdQuery::ByGpsi(_) => serde_json::json!({ "appLayerId": one }),
                MapUeIdQuery::ByAppLayerId(_) => serde_json::json!({ "gpsi": one }),
            };
            // TS 29.500 §6.6.2: the features both support; Table 5.6.8-1 has none.
            if supp_feat {
                answer["suppFeat"] = serde_json::json!(SUPPORTED_FEATURES);
            }
            SbiResponse::with_status(200).with_body(answer.to_string(), "application/json")
        }
        many => {
            let asked = match query {
                MapUeIdQuery::ByGpsi(_) => "a GPSI",
                MapUeIdQuery::ByAppLayerId(_) => "an Application Layer ID",
            };
            log::warn!(
                "Nnef_UEId UE ID mapping retrieval: the UDR maps {asked} to {} identifiers; \
                 the mapping is 1:1 (TS 29.522 §4.4.32.1), so none is returned",
                many.len()
            );
            send_error(
                500,
                "Internal Server Error",
                "the UE ID mapping for the input is not 1:1",
                Some("SYSTEM_FAILURE"),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::nef_self;
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    /// A UDR stub serving TS 29.519 `GET .../ueid-mappings` from `docs`,
    /// filtered by `gpsis` or `app-layer-ids` as udrd does, and recording each
    /// query. `down` answers 500.
    async fn udr(docs: Vec<Value>, down: bool) -> (SbiServer, String, Arc<Mutex<Vec<String>>>) {
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let server = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        let (docs, sink) = (Arc::new(docs), seen.clone());
        server
            .start(move |req: SbiRequest| {
                let (docs, sink) = (docs.clone(), sink.clone());
                async move {
                    let (k, v) = match (
                        req.http.get_param("gpsis"),
                        req.http.get_param("app-layer-ids"),
                    ) {
                        (Some(g), None) => ("gpsis", g.clone()),
                        (None, Some(a)) => ("app-layer-ids", a.clone()),
                        _ => ("", String::new()),
                    };
                    sink.lock()
                        .unwrap()
                        .push(format!("{}?{k}={v}", req.header.uri));
                    if down {
                        return SbiResponse::with_status(500);
                    }
                    if req.header.uri != "/nudr-dr/v2/application-data/ueid-mappings"
                        || k.is_empty()
                    {
                        return SbiResponse::with_status(404);
                    }
                    let member = if k == "gpsis" { "gpsi" } else { "appLayerId" };
                    let hits: Vec<Value> = docs
                        .iter()
                        .filter(|d| d["rsUeIdMappingInfo"][member].as_str() == Some(v.as_str()))
                        .cloned()
                        .collect();
                    SbiResponse::with_status(200)
                        .with_body(Value::Array(hits).to_string(), "application/json")
                }
            })
            .await
            .expect("stub starts");
        (server, format!("http://127.0.0.1:{}", addr.port()), seen)
    }

    fn mapping(app: &str, gpsi: &str) -> Value {
        json!({"rsUeIdMappingInfo": {"appLayerId": app, "gpsi": gpsi}})
    }

    fn reset_with(udr_uri: Option<&str>) {
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        crate::nef_context_final();
        crate::nef_context_init(64, 64);
        if let Ok(mut c) = nef_self().write() {
            c.set_endpoints(None, None, None, None);
            c.set_udr_uri(udr_uri.map(str::to_string));
        }
    }

    const LMF_2271: &str = "aaaaaaaa-2271-4000-8000-0000000000f1";
    const GMLC_2271: &str = "aaaaaaaa-2271-4000-8000-0000000000f2";
    const AF_2271: &str = "aaaaaaaa-2271-4000-8000-0000000000f3";

    /// A request from the consumer whose verified token subject is `sub`.
    fn from(sub: &str, body: Value) -> SbiRequest {
        let mut r = SbiRequest::post(format!("/nnef-ueid/v1/{GET_UEID_MAPPING}"))
            .with_body(body.to_string(), "application/json");
        r.oauth2_subject = Some(sub.to_string());
        r
    }

    fn body(r: &SbiResponse) -> Value {
        serde_json::from_str(r.http.content.as_deref().unwrap_or("null")).unwrap_or(Value::Null)
    }

    /// **#2271, TS 29.591 §4.7.2.2.3 / §5.6.4.3.** The LMF (the GMLC's stand-in)
    /// asks by GPSI and gets the Application Layer ID the UDR maps to it, and by
    /// that ID gets the GPSI back (§5.6.6.2.4: only the other attribute). The
    /// GMLC is served the same. A GPSI with no mapping is 204.
    ///
    /// REVERT-VERIFIED: with `counterparts` keying on the requested attribute's
    /// own name, the 200 carries no `appLayerId` ("the mapped ID").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the std guard serialises the NEF context
    async fn the_mapping_is_resolved_both_ways_2271() {
        let _g = crate::context::lock_nef_context_for_test();
        nextgcore_sbi::owner_binding::seed_nf_type_for_test(LMF_2271, NfType::Lmf);
        nextgcore_sbi::owner_binding::seed_nf_type_for_test(GMLC_2271, NfType::Gmlc);
        let (_u, uri, seen) = udr(
            vec![
                mapping("ue-a-2271", "msisdn-12271"),
                mapping("ue-b-2271", "msisdn-22271"),
            ],
            false,
        )
        .await;
        reset_with(Some(&uri));

        let resp = route("POST", &from(LMF_2271, json!({"gpsi": "msisdn-12271"}))).await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        assert_eq!(
            body(&resp),
            json!({"appLayerId": "ue-a-2271"}),
            "the mapped ID"
        );
        assert!(
            seen.lock().unwrap()[0].ends_with("ueid-mappings?gpsis=msisdn-12271"),
            "read from the UDR by GPSI (TS 29.519 §6.2.26): {:?}",
            seen.lock().unwrap()
        );

        let resp = route("POST", &from(GMLC_2271, json!({"appLayerId": "ue-b-2271"}))).await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        assert_eq!(
            body(&resp),
            json!({"gpsi": "msisdn-22271"}),
            "the mapped GPSI"
        );

        let resp = route("POST", &from(LMF_2271, json!({"gpsi": "msisdn-92271"}))).await;
        assert_eq!(resp.status, 204, "no mapping for the GPSI");
        assert!(resp.http.content.as_deref().unwrap_or("").is_empty());
    }

    /// **#2271.** Only the GMLC and the LMF are served: an AF-typed consumer,
    /// and one the NRF cannot vouch for, get 403, and the UDR is never asked.
    ///
    /// REVERT-VERIFIED: with the consumer gate skipped, the AF gets the 200.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the std guard serialises the NEF context
    async fn only_the_gmlc_and_the_lmf_are_served_2271() {
        let _g = crate::context::lock_nef_context_for_test();
        nextgcore_sbi::owner_binding::seed_nf_type_for_test(AF_2271, NfType::Af);
        let (_u, uri, seen) = udr(vec![mapping("ue-c-2271", "msisdn-32271")], false).await;
        reset_with(Some(&uri));
        for who in [AF_2271, "aaaaaaaa-2271-4000-8000-0000000000ff"] {
            let resp = route("POST", &from(who, json!({"gpsi": "msisdn-32271"}))).await;
            assert_eq!(resp.status, 403, "{who}: {:?}", resp.http.content);
        }
        assert!(seen.lock().unwrap().is_empty(), "the UDR is not asked");
    }

    /// **#2271, §5.6.6.2.4.** Exactly one of `appLayerId` and `gpsi`: both, none,
    /// a non-GPSI and a non-object body are 400, and the UDR is not asked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the std guard serialises the NEF context
    async fn a_map_ue_id_info_needs_exactly_one_identifier_2271() {
        let _g = crate::context::lock_nef_context_for_test();
        nextgcore_sbi::owner_binding::seed_nf_type_for_test(LMF_2271, NfType::Lmf);
        let (_u, uri, seen) = udr(Vec::new(), false).await;
        reset_with(Some(&uri));
        for bad in [
            json!({"gpsi": "msisdn-12271", "appLayerId": "ue-a-2271"}),
            json!({}),
            json!({"gpsi": "imsi-001010000002271"}),
            json!({"appLayerId": "a/../b"}),
            json!(["gpsi"]),
        ] {
            let resp = route("POST", &from(LMF_2271, bad.clone())).await;
            assert_eq!(resp.status, 400, "{bad}: {:?}", resp.http.content);
        }
        assert!(seen.lock().unwrap().is_empty());
        assert_eq!(
            route("GET", &from(LMF_2271, json!({}))).await.status,
            405,
            "a custom operation is POST only"
        );
    }

    /// **#2271.** No UE is named when the mapping is not 1:1 (TS 29.522
    /// §4.4.32.1): two IDs on one GPSI is 500. A UDR failure is told apart, with
    /// the TS 29.500 Table 5.2.7.2-1 cause that says what happened (R1 on
    /// #2300): the UDR answered 5xx, 502 INBOUND_SERVER_ERROR; it could not be
    /// reached, 504 TARGET_NF_NOT_REACHABLE; no UDR is configured, 500
    /// SYSTEM_FAILURE. The consumer is told there is no answer, not that there is
    /// no mapping.
    ///
    /// REVERT-VERIFIED: with the first of several counterparts returned, the 1:N
    /// GPSI gets a 200 ("not 1:1"); with every UDR failure a 503 again, "the UDR
    /// answered 5xx" fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the std guard serialises the NEF context
    async fn no_ue_is_named_without_a_1_to_1_mapping_or_a_udr_2271() {
        let _g = crate::context::lock_nef_context_for_test();
        nextgcore_sbi::owner_binding::seed_nf_type_for_test(LMF_2271, NfType::Lmf);
        let (_u, uri, _) = udr(
            vec![
                mapping("ue-d-2271", "msisdn-42271"),
                mapping("ue-e-2271", "msisdn-42271"),
            ],
            false,
        )
        .await;
        reset_with(Some(&uri));
        let resp = route("POST", &from(LMF_2271, json!({"gpsi": "msisdn-42271"}))).await;
        assert_eq!(resp.status, 500, "not 1:1: {:?}", resp.http.content);

        let cause = |r: &SbiResponse| body(r)["cause"].as_str().unwrap_or("").to_string();
        let (_d, failing, _) = udr(Vec::new(), true).await;
        reset_with(Some(&failing));
        let resp = route("POST", &from(LMF_2271, json!({"gpsi": "msisdn-42271"}))).await;
        assert_eq!(
            (resp.status, cause(&resp).as_str()),
            (502, "INBOUND_SERVER_ERROR"),
            "the UDR answered 5xx"
        );

        let gone = nextgcore_sbi::test_support::down_port();
        reset_with(Some(&format!("http://127.0.0.1:{}", gone.port())));
        let resp = route("POST", &from(LMF_2271, json!({"gpsi": "msisdn-42271"}))).await;
        assert_eq!(
            (resp.status, cause(&resp).as_str()),
            (504, "TARGET_NF_NOT_REACHABLE"),
            "the UDR cannot be reached"
        );

        reset_with(None);
        let resp = route("POST", &from(LMF_2271, json!({"gpsi": "msisdn-42271"}))).await;
        assert_eq!(
            (resp.status, cause(&resp).as_str()),
            (500, "SYSTEM_FAILURE"),
            "no UDR configured"
        );
    }

    /// **#2271 (R1 on #2300), TS 29.500 §6.6.2.** A request offering `suppFeat`
    /// gets the features both support back: none, Table 5.6.8-1 defines none, so
    /// `"0"`. One that does not offer it gets no `suppFeat`, and a malformed one
    /// is 400.
    ///
    /// REVERT-VERIFIED: with `suppFeat` ignored, the answer carries none ("the
    /// common features").
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the std guard serialises the NEF context
    async fn offered_supported_features_are_answered_2271() {
        let _g = crate::context::lock_nef_context_for_test();
        nextgcore_sbi::owner_binding::seed_nf_type_for_test(LMF_2271, NfType::Lmf);
        let (_u, uri, _) = udr(vec![mapping("ue-g-2271", "msisdn-72271")], false).await;
        reset_with(Some(&uri));
        let resp = route(
            "POST",
            &from(LMF_2271, json!({"gpsi": "msisdn-72271", "suppFeat": "1"})),
        )
        .await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        assert_eq!(
            body(&resp),
            json!({"appLayerId": "ue-g-2271", "suppFeat": "0"}),
            "the common features"
        );
        let resp = route("POST", &from(LMF_2271, json!({"gpsi": "msisdn-72271"}))).await;
        assert_eq!(body(&resp), json!({"appLayerId": "ue-g-2271"}));
        let resp = route(
            "POST",
            &from(LMF_2271, json!({"gpsi": "msisdn-72271", "suppFeat": "xyz"})),
        )
        .await;
        assert_eq!(resp.status, 400, "{:?}", resp.http.content);
    }

    /// **#2271.** The router serves the custom operation at its TS 29.591 URI
    /// (Table 5.6.4.1-1), and not `fetch`, which this NEF does not serve.
    ///
    /// REVERT-VERIFIED: without the router arm, the request is 404.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[allow(clippy::await_holding_lock)] // the std guard serialises the NEF context
    async fn the_router_serves_get_ueid_mapping_2271() {
        let _g = crate::context::lock_nef_context_for_test();
        nextgcore_sbi::owner_binding::seed_nf_type_for_test(LMF_2271, NfType::Lmf);
        let (_u, uri, _) = udr(vec![mapping("ue-f-2271", "msisdn-62271")], false).await;
        reset_with(Some(&uri));
        let resp =
            crate::nef_sbi_request_handler(from(LMF_2271, json!({"gpsi": "msisdn-62271"}))).await;
        assert_eq!(resp.status, 200, "{:?}", resp.http.content);
        assert_eq!(body(&resp), json!({"appLayerId": "ue-f-2271"}));
        let mut fetch = from(LMF_2271, json!({"gpsi": "msisdn-62271"}));
        fetch.header.uri = "/nnef-ueid/v1/fetch".to_string();
        assert_eq!(crate::nef_sbi_request_handler(fetch).await.status, 404);
    }

    /// **#2271.** The gate admits the types the NEF profile offers the service
    /// to, so the NRF's token grant and the route agree.
    #[test]
    fn the_gate_and_the_profile_name_the_same_consumers_2271() {
        let gate: Vec<&str> = CONSUMERS.iter().map(|t| t.to_str()).collect();
        assert_eq!(gate, nextgcore_sbi::nf_profiles::NEF_UEID_CONSUMERS);
        let profile = nextgcore_sbi::nf_profiles::nef(
            "aaaaaaaa-2271-4000-8000-0000000000ef",
            "10.0.0.9",
            7817,
            nextgcore_sbi::types::UriScheme::Http,
        );
        let svc = profile["nfServices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["serviceName"] == SERVICE_NAME)
            .expect("the NEF profile offers nnef-ueid");
        assert_eq!(svc["allowedNfTypes"], json!(["GMLC", "LMF"]));
        assert_eq!(svc["versions"][0]["apiVersionInUri"], "v1");
    }
}
