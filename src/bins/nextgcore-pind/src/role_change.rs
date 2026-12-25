//! The PIN configuration request over HTTP (#3368; TS 23.542 §8.5.10.2.2, §8.5.10.2.3).

use crate::context::handover::{Candidate, RoleChange};
use crate::context::{pin_self, PinContext, PinContextError, PinElement, PinElementRole};
use crate::{bad_member, caller_supi, notify, pin_json, send_pin_forbidden};
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_bad_request, send_error, send_not_found};
use serde_json::{json, Value};

/// The most additional PEMCs in one request.
const MAX_ADDITIONAL: usize = 16;

fn parse(data: &Value) -> Result<RoleChange, Box<SbiResponse>> {
    let id = |name: &str| data.get(name).and_then(Value::as_str).map(str::to_string);
    let mandatory = |name: &str| {
        id(name).filter(|v| !v.is_empty()).ok_or_else(|| {
            Box::new(send_bad_request(
                &format!("Missing {name}"),
                Some("MANDATORY_IE_MISSING"),
            ))
        })
    };
    let requester = mandatory("requesterPineId")?;
    let role = match mandatory("authorizationType")?.as_str() {
        "PEMC_ROLE_CHANGE" => PinElementRole::Pemc,
        "PEGC_ROLE_CHANGE" => PinElementRole::Pegc,
        _ => {
            return Err(Box::new(send_bad_request(
                "authorizationType is not PEMC_ROLE_CHANGE or PEGC_ROLE_CHANGE",
                Some("MANDATORY_IE_INCORRECT"),
            )))
        }
    };
    let predecessor = mandatory("predecessorPineId")?;
    let successor = match data.get("successorPineId") {
        None | Some(Value::Null) => None,
        Some(_) => {
            Some(id("successorPineId").ok_or_else(|| bad_member("successorPineId", "a string"))?)
        }
    };
    let additional_pemcs = match data.get("additionalPemcIds") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => v
            .as_array()
            .filter(|ids| ids.len() <= MAX_ADDITIONAL)
            .and_then(|ids| ids.iter().map(|id| Some(id.as_str()?.into())).collect())
            .ok_or_else(|| bad_member("additionalPemcIds", "an array of at most 16 strings"))?,
    };
    Ok(RoleChange {
        requester,
        role,
        predecessor,
        successor,
        additional_pemcs,
    })
}

fn refusal(pin_id: &str, e: PinContextError) -> SbiResponse {
    match e {
        PinContextError::NotFound => {
            send_not_found(&format!("PIN {pin_id} not found"), Some("PIN_NOT_FOUND"))
        }
        PinContextError::PemcRequiresOwner => {
            send_pin_forbidden(&e, "urn:nextgcore:pin:update-authorization-failed")
        }
        e => send_error(409, "Conflict", e.detail(), Some(e.cause())),
    }
}

/// The part of the dynamic PIN profile that says who is where.
fn members(context: &PinContext, pin_id: &str) -> Vec<Value> {
    let elements = context.element_discover(pin_id, None);
    let member = |e: &PinElement| {
        json!({
            "elementId": e.element_id,
            "role": format!("{:?}", e.role),
            "available": e.is_available(),
            "pineAddress": e.pine_address,
            "port": e.port,
            "gatewayId": e.gateway_id,
        })
    };
    elements.iter().map(member).collect()
}

/// The PIN management request (Table 8.5.10.3.4-1). A new PEMC gets the PIN as PEMCs read it.
fn management_request(pin_id: &str, role: PinElementRole) -> Option<Value> {
    let context = pin_self();
    let context = context.read().ok()?;
    let pin = context.pin_find(pin_id)?;
    let mut body = json!({
        "pinId": pin_id,
        "requestorId": "pin-server",
        "modificationType": "PEGC_ASSIGNMENT",
        "elements": members(&context, pin_id),
    });
    if role == PinElementRole::Pemc {
        body["modificationType"] = json!("PEMC_ASSIGNMENT");
        body["pinProfile"] = pin_json(&pin);
    }
    Some(body)
}

/// Whether the element takes the role. One without an address cannot be asked: it said at its
/// registration that it can take it.
async fn accepts(pin_id: &str, candidate: &Candidate, role: PinElementRole) -> bool {
    let Some(uri) = &candidate.uri else {
        return true;
    };
    match management_request(pin_id, role) {
        Some(body) => notify::ask(uri, pin_id, &body).await,
        None => false,
    }
}

/// POST `/pinapp/v1/pins/{pinId}/configuration`.
pub async fn handle(pin_id: &str, request: &SbiRequest) -> SbiResponse {
    let Some(content) = &request.http.content else {
        return send_bad_request("Missing request body", Some("MISSING_BODY"));
    };
    let change = match serde_json::from_str::<Value>(content) {
        Ok(data) => match parse(&data) {
            Ok(change) => change,
            Err(refused) => return *refused,
        },
        Err(e) => return send_bad_request(&format!("Invalid JSON: {e}"), Some("INVALID_JSON")),
    };
    let caller = caller_supi(request);
    let candidates = pin_self()
        .read()
        .map_err(|_| PinContextError::NotFound)
        .and_then(|c| c.role_candidates(pin_id, &change, caller.as_deref()));
    let candidates = match candidates {
        Ok(candidates) => candidates,
        Err(e) => return refusal(pin_id, e),
    };
    let mut successor = None;
    for candidate in candidates {
        if accepts(pin_id, &candidate, change.role).await {
            successor = Some(candidate.element_id);
            break;
        }
    }
    let Some(successor) = successor else {
        return refusal(pin_id, PinContextError::RoleRefused);
    };
    let context = pin_self();
    let Ok(context) = context.read() else {
        return refusal(pin_id, PinContextError::NotFound);
    };
    match context.role_hand_over(pin_id, &change, &successor, caller.as_deref()) {
        Ok(changed) => {
            let body = json!({
                "successorPineId": successor,
                "pinProfile": pin_json(&changed.pin),
                "elements": members(&context, pin_id),
                "additionalPemcIds": changed.additional_pemcs,
            });
            notify::dispatch(vec![changed.notice]);
            SbiResponse::with_status(200)
                .with_json_body(&body)
                .unwrap_or_else(|_| SbiResponse::with_status(200))
        }
        Err(e) => refusal(pin_id, e),
    }
}
