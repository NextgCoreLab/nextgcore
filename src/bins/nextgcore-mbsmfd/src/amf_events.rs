//! What the AMF says of the NG-RAN nodes of a broadcast MBS session, in its answers and
//! in Namf_MBSBroadcast ContextStatusNotify (TS 29.518 §5.6.2), and what the MB-SMF does
//! about it (#3118, #3119): the MB-UPF is told of each node's tunnel, a node that asks
//! for the transport of the session is answered, and a restarted or new node gets the
//! session again (TS 23.527 §8.3.2.3).

use crate::context::{canonical_ran_node_key, AmfMbsContext, MbsSession};
use crate::n4mb_apply::{self, NotChanged};
use crate::n4mb_rules::Tunnel;
use crate::{lane, mbsmf_self, n2_mbs_transfer, namf_client};
use nextgcore_sbi::message::{SbiPart, SbiRequest, SbiResponse};
use serde_json::{json, Value};

/// What an AMF says of the session at an NG-RAN node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtNode {
    /// The node takes it by this tunnel.
    By(Tunnel),
    /// The node has it, and names no tunnel: it takes the multicast transport, or keeps the
    /// tunnel it has, which another AMF may have told.
    There,
    /// The node does not have it through this AMF.
    Gone,
}

/// The nodes that a message of the AMF is about.
pub type NodeTunnels = Vec<(String, AtNode)>;

/// The key of the node `ran_id`. One without an ID is told apart by its tunnel.
fn node_key(ran_id: &Value, tunnel: Option<&Tunnel>) -> Option<String> {
    canonical_ran_node_key(ran_id).or_else(|| tunnel.map(|t| format!("{t:?}")))
}

/// What the NG-RAN containers of `body` (its `n2MbsSmInfoList`) say about the nodes'
/// tunnels. A container that cannot be read is logged: the AMF, which only relays it,
/// could do nothing about an error.
pub fn tunnels(session_id: u64, body: &Value, parts: &[SbiPart]) -> NodeTunnels {
    let mut found = Vec::new();
    for info in list(body, "n2MbsSmInfoList") {
        let (node, content_id) = (&info["ranId"], &info["ngapData"]["contentId"]);
        match info["ngapIeType"].as_str() {
            Some("MBS_SES_RSP") => {
                let part = parts
                    .iter()
                    .find(|p| p.content_id.as_deref() == content_id.as_str());
                let data = part.map_or(&[][..], |p| &p.data);
                match n2_mbs_transfer::setup_or_mod_response_tunnel(data) {
                    Ok(None) => found.extend(node_key(node, None).map(|k| (k, AtNode::There))),
                    Ok(Some(tunnel)) => {
                        let key = node_key(node, Some(&tunnel));
                        found.extend(key.map(|k| (k, AtNode::By(tunnel))));
                    }
                    Err(e) => log::error!(
                        "MBS session {session_id}: NG-RAN node {node} gets no data, its answer \
                         cannot be read: {e}"
                    ),
                }
            }
            Some("MBS_SES_REL_RSP") => {
                found.extend(node_key(node, None).map(|k| (k, AtNode::Gone)));
            }
            // It keeps what it has: nothing, or the session as it was before an update.
            Some("MBS_SES_FAIL") => {
                log::warn!("MBS session {session_id}: NG-RAN node {node} refused the request")
            }
            _ => {}
        }
    }
    found
}

/// The nodes that do not have the session through this AMF any more, by the events of `body`.
pub fn lost_nodes(body: &Value) -> NodeTunnels {
    let events = list(body, "operationEvents").iter();
    events
        .flat_map(|e| list(e, "ngranFailureEventList"))
        .filter_map(|failure| Some((node_key(&failure["ngranId"], None)?, AtNode::Gone)))
        .collect()
}

/// One Broadcast Session Transport Request Transfer of a notification.
pub struct TransportRequest {
    tmgi: n2_mbs_transfer::NgapTmgi,
    tunnel: Tunnel,
    node: Option<Value>,
}

/// The transport requests of a notification for `session`.
pub fn transport_requests(
    body: &Value,
    request: &SbiRequest,
    session: Option<&MbsSession>,
) -> Result<Vec<TransportRequest>, Box<SbiResponse>> {
    let refuse = |detail: &str| {
        Box::new(crate::send_bad_request(
            detail,
            Some("MANDATORY_IE_INCORRECT"),
        ))
    };
    let mut requests = Vec::new();
    for info in list(body, "n2MbsSmInfoList") {
        if info["ngapIeType"] != "BC_TRA_REQ" {
            continue;
        }
        let content_id = info["ngapData"]["contentId"].as_str().unwrap_or_default();
        let part = crate::resolve_n2_part(request, content_id)?;
        let (tmgi, tunnel) = n2_mbs_transfer::parse_broadcast_transport_request(&part.data)
            .map_err(|e| refuse(&e.to_string()))?;
        if session.is_some_and(|s| !crate::transfer_tmgi_matches(&tmgi, &s.tmgi)) {
            return Err(refuse(
                "the Broadcast Session Transport Request Transfer is for another MBS session",
            ));
        }
        requests.push(TransportRequest {
            tmgi,
            tunnel,
            node: info.get("ranId").cloned(),
        });
    }
    Ok(requests)
}

/// Have the MB-UPF send the session to the tunnel of each request, and answer it:
/// `n2MbsSmInfoList` entries and their binary parts. A Response promises the node user
/// data, so where the MB-UPF does not send any it gets a Failure.
pub async fn answer_transport_requests(
    session_id: u64,
    token: String,
    requests: Vec<TransportRequest>,
) -> (Vec<Value>, Vec<SbiPart>) {
    let mut answers = Vec::new();
    let mut parts = Vec::new();
    for TransportRequest { tmgi, tunnel, node } in requests {
        let key = node_key(node.as_ref().unwrap_or(&Value::Null), Some(&tunnel));
        let served = serve(session_id, Some(&token), key.unwrap_or_default(), tunnel).await;
        let (kind, transfer) = if served {
            (
                "BC_TRA_RSP",
                n2_mbs_transfer::broadcast_transport_response(tmgi),
            )
        } else {
            (
                "BC_TRA_FAIL",
                n2_mbs_transfer::broadcast_transport_failure(tmgi),
            )
        };
        let transfer = match transfer {
            Ok(t) => t,
            Err(e) => {
                log::error!("MBS session {session_id}: {e}");
                continue;
            }
        };
        let content_id = format!("n2-{}", answers.len() + 1);
        let mut answer = json!({
            "ngapIeType": kind,
            "ngapData": { "contentId": content_id },
        });
        if let Some(node) = node {
            answer["ranId"] = node;
        }
        answers.push(answer);
        parts.push(SbiPart::with_content(
            content_id,
            crate::APPLICATION_NGAP,
            bytes::Bytes::from(transfer),
        ));
    }
    (answers, parts)
}

/// Give the node `key` of session `id` the session by `tunnel`, when the MB-UPF does. `token`
/// is that of the notification of a broadcast session. Returns whether it does.
pub async fn serve(id: u64, token: Option<&str>, key: String, tunnel: Tunnel) -> bool {
    let changed = n4mb_apply::change(id, |s| {
        s.ran_tunnels.insert(key.clone(), tunnel);
        if let Some(token) = token {
            s.add_node_amf(token, &key);
        }
        Ok(())
    })
    .await;
    match changed {
        Ok(changed) if changed.on_mb_upf => true,
        // No MB-UPF has the session: the node is told that it gets no data by this tunnel.
        Ok(changed) => {
            let before = changed.before.ran_tunnels.get(&key).copied();
            let stored = mbsmf_self().read().ok().and_then(|c| {
                c.session_modify(id, |s| match before {
                    Some(tunnel) => s.ran_tunnels.insert(key, tunnel),
                    None => s.ran_tunnels.remove(&key),
                })
            });
            if stored.is_some() {
                n4mb_apply::apply(id).await;
            }
            false
        }
        Err(e) => {
            if let NotChanged::MbUpf(e) = e {
                log::error!("[N4mb] MBS session {id}: no data for NG-RAN node {key}: {e}");
            }
            false
        }
    }
}

/// The 200 to a notification with transport requests (`ContextStatusNotificationResponse`).
pub fn transport_response(body: &Value, answers: Vec<Value>, parts: Vec<SbiPart>) -> SbiResponse {
    let mut response = json!({
        "mbsSessionId": body["mbsSessionId"],
        "n2MbsSmInfoList": answers,
    });
    if let Some(area) = body.get("areaSessionId") {
        response["areaSessionId"] = area.clone();
    }
    match SbiResponse::with_status(200).with_json_body(&response) {
        Ok(r) => parts.into_iter().fold(r, SbiResponse::with_part),
        Err(e) => {
            log::error!("Failed to serialize ContextStatusNotificationResponse: {e}");
            SbiResponse::with_status(500)
        }
    }
}

/// The NG-RAN nodes of a notification that have restarted, or are new in the
/// service area: they do not have the session. Every other event is logged.
pub fn nodes_without_session(session_id: u64, body: &Value) -> Vec<Value> {
    let mut nodes: Vec<Value> = Vec::new();
    for event in list(body, "operationEvents") {
        if event["opEventType"] != "NG_RAN_EVENT" {
            log::info!(
                "MBS session {session_id}: the AMF reports {}",
                event["opEventType"]
            );
        }
        for failure in list(event, "ngranFailureEventList") {
            let (node, kind) = (&failure["ngranId"], &failure["ngranFailureIndication"]);
            log::warn!("MBS session {session_id}: the AMF reports {kind} of NG-RAN node {node}");
            if kind == "NG_RAN_RESTART_OR_START" && node.is_object() && !nodes.contains(node) {
                nodes.push(node.clone());
            }
        }
    }
    nodes
}

fn list<'a>(of: &'a Value, member: &str) -> &'a [Value] {
    of[member].as_array().map_or(&[], Vec::as_slice)
}

/// Bring the AMF context that `token` names up to date with its session, as `scope` says:
/// a ContextUpdate with what the session is now, sent again on
/// [`crate::AMF_RELEASE_RETRY_DELAYS`] while the AMF does not answer.
pub async fn update_context(token: String, scope: UpdateScope) {
    let mut delays = crate::AMF_RELEASE_RETRY_DELAYS.into_iter();
    loop {
        // Read each time: the session may have been released or changed since.
        let Some((context, _)) = held(&token) else {
            log::info!("MBS: a broadcast session ended before its AMF context was updated");
            return;
        };
        let answered = {
            // Not beside a ContextDelete of the same TMGI at this AMF (#1854).
            let _lane = lane::enter(&context.host, context.port, context.tmgi.as_ref()).await;
            let Some((context, session)) = held(&token) else {
                return;
            };
            let answer = namf_client::context_update(&context, &session, &scope).await;
            answer.map(|(body, parts)| (session.id, tunnels(session.id, &body, &parts)))
        };
        if let Some((session_id, tunnels)) = answered {
            if n4mb_apply::store_tunnels(session_id, &token, &tunnels) {
                n4mb_apply::apply(session_id).await;
            }
            return;
        }
        let Some(delay) = delays.next() else {
            log::error!(
                "MBS: AMF {}:{} MBS context {} is not updated ({scope:?}); the NG-RAN keeps \
                 the session as it was",
                context.host,
                context.port,
                context.context_ref,
            );
            return;
        };
        tokio::time::sleep(delay).await;
    }
}

/// What a ContextUpdate is for.
#[derive(Debug)]
pub enum UpdateScope {
    /// The session is to be started at these NG-RAN nodes only.
    Nodes(Vec<Value>),
    /// The session has changed.
    Session { service_area: bool, qos_flows: bool },
}

fn held(token: &str) -> Option<(AmfMbsContext, MbsSession)> {
    let ctx = mbsmf_self();
    let guard = ctx.read().ok()?;
    let (session_id, context) = guard.amf_context_by_token(token)?;
    Some((context, guard.session_find_by_id(session_id)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{MbsSessionType, PlmnId, Tmgi};
    use nextgcore_sbi::server::SbiServer;
    use nextgcore_sbi::test_support::sbi_server_on_free_port;
    use std::collections::VecDeque;
    use std::time::Duration;
    use tokio::sync::mpsc;

    /// The node of the tests, a `GlobalRanNodeId`.
    fn node(gnb: &str) -> Value {
        json!({ "plmnId": { "mcc": "001", "mnc": "01" },
                "gNbId": { "bitLength": 24, "gNBValue": gnb } })
    }

    /// An AMF that answers each request with the next of `statuses` (then 204),
    /// and a broadcast session with a context there. The server, the requests it
    /// gets, the session's ID and the token of the context's notifications.
    async fn session_at_amf(
        service: [u8; 3],
        statuses: &[u16],
    ) -> (SbiServer, mpsc::UnboundedReceiver<SbiRequest>, u64, String) {
        // The AMF of the tests is plaintext, whichever test runs first.
        nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
        let (tx, requests) = mpsc::unbounded_channel();
        let statuses = std::sync::Mutex::new(VecDeque::from(statuses.to_vec()));
        let (server, addr) = sbi_server_on_free_port(move |r: SbiRequest| {
            let _ = tx.send(r);
            let status = statuses.lock().unwrap().pop_front().unwrap_or(204);
            async move { SbiResponse::with_status(status) }
        })
        .await;
        crate::mbsmf_context_init(256);
        let ctx = mbsmf_self();
        let ctx = ctx.read().unwrap();
        let tmgi = Tmgi {
            mbs_service_id: service,
            plmn_id: PlmnId {
                mcc: "001".into(),
                mnc: "01".into(),
            },
        };
        let session = ctx
            .session_add(tmgi.clone(), MbsSessionType::Broadcast)
            .expect("a session");
        let token = ctx.mint_amf_notify_token(session.id).expect("a token");
        assert!(ctx.record_amf_context(
            session.id,
            AmfMbsContext {
                host: addr.ip().to_string(),
                port: addr.port(),
                nf_instance_id: None,
                context_ref: format!("ctx-{}", session.id),
                notify_token: token.clone(),
                tmgi: Some(tmgi),
            },
        ));
        (server, requests, session.id, token)
    }

    async fn notify(token: &str, body: Value, transfer: Option<Vec<u8>>) -> SbiResponse {
        let uri = format!("{}/{token}", namf_client::AMF_NOTIFY_PREFIX);
        let mut request = SbiRequest::post(uri).with_json_body(&body).unwrap();
        if let Some(t) = transfer {
            request = request.with_part(SbiPart::with_content(
                "n2-7",
                crate::APPLICATION_NGAP,
                bytes::Bytes::from(t),
            ));
        }
        crate::mbsmf_sbi_request_handler(request).await
    }

    fn event(indication: &str, nodes: &[Value]) -> Value {
        let list: Vec<Value> = nodes
            .iter()
            .map(|n| json!({ "ngranId": n, "ngranFailureIndication": indication }))
            .collect();
        json!({ "mbsSessionId": {},
                "operationEvents": [{ "opEventType": "NG_RAN_EVENT",
                                      "ngranFailureEventList": list }] })
    }

    /// `BroadcastTransportRequestTransfer` from TS 38.413 and X.691, by hand: the
    /// preambles, the TMGI, then a GTP tunnel at 10.0.0.9 with TEID 0x01020304.
    fn transport_request(tmgi: [u8; 6]) -> Vec<u8> {
        [&[0x00][..], &tmgi, &[0x00, 0x7c, 10, 0, 0, 9, 1, 2, 3, 4]].concat()
    }

    /// #3119: a node that asks for the transport of the session is answered, with
    /// its own ID, in the 200 of the notification.
    #[tokio::test]
    async fn a_transport_request_is_answered_with_a_container_3119() {
        let (_amf, _requests, _, token) = session_at_amf([0x31, 0x19, 0x01], &[]).await;
        let tmgi = [0x31, 0x19, 0x01, 0x00, 0xf1, 0x10];
        let body = json!({
            "mbsSessionId": { "tmgi": { "mbsServiceId": "311901" } },
            "areaSessionId": 5,
            "n2MbsSmInfoList": [
                { "ngapIeType": "MBS_SES_RSP", "ngapData": { "contentId": "n2-6" } },
                { "ngapIeType": "BC_TRA_REQ", "ngapData": { "contentId": "n2-7" },
                  "ranId": node("000001") },
            ],
        });
        let rsp = notify(&token, body.clone(), Some(transport_request(tmgi))).await;
        assert_eq!(rsp.status, 200, "{:?}", rsp.http.content);
        let answer: Value = serde_json::from_str(rsp.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(
            answer,
            json!({
                "mbsSessionId": body["mbsSessionId"],
                "areaSessionId": 5,
                "n2MbsSmInfoList": [{ "ngapIeType": "BC_TRA_FAIL",
                                      "ngapData": { "contentId": "n2-1" },
                                      "ranId": node("000001") }],
            })
        );
        // The Failure Transfer by hand: preambles, TMGI, cause transport /
        // transport-resource-unavailable.
        let failure = [&[0x00][..], &tmgi, &[0x20]].concat();
        assert_eq!(rsp.http.parts.len(), 1);
        assert_eq!(rsp.http.parts[0].content_id.as_deref(), Some("n2-1"));
        assert_eq!(rsp.http.parts[0].data[..], failure[..]);

        let other = [0xff, 0xff, 0xff, 0x00, 0xf1, 0x10];
        for (transfer, why) in [
            (Some(transport_request(other)), "another session's TMGI"),
            (Some(vec![0x00, 0x01]), "not a transfer"),
            (None, "no such part"),
        ] {
            let rsp = notify(&token, body.clone(), transfer).await;
            assert_eq!(rsp.status, 400, "{why}");
        }
    }

    /// #3119: a restarted or new node gets the session again, by a ContextUpdate
    /// for this node only, which is repeated while the AMF fails.
    #[tokio::test]
    async fn a_restarted_node_gets_the_session_again_3119() {
        let (_amf, mut requests, id, token) = session_at_amf([0x31, 0x19, 0x02], &[503]).await;
        let restarted = [node("000001"), node("000002"), node("000001")];
        let rsp = notify(&token, event("NG_RAN_RESTART_OR_START", &restarted), None).await;
        assert_eq!(rsp.status, 204);
        for attempt in ["first", "after the 503"] {
            let update = tokio::time::timeout(Duration::from_secs(10), requests.recv())
                .await
                .expect(attempt)
                .unwrap();
            assert_eq!(
                update.header.uri,
                format!("/namf-mbs-bc/v1/mbs-contexts/ctx-{id}/update")
            );
            let body: Value =
                serde_json::from_str(update.http.content.as_deref().unwrap()).unwrap();
            assert_eq!(body["ranIdList"], json!(restarted[..2]), "each node once");
            assert_eq!(body["n2MbsSmInfo"]["ngapIeType"], "MBS_SES_REQ");
            let flows = crate::service_info::default_flows();
            let transfer = n2_mbs_transfer::setup_or_mod_request_transfer(&flows).unwrap();
            assert_eq!(update.http.parts[0].data[..], transfer[..]);
        }
        let more = tokio::time::timeout(Duration::from_millis(300), requests.recv()).await;
        assert!(more.is_err(), "the 204 ends it");
    }

    /// #3119: a node that is gone has no use for the session, and an AMF that
    /// refuses the update is not asked again.
    #[tokio::test]
    async fn no_update_is_sent_for_a_lost_node_or_after_a_refusal_3119() {
        let (_amf, mut requests, _, token) = session_at_amf([0x31, 0x19, 0x03], &[404]).await;
        for lost in [
            "NG_RAN_FAILURE_WITHOUT_RESTART",
            "NG_RAN_NOT_REACHABLE",
            "NG_RAN_REQUIRED_RELEASE",
        ] {
            let rsp = notify(&token, event(lost, &[node("000001")]), None).await;
            assert_eq!(rsp.status, 204, "{lost}");
        }
        // The first update there is, then, is the one for node 2.
        let restart = event("NG_RAN_RESTART_OR_START", &[node("000002")]);
        assert_eq!(notify(&token, restart, None).await.status, 204);
        let update = tokio::time::timeout(Duration::from_secs(10), requests.recv())
            .await
            .expect("an update")
            .unwrap();
        let body: Value = serde_json::from_str(update.http.content.as_deref().unwrap()).unwrap();
        assert_eq!(body["ranIdList"], json!([node("000002")]));
        let more = tokio::time::timeout(Duration::from_millis(300), requests.recv()).await;
        assert!(more.is_err(), "404 is an answer");
    }
}
