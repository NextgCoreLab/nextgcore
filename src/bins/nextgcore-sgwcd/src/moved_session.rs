//! A PDN connection that another node has set up and that moves to this Serving GW (#3703):
//! TS 23.401 §5.3.3.1 steps 8 to 11, and with them TS 23.502 §4.11.1.3.2 for a UE from 5GS.
//!
//! The MME says so with the Operation Indication of its Create Session Request (TS 29.274
//! Table 7.2.1-1), and gives the F-TEIDs of the PDN GW. The PDN GW has the connection, so it
//! gets a Modify Bearer Request and no Create Session Request. The order here:
//! 1. the SGW-U gets the rules of all bearers;
//! 2. the PDN GW gets the F-TEIDs of this Serving GW;
//! 3. the MME gets its Create Session Response.
//!
//! A connection that fails on the way is deleted at the PDN GW too. The MME cannot do it: it
//! reaches the PDN GW only through a Serving GW that has the connection.
//!
//! Without the Operation Indication the UE comes with a handover (#3706, TS 23.401 §5.5.1.2.2
//! step 4, TS 23.502 §4.11.1.2.1). Until then it uses the connection where it is, so the PDN GW
//! hears nothing of the preparation, nor of its end. The MME's Modify Bearer Request says that
//! the UE is here (steps 15 to 17): the SGW-U gets the eNB's F-TEIDs, then the PDN GW gets
//! those of this Serving GW, then the MME gets its answer.
//!
//! A UE that takes a PDU session from 5GS without N26 (#3707, TS 23.502 §4.11.2.2) gets a new
//! connection here, and its PDN GW a Create Session Request, both with the Handover Indication.
//! The PDN GW sends no downlink yet. The MME's Modify Bearer Request with the indication goes on
//! to the PDN GW in the same way (TS 23.401 §5.3.2.1 steps 23 to 24).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use nextgcore_gtp::v2::{Gtp2BearerContextIe, Gtp2IeType, Gtp2Message};

use crate::context::{sgwc_self, IpAddr as Addresses, SgwcSess};
use crate::gtp_path;
use crate::pfcp_path::{self, S11Continuation};
use crate::s11_handler::gtp_cause;
use crate::s11_parse::{MovedConnection, ParsedCreateSessionRequest};
use crate::sxa_handler::pfcp_modify;
use crate::{s11_build, sxa_response};

/// The port of GTP-C (TS 29.274 §4.2.1).
const GTPC_PORT: u16 = 2123;

/// How long a prepared handover waits for the UE. The MME ends it before that; this is for an MME
/// that restarted or is gone.
pub(crate) const PREPARATION_LIMIT: Duration = Duration::from_secs(120);

/// Where the PDN GW with these S5/S8-C addresses is reached: the configured one if it is that
/// one, so that its port counts, and else the address itself.
pub(crate) fn pgw_at(v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> Option<SocketAddr> {
    let configured = sgwc_self().pgw_s5c_peer();
    let is_it = |peer: &SocketAddr| match peer.ip().to_canonical() {
        IpAddr::V4(ip) => v4 == Some(ip),
        IpAddr::V6(ip) => v6 == Some(ip),
    };
    configured.filter(is_it).or_else(|| {
        let ip = v4.map(IpAddr::V4).or(v6.map(IpAddr::V6))?;
        Some(SocketAddr::new(ip, GTPC_PORT))
    })
}

impl MovedConnection {
    pub(crate) fn pgw(&self) -> Option<SocketAddr> {
        pgw_at(
            self.pgw_c.ipv4_addr.map(Ipv4Addr::from),
            self.pgw_c.ipv6_addr.map(Ipv6Addr::from),
        )
    }
}

/// End a connection at its PDN GW that never got a session here.
pub(crate) fn refuse(parsed: &ParsedCreateSessionRequest, why: &str) {
    let Some(moved) = parsed.moved.as_ref().filter(|m| !m.handover_prepared) else {
        return;
    };
    if let Some(pgw) = moved.pgw() {
        gtp_path::abandon_pgw_session_at(pgw, moved.pgw_c.teid, parsed.bearer.ebi, why);
    }
}

/// Store what the MME knows of the connection. From here on, whoever abandons the session also
/// ends it at the PDN GW, but not one whose handover is prepared only. `false` when the session
/// is gone.
pub(crate) fn take_over(sess_id: u64, parsed: &ParsedCreateSessionRequest) -> bool {
    let Some(moved) = parsed.moved.as_ref() else {
        return true;
    };
    let stored = sgwc_self().sess_modify(sess_id, |s| {
        s.moved_here = true;
        s.handover_prepared = moved.handover_prepared.then(Instant::now);
        s.pgw_s5c_teid = moved.pgw_c.teid;
        s.pgw_addr = moved.pgw_c.ipv4_addr.map(Ipv4Addr::from);
        s.pgw_addr6 = moved.pgw_c.ipv6_addr.map(Ipv6Addr::from);
        if let Some(paa) = parsed.paa.as_ref() {
            s.paa.pdn_type = paa.pdn_type;
            s.paa.ipv4_addr = paa.ipv4_addr.map(Ipv4Addr::from);
            s.paa.ipv6_addr = paa.ipv6_addr.map(Ipv6Addr::from);
        }
    });
    stored.is_some()
}

/// Add the dedicated bearers and point the uplink of every bearer at the PGW-U. `Err` holds the
/// cause for the MME.
pub(crate) fn add_bearers(
    sess_id: u64,
    parsed: &ParsedCreateSessionRequest,
    gtpu_addr: Ipv4Addr,
) -> Result<(), u8> {
    let Some(moved) = parsed.moved.as_ref() else {
        return Ok(());
    };
    let ctx = sgwc_self();
    for bearer in &moved.dedicated {
        let added = ctx
            .bearer_add(sess_id)
            .ok_or(gtp_cause::NO_RESOURCES_AVAILABLE)?;
        ctx.bearer_modify(added.id, |b| b.ebi = bearer.ebi);
        gtp_path::provision_bearer(added.id, &bearer.qos, gtpu_addr);
    }
    for bearer in std::iter::once(&parsed.bearer).chain(&moved.dedicated) {
        let uplink = ctx
            .bearer_find_by_sess_ebi(sess_id, bearer.ebi)
            .and_then(|b| ctx.ul_tunnel_in_bearer(b.id));
        let (Some(uplink), Some(pgw_u)) = (uplink, bearer.pgw_u.as_ref()) else {
            return Err(gtp_cause::SYSTEM_FAILURE);
        };
        ctx.tunnel_modify(uplink.id, |t| {
            t.remote_teid = pgw_u.teid;
            t.remote_ip = Addresses {
                ipv4: pgw_u.ipv4_addr.map(Ipv4Addr::from),
                ipv6: pgw_u.ipv6_addr.map(Ipv6Addr::from),
            };
        });
    }
    Ok(())
}

/// The MME says that the UE is here, at `uli`, and whether its connection is handed over from
/// 5GS without N26. The time of a prepared handover starts again: the
/// SGW-U and the PDN GW are still to answer.
pub(crate) fn ue_arrives(sess_id: u64, uli: Option<&Vec<u8>>, handover: bool) {
    sgwc_self().sess_modify(sess_id, |s| {
        if s.handover_prepared.is_some() {
            s.handover_prepared = Some(Instant::now());
            s.uli = uli.cloned().or(s.uli.take());
        }
        // Until the PDN GW is told: a second request can come before that.
        s.hands_over |= handover;
    });
}

/// End the preparations that nobody ended, here and at the SGW-U.
pub(crate) fn end_late_preparations(now: Instant) {
    let late = sgwc_self().sess_ids_where(|s| {
        let since = s.handover_prepared;
        since.is_some_and(|at| now.saturating_duration_since(at) >= PREPARATION_LIMIT)
    });
    for sess_id in late {
        gtp_path::abandon_established_session(sess_id, "the UE of its handover did not come");
    }
}

/// The SGW-U switched the bearers of `sess_id` for the Modify Bearer Request `join`. When the UE
/// came with a handover, from 5GS too, its PDN GW is told now, and `true` says that the MME waits
/// for that.
pub(crate) fn ue_arrived(join: u64, sess_id: u64) -> bool {
    let sess = sgwc_self().sess_modify(sess_id, |s| {
        let before = s.clone();
        s.hands_over = false;
        before
    });
    let Some(sess) = sess.filter(|s| s.handover_prepared.is_some() || s.hands_over) else {
        return false;
    };
    tell_pgw(&sess, S11Continuation::ModifyBearer { join, sess_id });
    true
}

/// The PDN GW does not send the connection's downlink here.
fn failed(sess_id: u64, continuation: S11Continuation, cause: u8, why: &str) {
    match continuation {
        S11Continuation::CreateSession { peer, seq, teid } => {
            sxa_response::create_session_failed(sess_id, (peer, seq, teid), cause, why)
        }
        // The MME has the connection and ends it (TS 23.401 §5.5.1.2.2 step 17).
        S11Continuation::ModifyBearer { join, .. } => {
            log::warn!("Session {sess_id} after the handover: {why} (cause {cause})");
            sxa_response::modify_bearer_session_done(join, sess_id, Some(cause));
        }
        _ => {}
    }
}

/// The SGW-U has the rules: tell the PDN GW where the downlink goes now. Its answer, or its
/// silence, continues the MME's request.
pub(crate) fn tell_pgw(sess: &SgwcSess, continuation: S11Continuation) {
    let (Some(server), Some(pgw)) = (gtp_path::s11_server(), sgwc_self().pgw_peer_of(sess)) else {
        let why = "there is no way to its PDN GW";
        return failed(sess.id, continuation, gtp_cause::SYSTEM_FAILURE, why);
    };
    let seq = server.alloc_sequence();
    let msg = match s11_build::build_s5c_modify_bearer_request(sess, seq) {
        Ok(msg) => msg,
        Err(e) => {
            log::error!("S5/S8 Modify Bearer Request: {e}");
            let why = "its request was not built";
            return failed(sess.id, continuation, gtp_cause::SYSTEM_FAILURE, why);
        }
    };
    // Before the request goes out: the answer can be faster than this thread.
    gtp_path::register_pending_s5c(seq, sess.id, continuation);
    if let Err(e) = server.send_request(pgw, &msg, sess.id) {
        log::error!("S5/S8 Modify Bearer Request of session {}: {e}", sess.id);
        if let Some((sess_id, continuation)) = gtp_path::take_pending_s5c(seq) {
            let why = "its PDN GW could not be told";
            let cause = gtp_cause::REMOTE_PEER_NOT_RESPONDING;
            failed(sess_id, continuation, cause, why);
        }
    }
}

/// The PDN GW answered the Modify Bearer Request `seq`, or never did (`None`).
pub(crate) fn pgw_answered(seq: u32, answer: Option<&Gtp2Message>) {
    let Some((sess_id, continuation)) = gtp_path::take_pending_s5c(seq) else {
        log::debug!("S5/S8 Modify Bearer Response seq={seq} answers no request of this node");
        return;
    };
    let cause = match answer {
        Some(msg) => msg
            .get_ie(Gtp2IeType::Cause as u8, 0)
            .and_then(|ie| ie.value.first().copied())
            .unwrap_or(gtp_cause::MANDATORY_IE_MISSING),
        None => gtp_cause::REMOTE_PEER_NOT_RESPONDING,
    };
    let accepted = [
        gtp_cause::REQUEST_ACCEPTED,
        gtp_cause::REQUEST_ACCEPTED_PARTIALLY,
    ];
    if !accepted.contains(&cause) {
        let why = format!("its PDN GW did not take the new Serving GW (cause {cause})");
        return failed(sess_id, continuation, cause, &why);
    }
    let refused = answer.map(refused_bearers).unwrap_or_default();
    let default = sgwc_self().default_bearer_in_sess(sess_id).map(|b| b.ebi);
    if default.is_some_and(|ebi| refused.contains(&ebi)) {
        let why = "its PDN GW refused the default bearer";
        let cause = gtp_cause::REQUEST_REJECTED_REASON_NOT_SPECIFIED;
        return failed(sess_id, continuation, cause, why);
    }
    for ebi in refused {
        remove_bearer(sess_id, ebi);
    }
    match continuation {
        S11Continuation::CreateSession { peer, seq, teid } => {
            sxa_response::answer_created(sess_id, (peer, seq, teid))
        }
        S11Continuation::ModifyBearer { join, .. } => {
            sgwc_self().sess_modify(sess_id, |s| s.handover_prepared = None);
            sxa_response::modify_bearer_session_done(join, sess_id, None);
        }
        _ => {}
    }
}

/// The bearers that the PDN GW did not modify: Table 7.2.8-2 has a cause for each, and Table
/// 7.2.8-3 those to remove (instance 1).
fn refused_bearers(msg: &Gtp2Message) -> Vec<u8> {
    let refused = |ie: &nextgcore_gtp::v2::Gtp2Ie| {
        let bearer = Gtp2BearerContextIe::decode(&ie.value).ok()?;
        let cause = bearer.cause().ok().flatten();
        let refused =
            ie.instance == 1 || cause.is_some_and(|c| c.cause != gtp_cause::REQUEST_ACCEPTED);
        refused.then(|| bearer.ebi().ok()).flatten()
    };
    msg.get_ies(Gtp2IeType::BearerContext as u8)
        .into_iter()
        .filter_map(refused)
        .collect()
}

fn remove_bearer(sess_id: u64, ebi: u8) {
    let ctx = sgwc_self();
    let Some(bearer) = ctx.bearer_find_by_sess_ebi(sess_id, ebi) else {
        return;
    };
    log::warn!("The PDN GW did not take EPS bearer {ebi} of session {sess_id}: removed");
    // While the tunnels still name the rules.
    if let Err(e) =
        pfcp_path::send_bearer_modification_request(bearer.id, 0, None, pfcp_modify::REMOVE)
    {
        log::warn!("The rules of EPS bearer {ebi} were not removed at the SGW-U: {e}");
    }
    ctx.bearer_remove(bearer.id);
}
