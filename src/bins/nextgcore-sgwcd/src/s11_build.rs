//! SGWC S11 / S5-C Message Builders (TS 29.274)
//!
//! Port of src/sgwc/s11-build.c and src/sgwc/s5c-build.c. All messages are
//! built with the nextgcore-gtp GTPv2-C codec (proper TLV framing); there is no
//! hand-rolled byte layout in this module.

use std::net::{Ipv4Addr, Ipv6Addr};

use nextgcore_gtp::v2::header::{Gtp2Header, Gtp2MessageType};
use nextgcore_gtp::v2::ie::{
    Gtp2AmbrIe, Gtp2ApnIe, Gtp2ApnRestrictionIe, Gtp2BearerContextIe, Gtp2BearerQosIe, Gtp2CauseIe,
    Gtp2EbiIe, Gtp2FTeidIe, Gtp2Ie, Gtp2IeType, Gtp2IndicationIe, Gtp2PaaIe, Gtp2PdnTypeIe,
    Gtp2RatTypeIe, Gtp2RecoveryIe, Gtp2SelectionModeIe,
};
use nextgcore_gtp::v2::message::Gtp2Message;

use crate::context::{sgwc_self, SgwcBearer, SgwcSess, SgwcTunnel};
use crate::s11_handler::gtp_cause;

// ============================================================================
// GTP F-TEID Interface Types (TS 29.274 Section 8.22)
// ============================================================================

pub mod f_teid_interface {
    pub const S1_U_ENODEB_GTP_U: u8 = 0;
    pub const S1_U_SGW_GTP_U: u8 = 1;
    pub const S5_S8_SGW_GTP_U: u8 = 4;
    pub const S5_S8_PGW_GTP_U: u8 = 5;
    pub const S5_S8_SGW_GTP_C: u8 = 6;
    pub const S5_S8_PGW_GTP_C: u8 = 7;
    pub const S11_MME_GTP_C: u8 = 10;
    pub const S11_S4_SGW_GTP_C: u8 = 11;
    /// SGW/UPF GTP-U interface for DL data forwarding.
    ///
    /// #48: this said **22**, which TS 29.274 §8.22 defines as "SGSN GTP-U interface
    /// for data forwarding". The authoritative value is 23, and Table 7.2.19-2 NOTE 3
    /// says so twice over: "for DL data forwarding the SGW shall set the interface type
    /// in the F-TEID to 23". Inert until #48 because nothing allocated a forwarding
    /// tunnel, so the emitting branch was never taken -- the same latency that hid
    /// `smfd`'s S_NSSAI=250 (#321).
    pub const SGW_GTP_U_DL_DATA_FORWARDING: u8 = 23;
    /// SGW GTP-U interface for UL data forwarding.
    ///
    /// #48: this said **23**, which is the DL value above, so the two directions would
    /// have gone out indistinguishable. Table 7.2.19-2 NOTE 4: "for UL data forwarding
    /// the SGW shall set the interface type in the F-TEID to 28".
    pub const SGW_GTP_U_UL_DATA_FORWARDING: u8 = 28;
}

/// RAT Type values (TS 29.274 Section 8.17)
pub mod rat_type {
    pub const EUTRAN: u8 = 6;
}

// ============================================================================
// Helpers
// ============================================================================

/// Build an F-TEID IE from explicit local addresses. At least one address
/// family must be present (TS 29.274 Section 8.22).
pub fn fteid(
    interface_type: u8,
    teid: u32,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
) -> Result<Gtp2FTeidIe, String> {
    match (ipv4, ipv6) {
        (Some(v4), Some(v6)) => Ok(Gtp2FTeidIe::new_dual(
            interface_type,
            teid,
            v4.octets(),
            v6.octets(),
        )),
        (Some(v4), None) => Ok(Gtp2FTeidIe::new_ipv4(interface_type, teid, v4.octets())),
        (None, Some(v6)) => Ok(Gtp2FTeidIe::new_ipv6(interface_type, teid, v6.octets())),
        (None, None) => Err(format!(
            "F-TEID interface type {interface_type} has no local address configured"
        )),
    }
}

/// Build an F-TEID IE for a tunnel's local endpoint
fn fteid_from_tunnel(interface_type: u8, tunnel: &SgwcTunnel) -> Result<Gtp2FTeidIe, String> {
    fteid(
        interface_type,
        tunnel.local_teid,
        tunnel.local_addr,
        tunnel.local_addr6,
    )
}

/// Build the PAA IE from session state, if an address has been allocated
/// The PAA for the S5/S8 Create Session Request (#491): an allocated one if the
/// session holds it, else the MME's request, else a dynamic-allocation request for
/// the requested PDN type. `None` only when not even a PDN type is known.
fn s5c_create_session_paa(sess: &SgwcSess) -> Option<Gtp2PaaIe> {
    paa_ie(sess)
        .or_else(|| sess.requested_paa.clone())
        .or_else(|| match sess.paa.pdn_type {
            1 => Some(Gtp2PaaIe::ipv4([0; 4])),
            2 => Some(Gtp2PaaIe::ipv6(64, [0; 16])),
            3 => Some(Gtp2PaaIe::ipv4v6([0; 4], 64, [0; 16])),
            4 | 5 => Some(Gtp2PaaIe {
                pdn_type: sess.paa.pdn_type,
                ipv4_addr: None,
                ipv6_prefix_len: None,
                ipv6_addr: None,
            }),
            _ => None,
        })
}

fn paa_ie(sess: &SgwcSess) -> Option<Gtp2PaaIe> {
    match (sess.paa.pdn_type, sess.paa.ipv4_addr, sess.paa.ipv6_addr) {
        (1, Some(v4), _) => Some(Gtp2PaaIe::ipv4(v4.octets())),
        (2, _, Some(v6)) => Some(Gtp2PaaIe::ipv6(64, v6.octets())),
        (3, Some(v4), Some(v6)) => Some(Gtp2PaaIe::ipv4v6(v4.octets(), 64, v6.octets())),
        _ => None,
    }
}

/// Build the Bearer QoS IE from bearer state
fn bearer_qos_ie(bearer: &SgwcBearer) -> Gtp2BearerQosIe {
    let mut qos = Gtp2BearerQosIe::new(
        bearer.qci,
        bearer.mbr_ul,
        bearer.mbr_dl,
        bearer.gbr_ul,
        bearer.gbr_dl,
    );
    qos.pl = bearer.arp_priority_level;
    qos.pci = bearer.arp_pci;
    qos.pvi = bearer.arp_pvi;
    qos
}

/// Build the ARP IE (TS 29.274 Section 8.55): one octet with the same
/// PCI/PL/PVI layout as the Bearer QoS ARP octet.
fn arp_ie(bearer: &SgwcBearer) -> nextgcore_gtp::v2::ie::Gtp2Ie {
    let mut arp = 0u8;
    if bearer.arp_pci {
        arp |= 0x40;
    }
    arp |= (bearer.arp_priority_level & 0x0F) << 2;
    if bearer.arp_pvi {
        arp |= 0x01;
    }
    nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(Gtp2IeType::Arp as u8, 0, &[arp])
}

fn new_message(message_type: Gtp2MessageType, teid: u32, sequence_number: u32) -> Gtp2Message {
    Gtp2Message::new(Gtp2Header::new(message_type as u8, teid, sequence_number))
}

// ============================================================================
// Generic triggered error message
// ============================================================================

/// Build a triggered (response) message that carries only a Cause IE.
/// Used for all reject paths (TS 29.274 Section 7.7).
pub fn build_error_response(
    response_type: u8,
    teid: u32,
    sequence_number: u32,
    cause: u8,
    offending_ie_type: Option<u8>,
) -> Gtp2Message {
    let mut msg = Gtp2Message::new(Gtp2Header::new(response_type, teid, sequence_number));
    let cause_ie = match offending_ie_type {
        Some(ie_type) => Gtp2CauseIe::with_offending_ie(cause, ie_type, 0, 0),
        None => Gtp2CauseIe::new(cause),
    };
    msg.add_ie(cause_ie.to_ie(0));
    msg
}

// ============================================================================
// S11 Triggered Messages (SGW -> MME)
// ============================================================================

/// Build Create Session Response (TS 29.274 Section 7.2.2)
/// Port of sgwc_s11_build_create_session_response
pub fn build_create_session_response(
    sess: &SgwcSess,
    sequence_number: u32,
    restart_counter: u8,
) -> Result<Gtp2Message, String> {
    let ctx = sgwc_self();
    let sgwc_ue = ctx
        .ue_find_by_id(sess.sgwc_ue_id)
        .ok_or_else(|| "UE not found".to_string())?;

    let mut msg = new_message(
        Gtp2MessageType::CreateSessionResponse,
        sgwc_ue.mme_s11_teid,
        sequence_number,
    );

    // Cause (M)
    msg.add_ie(Gtp2CauseIe::new(gtp_cause::REQUEST_ACCEPTED).to_ie(0));

    // Sender F-TEID for control plane: S11/S4 SGW GTP-C (C, instance 0)
    let s11_addr = ctx.s11_address();
    msg.add_ie(
        fteid(
            f_teid_interface::S11_S4_SGW_GTP_C,
            sgwc_ue.sgw_s11_teid,
            s11_addr,
            None,
        )?
        .to_ie(0),
    );

    // PGW S5/S8 F-TEID for control plane (C, instance 1) when known
    if sess.pgw_s5c_teid != 0 {
        if let Ok(pgw_fteid) = fteid(
            f_teid_interface::S5_S8_PGW_GTP_C,
            sess.pgw_s5c_teid,
            sess.pgw_addr,
            sess.pgw_addr6,
        ) {
            msg.add_ie(pgw_fteid.to_ie(1));
        }
    }

    // PAA (C, instance 0)
    if let Some(paa) = paa_ie(sess) {
        msg.add_ie(paa.to_ie(0));
    }

    if let Some(options) = &sess.pgw_options {
        msg.add_ie(options.to_ie());
    }

    // APN Restriction (C, instance 0)
    let mut restriction_buf = bytes::BytesMut::new();
    Gtp2ApnRestrictionIe::new(0).encode(&mut restriction_buf, 0);
    {
        let mut b = restriction_buf.freeze();
        msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::decode(&mut b).map_err(|e| e.to_string())?);
    }

    // APN-AMBR (C, instance 0)
    if sess.ambr_ul != 0 || sess.ambr_dl != 0 {
        let mut ambr_buf = bytes::BytesMut::new();
        Gtp2AmbrIe::new(sess.ambr_ul, sess.ambr_dl).encode(&mut ambr_buf, 0);
        let mut b = ambr_buf.freeze();
        msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::decode(&mut b).map_err(|e| e.to_string())?);
    }

    // Bearer Contexts created (M, instance 0): one grouped IE per bearer
    let mut bearer_count = 0;
    for bearer_id in &sess.bearer_ids {
        let Some(bearer) = ctx.bearer_find_by_id(*bearer_id) else {
            continue;
        };
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(bearer.ebi);
        bc.set_cause(&Gtp2CauseIe::new(gtp_cause::REQUEST_ACCEPTED));

        // S1-U SGW F-TEID (instance 0): uplink tunnel local endpoint
        if let Some(ul_tunnel) = ctx.ul_tunnel_in_bearer(bearer.id) {
            bc.set_fteid(
                0,
                &fteid_from_tunnel(f_teid_interface::S1_U_SGW_GTP_U, &ul_tunnel)?,
            );
            // #1132, TS 29.274 Table 7.2.2-2: the S5/S8-U PGW F-TEID (instance 2,
            // interface type 5) on S11 once the PGW-U endpoint is known: the
            // uplink tunnel's remote end (s5c_handler sets it from the PGW's
            // Create Session Response). mmed carries it into N26.
            if ul_tunnel.remote_teid != 0 {
                if let Ok(pgw_u) = fteid(
                    f_teid_interface::S5_S8_PGW_GTP_U,
                    ul_tunnel.remote_teid,
                    ul_tunnel.remote_ip.ipv4,
                    ul_tunnel.remote_ip.ipv6,
                ) {
                    bc.set_fteid(2, &pgw_u);
                }
            }
        }
        msg.add_bearer_context(0, &bc);
        bearer_count += 1;
    }
    if bearer_count == 0 {
        return Err("Create Session Response requires at least one bearer context".to_string());
    }

    // Recovery (C)
    let mut rec_buf = bytes::BytesMut::new();
    Gtp2RecoveryIe::new(restart_counter).encode(&mut rec_buf, 0);
    let mut b = rec_buf.freeze();
    msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::decode(&mut b).map_err(|e| e.to_string())?);

    Ok(msg)
}

/// Build Modify Bearer Response (TS 29.274 Section 7.2.8)
pub fn build_modify_bearer_response(
    sess: &SgwcSess,
    sequence_number: u32,
    cause: u8,
) -> Result<Gtp2Message, String> {
    let ctx = sgwc_self();
    let sgwc_ue = ctx
        .ue_find_by_id(sess.sgwc_ue_id)
        .ok_or_else(|| "UE not found".to_string())?;

    let mut msg = new_message(
        Gtp2MessageType::ModifyBearerResponse,
        sgwc_ue.mme_s11_teid,
        sequence_number,
    );

    // Cause (M)
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));

    // Bearer Contexts modified (C, instance 0)
    if cause == gtp_cause::REQUEST_ACCEPTED {
        for bearer_id in &sess.bearer_ids {
            let Some(bearer) = ctx.bearer_find_by_id(*bearer_id) else {
                continue;
            };
            let mut bc = Gtp2BearerContextIe::new();
            bc.set_ebi(bearer.ebi);
            bc.set_cause(&Gtp2CauseIe::new(gtp_cause::REQUEST_ACCEPTED));
            if let Some(ul_tunnel) = ctx.ul_tunnel_in_bearer(bearer.id) {
                if let Ok(ft) = fteid_from_tunnel(f_teid_interface::S1_U_SGW_GTP_U, &ul_tunnel) {
                    bc.set_fteid(0, &ft);
                }
            }
            msg.add_bearer_context(0, &bc);
        }
    }

    Ok(msg)
}

/// Build a Modify Bearer Response (TS 29.274 Table 7.2.8-1) that answers each
/// bearer of the request on its own (#766):
/// - `modified`: the bearers switched, each a "Bearer Context modified"
///   (instance 0) with Cause Request accepted and the S1-U SGW F-TEID;
/// - `marked_for_removal`: (EBI, cause) of the bearers the SGW does not hold,
///   each a "Bearer Context marked for removal" (instance 1).
pub fn build_modify_bearer_response_per_bearer(
    mme_s11_teid: u32,
    sequence_number: u32,
    cause: u8,
    modified: &[(u64, u8)],
    marked_for_removal: &[(u8, u8)],
) -> Gtp2Message {
    let ctx = sgwc_self();
    let mut msg = new_message(
        Gtp2MessageType::ModifyBearerResponse,
        mme_s11_teid,
        sequence_number,
    );
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
    for (bearer_id, ebi) in modified {
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(*ebi);
        bc.set_cause(&Gtp2CauseIe::new(gtp_cause::REQUEST_ACCEPTED));
        if let Some(ul_tunnel) = ctx.ul_tunnel_in_bearer(*bearer_id) {
            if let Ok(ft) = fteid_from_tunnel(f_teid_interface::S1_U_SGW_GTP_U, &ul_tunnel) {
                bc.set_fteid(0, &ft);
            }
        }
        msg.add_bearer_context(0, &bc);
    }
    for (ebi, bearer_cause) in marked_for_removal {
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(*ebi);
        bc.set_cause(&Gtp2CauseIe::new(*bearer_cause));
        msg.add_bearer_context(1, &bc);
    }
    msg
}

/// Build Delete Session Response (TS 29.274 Section 7.2.10)
pub fn build_delete_session_response(
    mme_s11_teid: u32,
    sequence_number: u32,
    cause: u8,
) -> Gtp2Message {
    build_error_response(
        Gtp2MessageType::DeleteSessionResponse as u8,
        mme_s11_teid,
        sequence_number,
        cause,
        None,
    )
}

/// Build Release Access Bearers Response (TS 29.274 Section 7.2.22)
pub fn build_release_access_bearers_response(
    mme_s11_teid: u32,
    sequence_number: u32,
    cause: u8,
) -> Gtp2Message {
    build_error_response(
        Gtp2MessageType::ReleaseAccessBearersResponse as u8,
        mme_s11_teid,
        sequence_number,
        cause,
        None,
    )
}

/// Build Downlink Data Notification (TS 29.274 Section 7.2.11)
/// `cause` is present only when the DDN is triggered by an Error Indication
/// (per the Cause IE condition in Table 7.2.11-1).
pub fn build_downlink_data_notification(
    bearer: &SgwcBearer,
    sequence_number: u32,
    cause: Option<u8>,
) -> Result<Gtp2Message, String> {
    let ctx = sgwc_self();
    let sgwc_ue = ctx
        .ue_find_by_id(bearer.sgwc_ue_id)
        .ok_or_else(|| "UE not found".to_string())?;

    let mut msg = new_message(
        Gtp2MessageType::DownlinkDataNotification,
        sgwc_ue.mme_s11_teid,
        sequence_number,
    );

    // Cause (C)
    if let Some(cause) = cause {
        msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));
    }

    // EPS Bearer ID (C, instance 0)
    msg.add_ie(Gtp2EbiIe::new(bearer.ebi).to_ie(0));

    // Allocation/Retention Priority (C, instance 0)
    msg.add_ie(arp_ie(bearer));

    Ok(msg)
}

/// Build Create Indirect Data Forwarding Tunnel Response (TS 29.274 Section 7.2.18)
pub fn build_create_indirect_data_forwarding_tunnel_response(
    sgwc_ue_id: u64,
    sequence_number: u32,
    cause: u8,
) -> Result<Gtp2Message, String> {
    let ctx = sgwc_self();
    let sgwc_ue = ctx
        .ue_find_by_id(sgwc_ue_id)
        .ok_or_else(|| "UE not found".to_string())?;

    let mut msg = new_message(
        Gtp2MessageType::CreateIndirectDataForwardingTunnelResponse,
        sgwc_ue.mme_s11_teid,
        sequence_number,
    );

    // Cause (M)
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));

    // Sender F-TEID (C, instance 0)
    if let Ok(sender) = fteid(
        f_teid_interface::S11_S4_SGW_GTP_C,
        sgwc_ue.sgw_s11_teid,
        ctx.s11_address(),
        None,
    ) {
        msg.add_ie(sender.to_ie(0));
    }

    // Bearer Contexts (C): one per bearer with allocated forwarding tunnels
    if cause == gtp_cause::REQUEST_ACCEPTED {
        for sess_id in &sgwc_ue.sess_ids {
            let Some(sess) = ctx.sess_find_by_id(*sess_id) else {
                continue;
            };
            for bearer_id in &sess.bearer_ids {
                let Some(bearer) = ctx.bearer_find_by_id(*bearer_id) else {
                    continue;
                };
                let mut bc = Gtp2BearerContextIe::new();
                bc.set_ebi(bearer.ebi);
                bc.set_cause(&Gtp2CauseIe::new(gtp_cause::REQUEST_ACCEPTED));

                // DL / UL data forwarding F-TEIDs when tunnels exist
                for tunnel_id in &bearer.tunnel_ids {
                    let Some(tunnel) = ctx.tunnel_find_by_id(*tunnel_id) else {
                        continue;
                    };
                    match tunnel.interface_type {
                        crate::context::gtp_interface::SGW_GTP_U_DL_DATA_FORWARDING => {
                            if let Ok(ft) = fteid_from_tunnel(
                                f_teid_interface::SGW_GTP_U_DL_DATA_FORWARDING,
                                &tunnel,
                            ) {
                                bc.set_fteid(0, &ft);
                            }
                        }
                        crate::context::gtp_interface::SGW_GTP_U_UL_DATA_FORWARDING => {
                            if let Ok(ft) = fteid_from_tunnel(
                                f_teid_interface::SGW_GTP_U_UL_DATA_FORWARDING,
                                &tunnel,
                            ) {
                                // #48: instance **4**, "S1-U SGW F-TEID for UL data
                                // forwarding" (TS 29.274 Table 7.2.19-2). This was
                                // instance 1, which that table assigns to "S12 SGW
                                // F-TEID for DL data forwarding" -- so an MME reading
                                // the response conformantly would have taken the UL
                                // endpoint for a second DL one on an interface this
                                // deployment does not have.
                                bc.set_fteid(4, &ft);
                            }
                        }
                        _ => {}
                    }
                }
                msg.add_bearer_context(0, &bc);
            }
        }
    }

    Ok(msg)
}

/// Build Delete Indirect Data Forwarding Tunnel Response (TS 29.274 Section 7.2.20)
pub fn build_delete_indirect_data_forwarding_tunnel_response(
    mme_s11_teid: u32,
    sequence_number: u32,
    cause: u8,
) -> Gtp2Message {
    build_error_response(
        Gtp2MessageType::DeleteIndirectDataForwardingTunnelResponse as u8,
        mme_s11_teid,
        sequence_number,
        cause,
        None,
    )
}

// ============================================================================
// S5-C Messages (SGW-C -> PGW-C)
// ============================================================================

/// Build Create Session Request toward the PGW (TS 29.274 Section 7.2.1)
/// Port of sgwc_s5c_build_create_session_request
pub fn build_s5c_create_session_request(
    sess: &SgwcSess,
    sequence_number: u32,
) -> Result<Gtp2Message, String> {
    let ctx = sgwc_self();
    let sgwc_ue = ctx
        .ue_find_by_id(sess.sgwc_ue_id)
        .ok_or_else(|| "UE not found".to_string())?;

    // Initial request: peer TEID is zero until the PGW allocates one
    let mut msg = new_message(
        Gtp2MessageType::CreateSessionRequest,
        sess.pgw_s5c_teid,
        sequence_number,
    );

    // IMSI (C, instance 0)
    if !sgwc_ue.imsi.is_empty() {
        msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
            Gtp2IeType::Imsi as u8,
            0,
            &sgwc_ue.imsi,
        ));
    }

    // RAT Type (M, instance 0)
    let rat = if sgwc_ue.rat_type != 0 {
        sgwc_ue.rat_type
    } else {
        rat_type::EUTRAN
    };
    let mut rat_buf = bytes::BytesMut::new();
    Gtp2RatTypeIe::new(rat).encode(&mut rat_buf, 0);
    let mut b = rat_buf.freeze();
    msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::decode(&mut b).map_err(|e| e.to_string())?);

    // Sender F-TEID for control plane (M, instance 0): S5/S8 SGW GTP-C
    msg.add_ie(
        fteid(
            f_teid_interface::S5_S8_SGW_GTP_C,
            sess.sgw_s5c_teid,
            // #52 criterion 6: the S5-C address, not the S11 one. The two are different
            // reference points and a deployment may address them separately; the
            // accessor falls back to the S11 address for the single-address deployment
            // the shipped compose file describes, so this is a stated decision rather
            // than a hardcoded reuse.
            ctx.s5c_address(),
            None,
        )?
        .to_ie(0),
    );

    // APN (M, instance 0)
    let apn = sess.apn().ok_or_else(|| "Session has no APN".to_string())?;
    let mut apn_buf = bytes::BytesMut::new();
    Gtp2ApnIe::from_string(apn).encode(&mut apn_buf, 0);
    let mut b = apn_buf.freeze();
    msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::decode(&mut b).map_err(|e| e.to_string())?);

    // Serving Network (C) and ULI (C), relayed from the MME's request (#52).
    //
    // A conformant PGW requires both for an E-UTRAN session — this tree's own smfd
    // answers `ConditionalIeMissing` without them — so omitting them makes the relay
    // refused by the anchor it exists to reach. They are relayed VERBATIM: their content
    // is the MME's report of where the UE is, and re-deriving it here would be inventing
    // it.
    if let Some(ref sn) = sess.serving_network {
        msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
            Gtp2IeType::ServingNetwork as u8,
            0,
            sn,
        ));
    }
    if let Some(ref uli) = sess.uli {
        msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::from_slice(
            Gtp2IeType::Uli as u8,
            0,
            uli,
        ));
    }

    // Selection Mode (C, instance 0)
    let mut sel_buf = bytes::BytesMut::new();
    Gtp2SelectionModeIe::new(0).encode(&mut sel_buf, 0);
    let mut b = sel_buf.freeze();
    msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::decode(&mut b).map_err(|e| e.to_string())?);

    // PDN Type (C, instance 0)
    if sess.paa.pdn_type != 0 {
        let mut pdn_buf = bytes::BytesMut::new();
        Gtp2PdnTypeIe::new(sess.paa.pdn_type).encode(&mut pdn_buf, 0);
        let mut b = pdn_buf.freeze();
        msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::decode(&mut b).map_err(|e| e.to_string())?);
    }

    // PAA (C, instance 0). TS 29.274 Table 7.2.1-1: "shall be included on the S5/S8,
    // S4/S11 and S2a/S2b interfaces for the E-UTRAN initial attach" and UE-requested
    // PDN connectivity (#491). Without it smfd (PGW-C) rejects with cause 109. The
    // session's own PAA is set only from the PGW's answer (#52), so at this point it
    // is normally empty: relay the MME's request, or, if the MME sent none, request
    // dynamic allocation for the requested PDN type (zero address, §8.14).
    if let Some(paa) = s5c_create_session_paa(sess) {
        msg.add_ie(paa.to_ie(0));
    }

    // Indication (C): the MME's Dual Address Bearer Flag (#3542), without which the PGW gives an
    // IPv4v6 request one IP version, its Extended PCO Support Indication (#3775), and that the
    // UE hands a PDU session over from 5GS (#3707).
    let indication = Gtp2IndicationIe {
        daf: sess.dual_address_bearer,
        hi: sess.handover_indicated,
        uimsi: sess.unauthenticated,
        epcosi: sess.extended_options,
        ..Default::default()
    };
    if indication != Gtp2IndicationIe::default() {
        msg.add_ie(indication.to_ie(0));
    }
    if let Some(options) = &sess.ue_options {
        msg.add_ie(options.to_ie());
    }

    // APN-AMBR (C, instance 0)
    let mut ambr_buf = bytes::BytesMut::new();
    Gtp2AmbrIe::new(sess.ambr_ul, sess.ambr_dl).encode(&mut ambr_buf, 0);
    let mut b = ambr_buf.freeze();
    msg.add_ie(nextgcore_gtp::v2::ie::Gtp2Ie::decode(&mut b).map_err(|e| e.to_string())?);

    // Bearer Contexts to be created (M, instance 0)
    let mut bearer_count = 0;
    for bearer_id in &sess.bearer_ids {
        let Some(bearer) = ctx.bearer_find_by_id(*bearer_id) else {
            continue;
        };
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(bearer.ebi);
        bc.set_bearer_qos(&bearer_qos_ie(&bearer));
        // S5/S8-U SGW F-TEID (instance 2): downlink tunnel local endpoint
        if let Some(dl_tunnel) = ctx.dl_tunnel_in_bearer(bearer.id) {
            if let Ok(ft) = fteid_from_tunnel(f_teid_interface::S5_S8_SGW_GTP_U, &dl_tunnel) {
                bc.set_fteid(2, &ft);
            }
        }
        msg.add_bearer_context(0, &bc);
        bearer_count += 1;
    }
    if bearer_count == 0 {
        return Err("Create Session Request requires at least one bearer context".to_string());
    }

    Ok(msg)
}

/// Build Modify Bearer Request toward the PGW (TS 29.274 Section 7.2.7)
pub fn build_s5c_modify_bearer_request(
    sess: &SgwcSess,
    sequence_number: u32,
) -> Result<Gtp2Message, String> {
    let ctx = sgwc_self();

    let mut msg = new_message(
        Gtp2MessageType::ModifyBearerRequest,
        sess.pgw_s5c_teid,
        sequence_number,
    );

    // #3703: a TAU with a change of the SGW (TS 23.401 §5.3.3.1 step 9), or a handover (#3706). What the MME said of
    // the UE's place goes on as it is.
    let mut relay = |kind: Gtp2IeType, value: Option<&[u8]>| {
        if let Some(value) = value {
            msg.add_ie(Gtp2Ie::from_slice(kind as u8, 0, value));
        }
    };
    relay(Gtp2IeType::Uli, sess.uli.as_deref());
    relay(Gtp2IeType::ServingNetwork, sess.serving_network.as_deref());
    let rat = ctx.ue_find_by_id(sess.sgwc_ue_id).map(|ue| ue.rat_type);
    let rat = rat.filter(|r| *r != 0).unwrap_or(rat_type::EUTRAN);
    relay(Gtp2IeType::RatType, Some(&[rat]));
    msg.add_ie(
        fteid(
            f_teid_interface::S5_S8_SGW_GTP_C,
            sess.sgw_s5c_teid,
            ctx.s5c_address(),
            None,
        )?
        .to_ie(0),
    );

    // #3707, TS 23.401 §5.3.2.1 step 23a: the PGW sends the downlink here from now on. #3811: and
    // it may have had no Create Session Request that says whether the extended PCO is supported.
    let indication = Gtp2IndicationIe {
        hi: sess.hands_over,
        epcosi: sess.extended_options,
        ..Default::default()
    };
    if indication != Gtp2IndicationIe::default() {
        msg.add_ie(indication.to_ie(0));
    }

    // Bearer Contexts to be modified (C, instance 0)
    let mut bearer_count = 0;
    for bearer_id in &sess.bearer_ids {
        let Some(bearer) = ctx.bearer_find_by_id(*bearer_id) else {
            continue;
        };
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(bearer.ebi);
        // S5/S8-U SGW F-TEID: instance 1 in a Modify Bearer Request's Bearer Context
        // (TS 29.274 Table 7.2.7-2), not the Create Session Request's 2. It was written
        // at 2, where a PGW reading the table finds nothing (#1113 audit).
        if let Some(dl_tunnel) = ctx.dl_tunnel_in_bearer(bearer.id) {
            if let Ok(ft) = fteid_from_tunnel(f_teid_interface::S5_S8_SGW_GTP_U, &dl_tunnel) {
                bc.set_fteid(1, &ft);
            }
        }
        msg.add_bearer_context(0, &bc);
        bearer_count += 1;
    }
    if bearer_count == 0 {
        return Err("Modify Bearer Request requires at least one bearer context".to_string());
    }

    Ok(msg)
}

/// Build Delete Session Request toward the PGW (TS 29.274 Section 7.2.9)
pub fn build_s5c_delete_session_request(
    sess: &SgwcSess,
    sequence_number: u32,
) -> Result<Gtp2Message, String> {
    let ctx = sgwc_self();

    // Linked EPS Bearer ID (C, instance 0): default bearer
    let default_bearer = ctx
        .default_bearer_in_sess(sess.id)
        .ok_or_else(|| "Session has no default bearer".to_string())?;
    Ok(build_s5c_delete_session_request_to(
        sess.pgw_s5c_teid,
        default_bearer.ebi,
        sequence_number,
    ))
}

/// Delete Session Request toward the PGW's S5/S8-C `pgw_s5c_teid` for the PDN
/// connection whose default bearer is `lbi` (TS 29.274 §7.2.9.1): the Linked EBI
/// and Indication (OI). Also used where the SGW-C has no session left to build
/// from (#1032 review: a session abandoned after the PGW anchored it).
pub fn build_s5c_delete_session_request_to(
    pgw_s5c_teid: u32,
    lbi: u8,
    sequence_number: u32,
) -> Gtp2Message {
    let mut msg = new_message(
        Gtp2MessageType::DeleteSessionRequest,
        pgw_s5c_teid,
        sequence_number,
    );
    msg.add_ie(Gtp2EbiIe::new(lbi).to_ie(0));

    // Indication flags: Operation Indication (C)
    msg.add_ie(
        Gtp2IndicationIe {
            oi: true,
            ..Default::default()
        }
        .to_ie(0),
    );

    msg
}

/// Build Create Bearer Response toward the PGW (TS 29.274 Section 7.2.4) for the
/// bearers `created` of `sess` -- the ones the PGW's Create Bearer Request asked for,
/// not every bearer of the session (#1113 review).
pub fn build_s5c_create_bearer_response(
    sess: &SgwcSess,
    created: &[u64],
    sequence_number: u32,
    cause: u8,
) -> Result<Gtp2Message, String> {
    let ctx = sgwc_self();

    let mut msg = new_message(
        Gtp2MessageType::CreateBearerResponse,
        sess.pgw_s5c_teid,
        sequence_number,
    );

    // Cause (M)
    msg.add_ie(Gtp2CauseIe::new(cause).to_ie(0));

    // Bearer Contexts (M, instance 0), Table 7.2.4-2: the S5/S8-U SGW F-TEID at 2 and
    // the S5/S8-U PGW F-TEID at 3 (the PGW's endpoint the SGW-U tunnels uplink to).
    for bearer_id in created {
        let Some(bearer) = ctx
            .bearer_find_by_id(*bearer_id)
            .filter(|b| b.sess_id == sess.id)
        else {
            continue;
        };
        let mut bc = Gtp2BearerContextIe::new();
        bc.set_ebi(bearer.ebi);
        bc.set_cause(&Gtp2CauseIe::new(cause));
        if let Some(dl_tunnel) = ctx.dl_tunnel_in_bearer(bearer.id) {
            if let Ok(ft) = fteid_from_tunnel(f_teid_interface::S5_S8_SGW_GTP_U, &dl_tunnel) {
                bc.set_fteid(2, &ft);
            }
        }
        if let Some(ul_tunnel) = ctx.ul_tunnel_in_bearer(bearer.id) {
            if ul_tunnel.remote_teid != 0 {
                if let Ok(ft) = fteid(
                    f_teid_interface::S5_S8_PGW_GTP_U,
                    ul_tunnel.remote_teid,
                    ul_tunnel.remote_ip.ipv4,
                    ul_tunnel.remote_ip.ipv6,
                ) {
                    bc.set_fteid(3, &ft);
                }
            }
        }
        msg.add_bearer_context(0, &bc);
    }

    Ok(msg)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {

    /// #48: same guard as `mmed`'s. Both SGW forwarding interface types were wrong here
    /// (22 and 23, i.e. "SGSN GTP-U for data forwarding" and the DL value used twice) and
    /// inert because nothing allocated a forwarding tunnel.
    #[test]
    fn f_teid_interface_types_match_ts29274_clause_8_22() {
        use super::f_teid_interface as iface;
        assert_eq!(iface::S1_U_SGW_GTP_U, 1, "1: S1-U SGW GTP-U interface");
        assert_eq!(
            iface::S11_S4_SGW_GTP_C,
            11,
            "11: S11/S4 SGW GTP-C interface"
        );
        assert_eq!(
            iface::SGW_GTP_U_DL_DATA_FORWARDING,
            23,
            "23: SGW/UPF GTP-U interface for DL data forwarding (Table 7.2.19-2 NOTE 3)"
        );
        assert_eq!(
            iface::SGW_GTP_U_UL_DATA_FORWARDING,
            28,
            "28: SGW GTP-U interface for UL data forwarding (Table 7.2.19-2 NOTE 4)"
        );
    }
    use super::*;

    /// #1024, TS 29.274 §5.5.1 / §8.4 / Table 8.4-1: a refused Create Session
    /// Response, golden bytes. "No resources available" is octet 73 (0x49): it
    /// was sent as 76, "Semantic errors in packet filter(s)".
    #[test]
    fn a_no_resources_refusal_is_cause_73_on_the_wire() {
        let msg = build_error_response(
            Gtp2MessageType::CreateSessionResponse as u8,
            0x0102_0304,
            0x0000_0A0B,
            gtp_cause::NO_RESOURCES_AVAILABLE,
            None,
        );
        assert_eq!(
            msg.encode().to_vec(),
            vec![
                0x48, 0x21, 0x00, 0x0E, // v2, T=1; Create Session Response; length 14
                0x01, 0x02, 0x03, 0x04, // TEID
                0x00, 0x0A, 0x0B, 0x00, // sequence number, spare
                0x02, 0x00, 0x02, 0x00, // Cause IE: type 2, length 2, instance 0
                0x49, 0x00, // cause 73, PCE/BCE/CS clear
            ]
        );
    }

    /// #1024: "Mandatory IE incorrect" (69, 0x45) with the offending IE, golden
    /// bytes (§8.4 octets 7-10: its type, length 0, instance). It was sent as 73.
    #[test]
    fn a_mandatory_ie_incorrect_refusal_is_cause_69_with_the_offending_ie() {
        let msg = build_error_response(
            Gtp2MessageType::CreateSessionResponse as u8,
            0x0102_0304,
            0x0000_0A0B,
            gtp_cause::MANDATORY_IE_INCORRECT,
            Some(87),
        );
        assert_eq!(
            msg.encode().to_vec(),
            vec![
                0x48, 0x21, 0x00, 0x12, // length 18
                0x01, 0x02, 0x03, 0x04, //
                0x00, 0x0A, 0x0B, 0x00, //
                0x02, 0x00, 0x06, 0x00, // Cause IE, length 6
                0x45, 0x00, // cause 69
                0x57, 0x00, 0x00, 0x00, // offending IE: F-TEID (87), length 0, instance 0
            ]
        );
    }

    /// #1024: "System failure" is 72 (0x48) on the wire; it was sent as 75, "Syntactic
    /// error in the TFT operation".
    #[test]
    fn a_system_failure_is_cause_72_on_the_wire() {
        let msg = build_error_response(
            Gtp2MessageType::DeleteSessionResponse as u8,
            0x0102_0304,
            1,
            gtp_cause::SYSTEM_FAILURE,
            None,
        );
        let bytes = msg.encode().to_vec();
        assert_eq!(&bytes[12..], &[0x02, 0x00, 0x02, 0x00, 0x48, 0x00]);
    }
    use bytes::Bytes;

    /// Create a UE + session + bearer in the global context with realistic
    /// addressing, returning (ue_id, sess). IMSIs must be unique per test.
    ///
    /// Requires `&ProcessStateGuard` because `s11_address` is a single process-global
    /// slot that the builders re-read at build time: `gtp_path::tests::test_server`
    /// sets it to `10.99.0.2`, so without the guard this helper's `10.11.0.5` could be
    /// overwritten between the write here and the read in
    /// `build_create_session_response` (#368).
    fn provision(_ambient: &crate::pfcp_path::ProcessStateGuard, imsi: &[u8]) -> (u64, SgwcSess) {
        let ctx = sgwc_self();
        ctx.set_s11_address(Some(Ipv4Addr::new(10, 11, 0, 5)));

        let ue = ctx.ue_add(imsi).unwrap();
        let mut ue = ctx.ue_find_by_id(ue.id).unwrap();
        ue.mme_s11_teid = 0x0a0b0c0d;
        ue.rat_type = rat_type::EUTRAN;
        ctx.ue_update(&ue);

        let sess = ctx.sess_add(ue.id, "internet").unwrap();
        let mut sess = ctx.sess_find_by_id(sess.id).unwrap();
        sess.paa.pdn_type = 1;
        sess.paa.ipv4_addr = Some(Ipv4Addr::new(10, 45, 0, 2));
        sess.ambr_ul = 1_000_000;
        sess.ambr_dl = 2_000_000;
        ctx.sess_update(&sess);

        let bearer = ctx.bearer_add(sess.id).unwrap();
        let mut bearer = ctx.bearer_find_by_id(bearer.id).unwrap();
        bearer.ebi = 5;
        bearer.qci = 9;
        bearer.arp_priority_level = 8;
        ctx.bearer_update(&bearer);

        // Give both tunnels local endpoints as the dispatcher would
        for tunnel_id in &bearer.tunnel_ids {
            let mut tunnel = ctx.tunnel_find_by_id(*tunnel_id).unwrap();
            tunnel.local_teid = 0x100 + *tunnel_id as u32;
            tunnel.local_addr = Some(Ipv4Addr::new(10, 11, 0, 7));
            ctx.tunnel_update(&tunnel);
        }

        let sess = ctx.sess_find_by_id(sess.id).unwrap();
        (ue.id, sess)
    }

    fn round_trip(msg: &Gtp2Message) -> Gtp2Message {
        let encoded = msg.encode();
        let mut bytes: Bytes = encoded.freeze();
        Gtp2Message::decode(&mut bytes).unwrap()
    }

    /// The deterministic demonstration of the #368 flake.
    ///
    /// `test_create_session_response_round_trip` is a pure-looking encode/decode round
    /// trip that failed about 1 whole-workspace run in 8 and was clean in 10 isolation
    /// runs. It is not pure: the Sender F-TEID address is read from the process-global
    /// `s11_addr` slot **at build time**, not captured by `provision`. So a sibling's
    /// write between the two lands in the message.
    ///
    /// This asserts exactly that, with the sibling's write performed inline instead of
    /// waited for -- a revert of a probabilistic failure proves nothing, whereas this
    /// fails the moment the builder stops re-reading the slot.
    #[test]
    fn the_sender_fteid_address_is_read_from_the_global_at_build_time() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (_, sess) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x09]);

        // What `gtp_path::tests::test_server` writes. Before #368 it could land here.
        sgwc_self().set_s11_address(Some(Ipv4Addr::new(10, 99, 0, 2)));

        let msg = build_create_session_response(&sess, 0x123456, 7).unwrap();
        let decoded = round_trip(&msg);
        let fteid_ie = decoded.get_ie(Gtp2IeType::FTeid as u8, 0).unwrap();
        let ft = Gtp2FTeidIe::decode(&fteid_ie.value).unwrap();
        assert_eq!(
            ft.ipv4_addr,
            Some([10, 99, 0, 2]),
            "the builder re-reads the global slot, so a write after provision() is what \
             the message carries -- this is the impurity that made the round trip flake"
        );
    }

    /// #1208: the S11 Create Session Response's PGW S5/S8-C F-TEID (instance 1)
    /// carries the PGW's IPv6 address too, as the PGW gave it.
    #[test]
    fn the_pgw_s5c_fteid_to_the_mme_keeps_the_pgws_ipv6_address() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (_, mut sess) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x12, 0x08]);
        sess.pgw_s5c_teid = 0x5c5c;
        sess.pgw_addr = Some(Ipv4Addr::new(10, 0, 0, 3));
        sess.pgw_addr6 = Some("2001:db8::3".parse().unwrap());
        let msg = build_create_session_response(&sess, 0x1208, 7).unwrap();
        let ie = round_trip(&msg)
            .get_ie(Gtp2IeType::FTeid as u8, 1)
            .expect("the PGW S5/S8-C F-TEID")
            .clone();
        let ft = Gtp2FTeidIe::decode(&ie.value).unwrap();
        assert_eq!(ft.teid, 0x5c5c);
        assert_eq!(ft.ipv4_addr, Some([10, 0, 0, 3]));
        assert_eq!(
            ft.ipv6_addr,
            Some("2001:db8::3".parse::<Ipv6Addr>().unwrap().octets())
        );
    }

    #[test]
    fn test_create_session_response_round_trip() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (_, sess) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x01]);
        let msg = build_create_session_response(&sess, 0x123456, 7).unwrap();
        let decoded = round_trip(&msg);

        assert_eq!(
            decoded.header.message_type,
            Gtp2MessageType::CreateSessionResponse as u8
        );
        assert_eq!(decoded.header.teid, Some(0x0a0b0c0d));
        assert_eq!(decoded.header.sequence_number, 0x123456);

        // Cause M
        let cause_ie = decoded.get_ie(Gtp2IeType::Cause as u8, 0).unwrap();
        assert_eq!(
            Gtp2CauseIe::decode(&cause_ie.value).unwrap().cause,
            gtp_cause::REQUEST_ACCEPTED
        );

        // Sender F-TEID (S11/S4 SGW GTP-C)
        let fteid_ie = decoded.get_ie(Gtp2IeType::FTeid as u8, 0).unwrap();
        let ft = Gtp2FTeidIe::decode(&fteid_ie.value).unwrap();
        assert_eq!(ft.interface_type, f_teid_interface::S11_S4_SGW_GTP_C);
        assert_eq!(ft.ipv4_addr, Some([10, 11, 0, 5]));
        assert_ne!(ft.teid, 0);

        // PAA
        let paa_raw = decoded.get_ie(Gtp2IeType::Paa as u8, 0).unwrap();
        let paa = Gtp2PaaIe::decode(&paa_raw.value).unwrap();
        assert_eq!(paa.ipv4_addr, Some([10, 45, 0, 2]));

        // Bearer Context M with EBI + Cause + S1-U SGW F-TEID
        let bc = decoded.bearer_context(0).unwrap().unwrap();
        assert_eq!(bc.ebi().unwrap(), 5);
        assert_eq!(
            bc.cause().unwrap().unwrap().cause,
            gtp_cause::REQUEST_ACCEPTED
        );
        let s1u = bc.fteid(0).unwrap().unwrap();
        assert_eq!(s1u.interface_type, f_teid_interface::S1_U_SGW_GTP_U);
        assert_ne!(s1u.teid, 0);
        assert!(s1u.ipv4_addr.is_some());

        // Recovery
        assert!(decoded.get_ie(Gtp2IeType::Recovery as u8, 0).is_some());
    }

    #[test]
    fn test_modify_bearer_response_round_trip() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (_, sess) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x02]);
        let msg = build_modify_bearer_response(&sess, 2, gtp_cause::REQUEST_ACCEPTED).unwrap();
        let decoded = round_trip(&msg);

        assert_eq!(
            decoded.header.message_type,
            Gtp2MessageType::ModifyBearerResponse as u8
        );
        let cause_ie = decoded.get_ie(Gtp2IeType::Cause as u8, 0).unwrap();
        assert_eq!(
            Gtp2CauseIe::decode(&cause_ie.value).unwrap().cause,
            gtp_cause::REQUEST_ACCEPTED
        );
        let bc = decoded.bearer_context(0).unwrap().unwrap();
        assert_eq!(bc.ebi().unwrap(), 5);
        assert!(bc.cause().unwrap().is_some());
    }

    #[test]
    fn test_modify_bearer_response_reject_has_no_bearer_context() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (_, sess) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x03]);
        let msg = build_modify_bearer_response(&sess, 3, gtp_cause::CONTEXT_NOT_FOUND).unwrap();
        let decoded = round_trip(&msg);
        assert_eq!(
            Gtp2CauseIe::decode(&decoded.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value)
                .unwrap()
                .cause,
            gtp_cause::CONTEXT_NOT_FOUND
        );
        assert!(decoded.bearer_context(0).unwrap().is_none());
    }

    #[test]
    fn test_delete_session_response_round_trip() {
        let msg = build_delete_session_response(0xABCD, 4, gtp_cause::REQUEST_ACCEPTED);
        let decoded = round_trip(&msg);
        assert_eq!(
            decoded.header.message_type,
            Gtp2MessageType::DeleteSessionResponse as u8
        );
        assert_eq!(decoded.header.teid, Some(0xABCD));
        assert_eq!(
            Gtp2CauseIe::decode(&decoded.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value)
                .unwrap()
                .cause,
            gtp_cause::REQUEST_ACCEPTED
        );
    }

    #[test]
    fn test_release_access_bearers_response_round_trip() {
        let msg = build_release_access_bearers_response(0x42, 5, gtp_cause::REQUEST_ACCEPTED);
        let decoded = round_trip(&msg);
        assert_eq!(
            decoded.header.message_type,
            Gtp2MessageType::ReleaseAccessBearersResponse as u8
        );
    }

    #[test]
    fn test_downlink_data_notification_round_trip() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (_, sess) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x04]);
        let ctx = sgwc_self();
        let bearer = ctx.bearer_find_by_id(sess.bearer_ids[0]).unwrap();

        // Normal DDN: no Cause IE
        let msg = build_downlink_data_notification(&bearer, 6, None).unwrap();
        let decoded = round_trip(&msg);
        assert_eq!(
            decoded.header.message_type,
            Gtp2MessageType::DownlinkDataNotification as u8
        );
        assert!(decoded.get_ie(Gtp2IeType::Cause as u8, 0).is_none());
        let ebi_ie = decoded.get_ie(Gtp2IeType::Ebi as u8, 0).unwrap();
        assert_eq!(Gtp2EbiIe::decode(&ebi_ie.value).unwrap().ebi, 5);
        let arp = decoded.get_ie(Gtp2IeType::Arp as u8, 0).unwrap();
        assert_eq!(arp.value[0] >> 2 & 0x0F, 8); // priority level

        // Error-indication-triggered DDN carries Cause
        let msg = build_downlink_data_notification(
            &bearer,
            7,
            Some(gtp_cause::ERROR_INDICATION_RECEIVED),
        )
        .unwrap();
        let decoded = round_trip(&msg);
        assert!(decoded.get_ie(Gtp2IeType::Cause as u8, 0).is_some());
    }

    #[test]
    fn test_indirect_tunnel_responses_round_trip() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (ue_id, _) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x05]);
        let msg = build_create_indirect_data_forwarding_tunnel_response(
            ue_id,
            8,
            gtp_cause::REQUEST_ACCEPTED,
        )
        .unwrap();
        let decoded = round_trip(&msg);
        assert_eq!(
            decoded.header.message_type,
            Gtp2MessageType::CreateIndirectDataForwardingTunnelResponse as u8
        );
        assert!(decoded.get_ie(Gtp2IeType::Cause as u8, 0).is_some());

        let msg = build_delete_indirect_data_forwarding_tunnel_response(
            0x77,
            9,
            gtp_cause::REQUEST_ACCEPTED,
        );
        let decoded = round_trip(&msg);
        assert_eq!(
            decoded.header.message_type,
            Gtp2MessageType::DeleteIndirectDataForwardingTunnelResponse as u8
        );
    }

    #[test]
    fn test_error_response_with_offending_ie() {
        let msg = build_error_response(
            Gtp2MessageType::CreateSessionResponse as u8,
            0,
            10,
            gtp_cause::MANDATORY_IE_MISSING,
            Some(Gtp2IeType::Imsi as u8),
        );
        let decoded = round_trip(&msg);
        let cause = Gtp2CauseIe::decode(&decoded.get_ie(Gtp2IeType::Cause as u8, 0).unwrap().value)
            .unwrap();
        assert_eq!(cause.cause, gtp_cause::MANDATORY_IE_MISSING);
        assert_eq!(cause.offending_ie_type, Some(Gtp2IeType::Imsi as u8));
    }

    #[test]
    fn test_s5c_create_session_request_round_trip() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (_, sess) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x06]);
        let msg = build_s5c_create_session_request(&sess, 11).unwrap();
        let decoded = round_trip(&msg);

        assert_eq!(
            decoded.header.message_type,
            Gtp2MessageType::CreateSessionRequest as u8
        );
        // Mandatory IEs per TS 29.274 Table 7.2.1-1
        assert!(decoded.get_ie(Gtp2IeType::Imsi as u8, 0).is_some());
        assert!(decoded.get_ie(Gtp2IeType::RatType as u8, 0).is_some());
        assert!(decoded.get_ie(Gtp2IeType::FTeid as u8, 0).is_some());
        assert!(decoded.get_ie(Gtp2IeType::Apn as u8, 0).is_some());
        let bc = decoded.bearer_context(0).unwrap().unwrap();
        assert_eq!(bc.ebi().unwrap(), 5);
        let qos = bc.bearer_qos().unwrap().unwrap();
        assert_eq!(qos.qci, 9);
        assert_eq!(qos.pl, 8);
        let s5u = bc.fteid(2).unwrap().unwrap();
        assert_eq!(s5u.interface_type, f_teid_interface::S5_S8_SGW_GTP_U);
    }

    /// #3542, TS 29.274 Table 7.2.1-1: the Dual Address Bearer Flag is on S5/S8 when the MME
    /// set it. The IE is left out when no flag in it is set.
    #[test]
    fn the_dual_address_bearer_flag_goes_on_s5_3542() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (_, mut sess) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x17]);
        let flag_of = |sess: &SgwcSess| {
            let decoded = round_trip(&build_s5c_create_session_request(sess, 14).unwrap());
            let ie = decoded.get_ie(Gtp2IeType::Indication as u8, 0)?;
            Some(Gtp2IndicationIe::decode(&ie.value).unwrap().daf)
        };
        assert_eq!(flag_of(&sess), None);
        sess.dual_address_bearer = true;
        assert_eq!(flag_of(&sess), Some(true));
    }

    /// #491, TS 29.274 Table 7.2.1-1: the S5/S8 Create Session Request carries a
    /// PAA for an E-UTRAN initial attach. The MME's request is relayed verbatim;
    /// absent one, a dynamic-allocation PAA for the requested PDN type is sent. The
    /// session's own PAA stays unset — only the PGW allocates (#52).
    #[test]
    fn test_s5c_create_session_request_carries_a_paa() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let paa_of = |sess: &SgwcSess| {
            let decoded = round_trip(&build_s5c_create_session_request(sess, 13).unwrap());
            decoded
                .get_ie(Gtp2IeType::Paa as u8, 0)
                .map(|ie| ie.value.to_vec())
        };

        // The MME's request, relayed.
        let (_, mut sess) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x16]);
        sess.paa = Default::default();
        sess.paa.pdn_type = 1;
        sess.requested_paa = Some(Gtp2PaaIe::ipv4([0; 4]));
        assert_eq!(paa_of(&sess), Some(vec![1, 0, 0, 0, 0]));

        // No PAA from the MME: dynamic allocation for the requested type.
        sess.requested_paa = None;
        sess.paa.pdn_type = 3;
        let mut v46 = vec![3, 64];
        v46.extend([0u8; 20]);
        assert_eq!(paa_of(&sess), Some(v46));
    }

    #[test]
    fn test_s5c_delete_session_request_round_trip() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (_, sess) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x07]);
        let msg = build_s5c_delete_session_request(&sess, 12).unwrap();
        let decoded = round_trip(&msg);
        assert_eq!(
            decoded.header.message_type,
            Gtp2MessageType::DeleteSessionRequest as u8
        );
        let ebi = decoded.get_ie(Gtp2IeType::Ebi as u8, 0).unwrap();
        assert_eq!(Gtp2EbiIe::decode(&ebi.value).unwrap().ebi, 5);
        let ind = decoded.get_ie(Gtp2IeType::Indication as u8, 0).unwrap();
        assert!(Gtp2IndicationIe::decode(&ind.value).unwrap().oi);
    }

    /// The F-TEID IE an S5/S8 message must carry, golden: type 87, length 9, the
    /// instance, then V4 + the interface type, the TEID and the IPv4 address
    /// (TS 29.274 §8.22).
    fn golden_fteid(instance: u8, iface: u8, teid: u32, addr: [u8; 4]) -> Vec<u8> {
        let mut v = vec![0x57, 0x00, 0x09, instance, 0x80 | iface];
        v.extend(teid.to_be_bytes());
        v.extend(addr);
        v
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// #1113 audit: every F-TEID the SGW-C sends the PGW is at the instance the
    /// message's TS 29.274 table gives it.
    /// - Create Session Request (Tables 7.2.1-1 / -2): the Sender F-TEID (S5/S8 SGW
    ///   GTP-C) at 0 and, in the Bearer Context, the S5/S8-U SGW F-TEID at 2. Nothing at
    ///   instance 1: "PGW S5/S8 Address for Control Plane" is an S11/S4 IE.
    /// - Modify Bearer Request (Table 7.2.7-2): the S5/S8-U SGW F-TEID at 1 -- it was
    ///   written at 2, where the PGW-C found nothing.
    /// - Create Bearer Response (Table 7.2.4-2): the S5/S8-U SGW F-TEID at 2.
    #[test]
    fn s5_requests_put_each_fteid_at_its_table_instance() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (_, sess) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x13, 0x13]);
        let ctx = sgwc_self();
        ctx.set_s5c_address(Some(Ipv4Addr::new(10, 11, 0, 6)));
        let bearer = ctx.default_bearer_in_sess(sess.id).unwrap();
        let dl = ctx.dl_tunnel_in_bearer(bearer.id).unwrap();
        let s5u = golden_fteid(
            2,
            f_teid_interface::S5_S8_SGW_GTP_U,
            dl.local_teid,
            [10, 11, 0, 7],
        );

        let csr = build_s5c_create_session_request(&sess, 1).unwrap().encode();
        assert!(contains(
            &csr,
            &golden_fteid(
                0,
                f_teid_interface::S5_S8_SGW_GTP_C,
                sess.sgw_s5c_teid,
                [10, 11, 0, 6]
            )
        ));
        assert!(contains(&csr, &s5u), "the S5/S8-U SGW F-TEID at instance 2");
        assert!(
            !contains(&csr, &[0x57, 0x00, 0x09, 0x01]),
            "no F-TEID at instance 1"
        );

        let mbr = build_s5c_modify_bearer_request(&sess, 2).unwrap().encode();
        let mut s5u_at_1 = s5u.clone();
        s5u_at_1[3] = 1;
        assert!(
            contains(&mbr, &s5u_at_1),
            "the S5/S8-U SGW F-TEID at instance 1"
        );
        assert!(
            !contains(&mbr, &s5u),
            "not at the Create Session Request's instance 2"
        );

        // A dedicated bearer the PGW asked for, its uplink toward the PGW-U set.
        let dedicated = ctx.bearer_add(sess.id).unwrap();
        let mut dedicated = ctx.bearer_find_by_id(dedicated.id).unwrap();
        dedicated.ebi = 6;
        ctx.bearer_update(&dedicated);
        for tunnel_id in &dedicated.tunnel_ids {
            let mut tunnel = ctx.tunnel_find_by_id(*tunnel_id).unwrap();
            tunnel.local_teid = 0x600 + *tunnel_id as u32;
            tunnel.local_addr = Some(Ipv4Addr::new(10, 11, 0, 7));
            ctx.tunnel_update(&tunnel);
        }
        let mut ul = ctx.ul_tunnel_in_bearer(dedicated.id).unwrap();
        ul.remote_teid = 0x0bee_f006;
        ul.remote_ip.ipv4 = Some(Ipv4Addr::new(10, 10, 0, 67));
        ctx.tunnel_update(&ul);
        let sess = ctx.sess_find_by_id(sess.id).unwrap();
        let dedicated_dl = ctx.dl_tunnel_in_bearer(dedicated.id).unwrap().local_teid;

        let cbr = build_s5c_create_bearer_response(
            &sess,
            &[dedicated.id],
            3,
            gtp_cause::REQUEST_ACCEPTED,
        )
        .unwrap();
        assert_eq!(
            cbr.get_ies(Gtp2IeType::BearerContext as u8).len(),
            1,
            "only the bearer being created, not the default one"
        );
        let cbr = cbr.encode();
        assert!(
            contains(
                &cbr,
                &golden_fteid(
                    2,
                    f_teid_interface::S5_S8_SGW_GTP_U,
                    dedicated_dl,
                    [10, 11, 0, 7]
                )
            ),
            "the S5/S8-U SGW F-TEID at instance 2"
        );
        assert!(
            contains(
                &cbr,
                &golden_fteid(
                    3,
                    f_teid_interface::S5_S8_PGW_GTP_U,
                    0x0bee_f006,
                    [10, 10, 0, 67]
                )
            ),
            "the S5/S8-U PGW F-TEID at instance 3"
        );
        assert!(!contains(&cbr, &s5u), "the default bearer is not in it");
        ctx.set_s5c_address(None);
    }

    #[test]
    fn test_s5c_modify_bearer_and_create_bearer_response_round_trip() {
        let ambient = crate::pfcp_path::process_state_test_guard_blocking();
        let (_, sess) = provision(&ambient, &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x08]);

        let msg = build_s5c_modify_bearer_request(&sess, 13).unwrap();
        let decoded = round_trip(&msg);
        assert_eq!(
            decoded.header.message_type,
            Gtp2MessageType::ModifyBearerRequest as u8
        );
        assert!(decoded.bearer_context(0).unwrap().is_some());

        let msg = build_s5c_create_bearer_response(
            &sess,
            &sess.bearer_ids,
            14,
            gtp_cause::REQUEST_ACCEPTED,
        )
        .unwrap();
        let decoded = round_trip(&msg);
        assert_eq!(
            decoded.header.message_type,
            Gtp2MessageType::CreateBearerResponse as u8
        );
        let bc = decoded.bearer_context(0).unwrap().unwrap();
        assert!(bc.cause().unwrap().is_some());
    }
}
