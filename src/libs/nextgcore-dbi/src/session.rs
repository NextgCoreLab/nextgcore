//! Session Database Queries
//!
//! Provides functions for querying session data.
//! Ported from lib/dbi/session.c in the C implementation.

use mongodb::bson::{doc, Bson, Document};
use nextgcore_core::log_ue::log_ue;

use crate::mongoc::{get_subscriber_collection, DbiError, DbiResult};
use crate::types::*;

/// Get session data for a subscriber with specific S-NSSAI and DNN
///
/// # Arguments
/// * `supi` - Subscriber Permanent Identifier (e.g., "imsi-123456789012345")
/// * `s_nssai` - Optional S-NSSAI to match
/// * `dnn` - Data Network Name to match
///
/// # Returns
/// * `Ok(NextgcoreSessionData)` with session and PCC rules
/// * `Err(DbiError)` on failure
pub fn nextgcore_dbi_session_data(
    supi: &str,
    s_nssai: Option<&NextgcoreSNssai>,
    dnn: &str,
) -> DbiResult<NextgcoreSessionData> {
    let (supi_type, supi_id) = nextgcore_ue_id_key(supi)?;

    // #1383: a test that provisioned a subscriber DOCUMENT answers from it, through the
    // same slice/DNN matching and `parse_session_data` below -- so a pcfd test can seed
    // a subscriber whose QoS and AMBR differ from the defaults and drive its real
    // Nudr read. Off unless a test provisioned one, so no other test's view changes.
    #[cfg(any(test, feature = "test-helpers"))]
    if crate::test_store::documents_active() {
        let document = crate::test_store::subscriber_document(supi)?;
        return session_data_from_document(&document, &supi_id, s_nssai, dnn);
    }

    let collection = get_subscriber_collection()?;
    let query = doc! { supi_type: &supi_id };

    let document = collection
        .find_one(query, None)?
        .ok_or_else(|| DbiError::SubscriberNotFound(supi.to_string()))?;

    session_data_from_document(&document, &supi_id, s_nssai, dnn)
}

/// The slice/DNN match over one subscriber document, shared by the MongoDB path and
/// the test mirror so the two cannot diverge.
pub(crate) fn session_data_from_document(
    document: &Document,
    supi_id: &str,
    s_nssai: Option<&NextgcoreSNssai>,
    dnn: &str,
) -> DbiResult<NextgcoreSessionData> {
    // Find matching session in slice array
    let slice_array = document
        .get_array(NEXTGCORE_SLICE_STRING)
        .map_err(|_| DbiError::FieldNotFound(NEXTGCORE_SLICE_STRING.to_string()))?;

    for slice_val in slice_array {
        if let Bson::Document(slice_doc) = slice_val {
            // Check SST presence
            let sst = match slice_doc.get_i32(NEXTGCORE_SST_STRING) {
                Ok(s) => s as u8,
                Err(_) => {
                    log::error!("No SST");
                    continue;
                }
            };

            // Parse SD: absent or unparseable is "no SD", as in the subscription read.
            let sd = crate::subscription::parse_slice_sd(slice_doc);

            // Check S-NSSAI match
            if let Some(req_snssai) = s_nssai {
                if req_snssai.sst != sst {
                    continue;
                }
                if req_snssai.sd.v != NEXTGCORE_S_NSSAI_NO_SD_VALUE
                    && sd.v != NEXTGCORE_S_NSSAI_NO_SD_VALUE
                    && req_snssai.sd.v != sd.v
                {
                    continue;
                }
            }

            // Search sessions for matching DNN
            if let Ok(session_array) = slice_doc.get_array(NEXTGCORE_SESSION_STRING) {
                for session_val in session_array {
                    if let Bson::Document(session_doc) = session_val {
                        if let Ok(name) = session_doc.get_str(NEXTGCORE_NAME_STRING) {
                            if name.eq_ignore_ascii_case(dnn) {
                                // Found matching session
                                return parse_session_data(session_doc, dnn);
                            }
                        }
                    }
                }
            }
        }
    }

    log::error!(
        "Cannot find SUPI[{}] S_NSSAI[SST:{} SD:0x{:x}] DNN[{}] in DB",
        log_ue(supi_id),
        s_nssai.map(|s| s.sst).unwrap_or(0),
        s_nssai.map(|s| s.sd.v).unwrap_or(0),
        dnn
    );

    Err(DbiError::SessionNotFound)
}

/// Parse session data from BSON document
fn parse_session_data(doc: &Document, dnn: &str) -> DbiResult<NextgcoreSessionData> {
    let mut session_data = NextgcoreSessionData::new();

    // Parse session name
    if let Ok(name) = doc.get_str(NEXTGCORE_NAME_STRING) {
        session_data.session.name = Some(name.to_string());
    }

    // Parse session type
    crate::subscription::parse_session_type(doc, &mut session_data.session);

    // Parse LBO roaming allowed
    if let Ok(lbo) = doc.get_bool(NEXTGCORE_LBO_ROAMING_ALLOWED_STRING) {
        session_data.session.lbo_roaming_allowed = lbo;
    }

    // Parse the per-DNN default marker (#264). Absent leaves it `false`, the same
    // additive migration as in `subscription.rs`'s `parse_session`.
    //
    // No caller of THIS parser reads the flag today -- `pcfd`'s `nudr_handler` wants the
    // QoS and AMBR. It is parsed here anyway because both functions produce the same
    // `NextgcoreSession`, and a field that one producer fills and the other silently
    // leaves at `false` makes the type mean two different things depending on which
    // reader built it. That is a divergence, not dead code, which is why it is tested
    // below rather than deferred until something reads it.
    if let Ok(default_dnn) = doc.get_bool(NEXTGCORE_DEFAULT_DNN_INDICATOR_STRING) {
        session_data.session.default_dnn_indicator = default_dnn;
    }

    // Parse QoS
    if let Ok(qos_doc) = doc.get_document(NEXTGCORE_QOS_STRING) {
        session_data.session.qos = parse_qos(qos_doc);
    }

    // Parse AMBR
    if let Ok(ambr_doc) = doc.get_document(NEXTGCORE_AMBR_STRING) {
        session_data.session.ambr = parse_ambr(ambr_doc);
    }

    // #56: per-APN 3GPP-Charging-Characteristics and the dynamically notified
    // PDN-GW identity. Both verbatim; the S6a layer owns their wire forms.
    if let Ok(cc) = doc.get_str(NEXTGCORE_CHARGING_CHARACTERISTICS_STRING) {
        if !cc.trim().is_empty() {
            session_data.session.charging_characteristics = Some(cc.to_string());
        }
    }
    if let Ok(pgw) = doc.get_str(NEXTGCORE_PGW_ID_STRING) {
        if !pgw.trim().is_empty() {
            session_data.session.pgw_id = Some(pgw.to_string());
        }
    }

    // Parse PCC rules
    if let Ok(pcc_rule_array) = doc.get_array(NEXTGCORE_PCC_RULE_STRING) {
        let mut pcc_rule_index = 0;

        for pcc_rule_val in pcc_rule_array {
            if pcc_rule_index >= NEXTGCORE_MAX_NUM_OF_PCC_RULE {
                break;
            }

            if let Bson::Document(pcc_rule_doc) = pcc_rule_val {
                let mut pcc_rule = parse_pcc_rule(pcc_rule_doc);

                // Generate rule names based on DNN and index
                // EPC: Charging-Rule-Name
                pcc_rule.name = Some(format!("{}-g{}", dnn, pcc_rule_index + 1));
                // 5GC: PCC-Rule-Id
                pcc_rule.id = Some(format!("{}-n{}", dnn, pcc_rule_index + 1));
                pcc_rule.precedence = (pcc_rule_index + 1) as i32;

                session_data.pcc_rule.push(pcc_rule);
                pcc_rule_index += 1;
            }
        }
        session_data.num_of_pcc_rule = pcc_rule_index;
    }

    Ok(session_data)
}

/// Parse QoS from BSON document
fn parse_qos(doc: &Document) -> NextgcoreQos {
    let mut qos = NextgcoreQos::default();

    if let Ok(index) = doc.get_i32(NEXTGCORE_INDEX_STRING) {
        qos.index = index as u8;
    }

    if let Ok(arp_doc) = doc.get_document(NEXTGCORE_ARP_STRING) {
        if let Ok(pl) = arp_doc.get_i32(NEXTGCORE_PRIORITY_LEVEL_STRING) {
            qos.arp.priority_level = pl as u8;
        }
        if let Ok(pec) = arp_doc.get_i32(NEXTGCORE_PRE_EMPTION_CAPABILITY_STRING) {
            qos.arp.pre_emption_capability = pec as u8;
        }
        if let Ok(pev) = arp_doc.get_i32(NEXTGCORE_PRE_EMPTION_VULNERABILITY_STRING) {
            qos.arp.pre_emption_vulnerability = pev as u8;
        }
    }

    // Parse MBR
    if let Ok(mbr_doc) = doc.get_document(NEXTGCORE_MBR_STRING) {
        qos.mbr = parse_ambr(mbr_doc);
    }

    // Parse GBR
    if let Ok(gbr_doc) = doc.get_document(NEXTGCORE_GBR_STRING) {
        qos.gbr = parse_ambr(gbr_doc);
    }

    qos
}

/// Parse AMBR from BSON document
fn parse_ambr(doc: &Document) -> NextgcoreAmbr {
    let mut ambr = NextgcoreAmbr::default();

    if let Ok(downlink_doc) = doc.get_document(NEXTGCORE_DOWNLINK_STRING) {
        let mut value = 0u64;
        let mut unit = 0u8;

        if let Ok(v) = downlink_doc.get_i32(NEXTGCORE_VALUE_STRING) {
            value = v as u64;
        }
        if let Ok(u) = downlink_doc.get_i32(NEXTGCORE_UNIT_STRING) {
            unit = u as u8;
        }

        for _ in 0..unit {
            value *= 1000;
        }
        ambr.downlink = value;
    }

    if let Ok(uplink_doc) = doc.get_document(NEXTGCORE_UPLINK_STRING) {
        let mut value = 0u64;
        let mut unit = 0u8;

        if let Ok(v) = uplink_doc.get_i32(NEXTGCORE_VALUE_STRING) {
            value = v as u64;
        }
        if let Ok(u) = uplink_doc.get_i32(NEXTGCORE_UNIT_STRING) {
            unit = u as u8;
        }

        for _ in 0..unit {
            value *= 1000;
        }
        ambr.uplink = value;
    }

    ambr
}

/// Parse PCC rule from BSON document
fn parse_pcc_rule(doc: &Document) -> NextgcorePccRule {
    let key = doc.get_str(NEXTGCORE_MONITORING_KEY_STRING).ok();
    let mut pcc_rule = NextgcorePccRule {
        monitoring_key: key.filter(|k| !k.is_empty()).map(String::from),
        ..Default::default()
    };

    // Parse QoS
    if let Ok(qos_doc) = doc.get_document(NEXTGCORE_QOS_STRING) {
        pcc_rule.qos = parse_pcc_rule_qos(qos_doc);
    }

    // Parse flows
    if let Ok(flow_array) = doc.get_array(NEXTGCORE_FLOW_STRING) {
        for flow_val in flow_array {
            if pcc_rule.num_of_flow >= NEXTGCORE_MAX_NUM_OF_FLOW_IN_PCC_RULE {
                break;
            }

            if let Bson::Document(flow_doc) = flow_val {
                let mut flow = NextgcoreFlow::default();

                if let Ok(direction) = flow_doc.get_i32(NEXTGCORE_DIRECTION_STRING) {
                    flow.direction = direction;
                }

                if let Ok(description) = flow_doc.get_str(NEXTGCORE_DESCRIPTION_STRING) {
                    flow.description = Some(description.to_string());
                }

                flow.ethernet = crate::subscription::json_text(flow_doc, NEXTGCORE_ETHERNET_STRING);

                pcc_rule.flow.push(flow);
                pcc_rule.num_of_flow += 1;
            }
        }
    }

    pcc_rule
}

/// Parse PCC rule QoS from BSON document (includes MBR/GBR)
fn parse_pcc_rule_qos(doc: &Document) -> NextgcoreQos {
    let mut qos = NextgcoreQos::default();

    if let Ok(index) = doc.get_i32(NEXTGCORE_INDEX_STRING) {
        qos.index = index as u8;
    }

    if let Ok(arp_doc) = doc.get_document(NEXTGCORE_ARP_STRING) {
        if let Ok(pl) = arp_doc.get_i32(NEXTGCORE_PRIORITY_LEVEL_STRING) {
            qos.arp.priority_level = pl as u8;
        }
        if let Ok(pec) = arp_doc.get_i32(NEXTGCORE_PRE_EMPTION_CAPABILITY_STRING) {
            qos.arp.pre_emption_capability = pec as u8;
        }
        if let Ok(pev) = arp_doc.get_i32(NEXTGCORE_PRE_EMPTION_VULNERABILITY_STRING) {
            qos.arp.pre_emption_vulnerability = pev as u8;
        }
    }

    // Parse MBR
    if let Ok(mbr_doc) = doc.get_document(NEXTGCORE_MBR_STRING) {
        qos.mbr = parse_ambr(mbr_doc);
    }

    // Parse GBR
    if let Ok(gbr_doc) = doc.get_document(NEXTGCORE_GBR_STRING) {
        qos.gbr = parse_ambr(gbr_doc);
    }

    qos
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #3910: this parser and that of the subscription data read the type alike.
    #[test]
    fn a_session_has_its_type_and_its_ethernet_limits_3910() {
        let macs = r#"["02-00-00-00-00-0a"]"#;
        let session = mongodb::bson::doc! { "type": 5,
        "allowed_mac_addresses": ["02-00-00-00-00-0a"], "allowed_vlan_tags": "7" };
        let read = parse_session_data(&session, "lan").unwrap().session;
        assert_eq!(read.session_type, crate::types::session_type::ETHERNET);
        assert_eq!(read.allowed_mac_addresses.as_deref(), Some(macs));
        assert_eq!(read.allowed_vlan_tags.as_deref(), Some(r#""7""#));
    }

    /// #2873: a PCC rule can have a monitoring key.
    #[test]
    fn a_pcc_rule_has_its_monitoring_key_2873() {
        let keyed = mongodb::bson::doc! { "monitoring_key": "video" };
        let rule = parse_pcc_rule(&keyed);
        assert_eq!(rule.monitoring_key.as_deref(), Some("video"));
        for none in [
            mongodb::bson::doc! {},
            mongodb::bson::doc! { "monitoring_key": 5 },
        ] {
            assert_eq!(parse_pcc_rule(&none).monitoring_key, None);
        }
    }

    /// **#264**: this parser fills the per-DNN default marker too.
    ///
    /// `subscription.rs::parse_session` and this function are two independent producers of
    /// `NextgcoreSession` from the same Mongo shape. Nothing reads the flag off THIS one
    /// yet, so the test is what stops it from being an unexercised line: it pins that the
    /// two producers agree, which is the property that matters when a reader is added.
    #[test]
    fn parse_session_data_reads_the_default_dnn_indicator() {
        let mut flagged = Document::new();
        flagged.insert(NEXTGCORE_NAME_STRING, "ims");
        flagged.insert(NEXTGCORE_DEFAULT_DNN_INDICATOR_STRING, true);
        let parsed = parse_session_data(&flagged, "ims").expect("a named session parses");
        assert!(
            parsed.session.default_dnn_indicator,
            "a provisioned default DNN must reach NextgcoreSession through this parser as \
             well, or the same type means different things depending on which producer \
             built it"
        );

        let mut absent = Document::new();
        absent.insert(NEXTGCORE_NAME_STRING, "internet");
        let parsed = parse_session_data(&absent, "internet").expect("a named session parses");
        assert!(
            !parsed.session.default_dnn_indicator,
            "and an existing document with no such key defaults to false"
        );
        assert_eq!(
            parsed.session.name.as_deref(),
            Some("internet"),
            "control: the rest still parses, so the assertion above cannot pass by the \
             parse having failed"
        );
    }
}
