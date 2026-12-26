//! The SOR transparent container and the UE parameters update transparent container
//! (TS 24.501 §9.11.3.51, §9.11.3.53A), coded from the JSON of the SBI.
//!
//! The AUSF computes its MAC over these octets (TS 33.501 Annex A.17 and A.19), and the
//! AMF sends them to the UE when the UDM gives the single IEs (§6.14.2.1 step 11,
//! §6.15.2.1 step 5). The UE checks the MAC over what it receives, so both use this one
//! coding. What cannot be coded exactly is an error.

use nextgcore_crypt::base64;
use serde_json::Value;

/// TS 24.501 §9.11.3.51 figure 9.11.3.51.5 — SOR header (octet 4) for SOR
/// data type "0" (steering of roaming information, network → UE):
///
/// - bit 1 (0x01): SOR data type = 0 (steering information)
/// - bit 2 (0x02): list indication — 1 = list of preferred PLMN/access
///   technology combinations (or secured packet) provided; 0 = HPLMN "no
///   change" indication
/// - bit 3 (0x04): list type — 0 = secured packet, 1 = "PLMN ID and access
///   technology list". The list indication applies to list type 1 only (NOTE 5), so
///   the "no change" indication has type 1 too
/// - bit 4 (0x08): ACK — 1 = acknowledgement requested
/// - bit 5 (0x10): AP (additional parameters) — not coded here
/// - bits 6-8: spare (0)
pub fn build_sor_header(ack_requested: bool, list_provided: bool, list_type_plmn: bool) -> u8 {
    let mut header = 0u8;
    if list_provided {
        header |= 0x02;
    }
    if list_type_plmn {
        header |= 0x04;
    }
    if ack_requested {
        header |= 0x08;
    }
    header
}

/// Encode one PLMN identity as the 3-octet BCD format of TS 31.102 §4.2.5
/// (EF_PLMNwAcT, "coded as in EF_PLMNsel" = TS 24.008 §10.5.1.13):
///
/// - octet 1: MCC digit 2 (bits 8-5) | MCC digit 1 (bits 4-1)
/// - octet 2: MNC digit 3 (bits 8-5) | MCC digit 3 (bits 4-1)
///   (MNC digit 3 coded 0xF for a 2-digit MNC)
/// - octet 3: MNC digit 2 (bits 8-5) | MNC digit 1 (bits 4-1)
pub fn encode_plmn_id(mcc: &str, mnc: &str) -> Result<[u8; 3], String> {
    let digits = |s: &str, what: &str, min: usize, max: usize| -> Result<Vec<u8>, String> {
        if s.len() < min || s.len() > max || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "plmnId.{what} '{s}' is not {min}..{max} decimal digits (TS 29.571 PlmnId)"
            ));
        }
        Ok(s.bytes().map(|b| b - b'0').collect())
    };
    let mcc_d = digits(mcc, "mcc", 3, 3)?;
    let mnc_d = digits(mnc, "mnc", 2, 3)?;
    let mnc3 = if mnc_d.len() == 3 { mnc_d[2] } else { 0x0F };
    Ok([
        (mcc_d[1] << 4) | mcc_d[0],
        (mnc3 << 4) | mcc_d[2],
        (mnc_d[1] << 4) | mnc_d[0],
    ])
}

/// TS 31.102 §4.2.5 EF_PLMNwAcT access technology identifier (2 octets).
///
/// Octet 1: b8 UTRAN, b7 E-UTRAN, b6 and b5 with b7 E-UTRAN in WB-S1 mode only and in
/// NB-S1 mode only (table 4.2.5.1), b4 NG-RAN, b3 satellite NG-RAN, b2 and b1 satellite
/// E-UTRAN in WB-S1 and in NB-S1 mode.
/// Octet 2: b8 GSM, b7 GSM COMPACT, b6 cdma2000 HRPD, b5 cdma2000 1xRTT, b4 and b3 with
/// b8 EC-GSM-IoT only and GSM without EC-GSM-IoT (table 4.2.5.2), b2-b1 RFU.
///
/// The TS 29.509 `AccessTech` enum values name exactly these bit
/// combinations (e.g. EUTRAN_IN_NBS1_MODE_ONLY = b7+b5). Unknown values are
/// rejected (fail-closed): silently dropping one would make the AUSF MAC a
/// different byte string than the one the UDM intends to steer with.
fn access_tech_bits(tech: &str) -> Result<(u8, u8), String> {
    Ok(match tech {
        "NR" => (0x08, 0x00),
        "SATELLITE_NG_RAN" => (0x04, 0x00),
        "SATELLITE_EUTRAN_IN_WBS1_MODE" => (0x02, 0x00),
        "SATELLITE_EUTRAN_IN_NBS1_MODE" => (0x01, 0x00),
        "UTRAN" => (0x80, 0x00),
        "EUTRAN_IN_WBS1_MODE_AND_NBS1_MODE" => (0x40, 0x00),
        "EUTRAN_IN_NBS1_MODE_ONLY" => (0x50, 0x00),
        "EUTRAN_IN_WBS1_MODE_ONLY" => (0x60, 0x00),
        "GSM_AND_ECGSM_IoT" => (0x00, 0x80),
        "GSM_WITHOUT_ECGSM_IoT" => (0x00, 0x84),
        "ECGSM_IoT_ONLY" => (0x00, 0x88),
        "GSM_COMPACT" => (0x00, 0x40),
        "CDMA_HRPD" => (0x00, 0x20),
        "CDMA_1xRTT" => (0x00, 0x10),
        other => {
            return Err(format!(
                "unsupported AccessTech '{other}' (TS 29.509 AccessTech / TS 31.102 §4.2.5)"
            ))
        }
    })
}

/// Encode a TS 29.509 `SteeringContainer` array form (`SteeringInfo[]`) as
/// the TS 24.501 §9.11.3.51 figure 9.11.3.51.3 "PLMN ID and access
/// technology list": n entries of 5 octets each (3-octet BCD PLMN + 2-octet
/// access technology identifier), in decreasing priority order (input order
/// preserved), at most 16 entries (table 9.11.3.51.1).
///
/// These are exactly the "octets beyond octet 22" that Annex A.17 uses as P2.
pub fn encode_steering_list(entries: &[Value]) -> Result<Vec<u8>, String> {
    if entries.is_empty() {
        return Err(
            "steeringContainer array needs at least 1 SteeringInfo (TS 29.509 minItems 1)".into(),
        );
    }
    if entries.len() > 16 {
        return Err(
            "PLMN ID and access technology list carries at most 16 entries \
             (TS 24.501 table 9.11.3.51.1)"
                .into(),
        );
    }
    let mut out = Vec::with_capacity(entries.len() * 5);
    for entry in entries {
        let plmn = entry
            .get("plmnId")
            .ok_or("SteeringInfo.plmnId is mandatory (TS 29.509 SteeringInfo)")?;
        let mcc = plmn
            .get("mcc")
            .and_then(|v| v.as_str())
            .ok_or("SteeringInfo.plmnId.mcc is mandatory")?;
        let mnc = plmn
            .get("mnc")
            .and_then(|v| v.as_str())
            .ok_or("SteeringInfo.plmnId.mnc is mandatory")?;
        out.extend_from_slice(&encode_plmn_id(mcc, mnc)?);

        // accessTechList is optional (only plmnId is required); when present
        // it must carry >= 1 technology. The identifiers OR together — one
        // 2-octet field per PLMN entry (TS 31.102 §4.2.5).
        let (mut act1, mut act2) = (0u8, 0u8);
        if let Some(list) = entry.get("accessTechList") {
            let arr = list
                .as_array()
                .ok_or("SteeringInfo.accessTechList must be an array")?;
            if arr.is_empty() {
                return Err(
                    "SteeringInfo.accessTechList needs at least 1 entry (minItems 1)".into(),
                );
            }
            for tech in arr {
                let name = tech
                    .as_str()
                    .ok_or("SteeringInfo.accessTechList entries must be strings")?;
                let (b1, b2) = access_tech_bits(name)?;
                act1 |= b1;
                act2 |= b2;
            }
            // Both modes is the bit of the technology alone; an "only" beside it adds nothing.
            let names = |both: &str| arr.iter().any(|tech| tech == both);
            if names("EUTRAN_IN_WBS1_MODE_AND_NBS1_MODE") {
                act1 &= !0x30;
            }
            if names("GSM_AND_ECGSM_IoT") {
                act2 &= !0x0C;
            }
        }
        out.push(act1);
        out.push(act2);
    }
    Ok(out)
}

/// TS 24.501 table 9.11.3.53A.1 data set types (low nibble of the type
/// octet; high nibble spare).
const UPU_SET_ROUTING_ID_SECURED_PACKET: u8 = 0x01; // "Routing indicator update data"
const UPU_SET_DEFAULT_CONF_NSSAI: u8 = 0x02; // "Default configured NSSAI update data"
const UPU_SET_DISASTER_ROAMING_INFO: u8 = 0x03; // "Disaster roaming information update data"
const UPU_SET_ME_ROUTING_ID: u8 = 0x04; // "ME routing indicator update data"

/// Encode the TS 24.501 §9.11.3.4 routing indicator field (2 octets BCD):
/// octet 1 = digit 2 | digit 1, octet 2 = digit 4 | digit 3; 1..4 decimal
/// digits, unused digits coded 0b1111 (0xF).
pub fn encode_routing_indicator(routing_id: &str) -> Result<[u8; 2], String> {
    if routing_id.is_empty()
        || routing_id.len() > 4
        || !routing_id.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!(
            "routingId '{routing_id}' is not 1..4 decimal digits (TS 29.544 RoutingId, \
             TS 24.501 §9.11.3.4)"
        ));
    }
    let digits: Vec<u8> = routing_id.bytes().map(|b| b - b'0').collect();
    let digit = |i: usize| -> u8 { digits.get(i).copied().unwrap_or(0x0F) };
    Ok([(digit(1) << 4) | digit(0), (digit(3) << 4) | digit(2)])
}

/// Encode a TS 29.571 `Snssai` array as the value part of the NSSAI IE
/// (TS 24.501 §9.11.3.37, referenced by table 9.11.3.53A.1 for the default
/// configured NSSAI): each S-NSSAI is length octet + contents, where the
/// contents are SST (1 octet) or SST + SD (1 + 3 octets, §9.11.2.8).
pub fn encode_default_conf_nssai(snssais: &[Value]) -> Result<Vec<u8>, String> {
    if snssais.is_empty() {
        return Err("defaultConfNssai needs at least 1 S-NSSAI (TS 29.509 minItems 1)".into());
    }
    let mut out = Vec::new();
    for snssai in snssais {
        let sst = snssai
            .get("sst")
            .and_then(|v| v.as_u64())
            .ok_or("Snssai.sst is mandatory (TS 29.571 Snssai)")?;
        if sst > 255 {
            return Err(format!("Snssai.sst {sst} exceeds 255 (TS 29.571 Sst)"));
        }
        match snssai.get("sd") {
            None => {
                out.push(0x01); // length: SST only
                out.push(sst as u8);
            }
            Some(sd) => {
                let sd = sd
                    .as_str()
                    .ok_or("Snssai.sd must be a string of 6 hexadecimal digits")?;
                if sd.len() != 6 || !sd.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "Snssai.sd '{sd}' is not 6 hexadecimal digits (TS 29.571 Sd)"
                    ));
                }
                out.push(0x04); // length: SST + 3-octet SD
                out.push(sst as u8);
                for i in (0..6).step_by(2) {
                    out.push(
                        u8::from_str_radix(&sd[i..i + 2], 16)
                            .map_err(|_| format!("Snssai.sd '{sd}' is not valid hex"))?,
                    );
                }
            }
        }
    }
    Ok(out)
}

/// Append one "UE parameters update data set" (figure 9.11.3.53A.2):
/// type octet (spare high nibble) + 2-octet big-endian length + data.
fn push_data_set(out: &mut Vec<u8>, set_type: u8, data: &[u8]) -> Result<(), String> {
    if data.len() > u16::MAX as usize {
        return Err("UE parameters update data set exceeds the 2-octet length field".into());
    }
    out.push(set_type & 0x0F);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// Encode a TS 29.509 `UpuData[]` as the TS 24.501 §9.11.3.53A "UE
/// parameters update list" (octets from octet 23) — exactly the Annex A.19
/// P0 input.
///
/// Field → data set mapping (table 9.11.3.53A.1):
/// - `secPacket` (base64 secured packet, TS 31.115) → type 0001 "Routing
///   indicator update data" (figure 9.11.3.53A.3: content is the secured
///   packet)
/// - `defaultConfNssai` → type 0010 (NSSAI IE value part, §9.11.3.37)
/// - `drei`/`aol`/`dreiEps` → type 0011 (one flags octet, figure
///   9.11.3.53A.4A: b1 DREI, b2 AOL, b3 DREIEPS)
/// - `routingId` → type 0100 "ME routing indicator update data" (2-octet
///   BCD, figure 9.11.3.53A.4B)
///
/// When one UpuData object carries several parameters, the data sets are
/// emitted in the fixed order above (deterministic wire bytes). Fail-closed:
/// `disasterCondPlmnIds` has no §9.11.3.53A data-set encoding and any entry
/// carrying it — or carrying nothing encodable — is rejected; the AUSF must
/// never MAC bytes it cannot produce exactly.
pub fn encode_upu_data_list(upu_data_list: &[Value]) -> Result<Vec<u8>, String> {
    if upu_data_list.is_empty() {
        return Err("upuDataList needs at least 1 UpuData (TS 29.509 minItems 1)".into());
    }
    let mut out = Vec::new();
    for item in upu_data_list {
        if item.get("disasterCondPlmnIds").is_some() {
            return Err(
                "UpuData.disasterCondPlmnIds has no TS 24.501 §9.11.3.53A data-set encoding \
                 — refusing to MAC bytes that cannot be produced exactly"
                    .into(),
            );
        }
        let mut encoded_any = false;

        if let Some(packet) = item.get("secPacket") {
            let encoded = packet
                .as_str()
                .ok_or("UpuData.secPacket must be a base64 string (TS 29.509 SecuredPacket)")?;
            let octets = base64::decode(encoded)
                .filter(|o| !o.is_empty())
                .ok_or("UpuData.secPacket is not valid non-empty base64")?;
            push_data_set(&mut out, UPU_SET_ROUTING_ID_SECURED_PACKET, &octets)?;
            encoded_any = true;
        }

        if let Some(nssai) = item.get("defaultConfNssai") {
            let snssais = nssai
                .as_array()
                .ok_or("UpuData.defaultConfNssai must be an array of Snssai")?;
            let data = encode_default_conf_nssai(snssais)?;
            push_data_set(&mut out, UPU_SET_DEFAULT_CONF_NSSAI, &data)?;
            encoded_any = true;
        }

        if item.get("drei").is_some() || item.get("aol").is_some() || item.get("dreiEps").is_some()
        {
            let mut flags = 0u8;
            if item.get("drei").and_then(|v| v.as_bool()).unwrap_or(false) {
                flags |= 0x01;
            }
            if item.get("aol").and_then(|v| v.as_bool()).unwrap_or(false) {
                flags |= 0x02;
            }
            if item
                .get("dreiEps")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                flags |= 0x04;
            }
            push_data_set(&mut out, UPU_SET_DISASTER_ROAMING_INFO, &[flags])?;
            encoded_any = true;
        }

        if let Some(routing_id) = item.get("routingId") {
            let ri = routing_id
                .as_str()
                .ok_or("UpuData.routingId must be a string (TS 29.544 RoutingId)")?;
            push_data_set(
                &mut out,
                UPU_SET_ME_ROUTING_ID,
                &encode_routing_indicator(ri)?,
            )?;
            encoded_any = true;
        }

        if !encoded_any {
            return Err(
                "UpuData entry carries no encodable parameter (expected secPacket, \
                 defaultConfNssai, routingId or disaster roaming flags)"
                    .into(),
            );
        }
    }
    Ok(out)
}

/// The SOR header (octet 4) and the octets from octet 23 on, for a `steeringContainer` (TS
/// 29.509 `SteeringContainer`): a list of PLMNs, a secured packet, or, when there is none,
/// the indication that nothing changes, which has no further octets.
pub fn encode_steering(
    steering_container: Option<&Value>,
    ack_requested: bool,
) -> Result<(u8, Option<Vec<u8>>), String> {
    let (list, list_type_plmn) = match steering_container {
        None => (None, true),
        Some(Value::Array(entries)) => (Some(encode_steering_list(entries)?), true),
        Some(Value::String(secured)) => {
            let octets = base64::decode(secured)
                .filter(|o| !o.is_empty())
                .ok_or("steeringContainer SecuredPacket is not valid non-empty base64")?;
            (Some(octets), false)
        }
        Some(_) => {
            return Err(
                "steeringContainer must be a SteeringInfo array or a base64 \
                        SecuredPacket string (TS 29.509 SteeringContainer)"
                    .into(),
            )
        }
    };
    let header = build_sor_header(ack_requested, list.is_some(), list_type_plmn);
    Ok((header, list))
}

/// The contents of the SOR transparent container (from octet 4) for a `SorInfo` of the UDM
/// (TS 29.503 §6.1.6.2.26): those of its `sorTransparentContainer`, or built of the
/// single IEs.
pub fn sor_container(sor_info: &Value) -> Result<Vec<u8>, String> {
    if let Some(ready) = sor_info.get("sorTransparentContainer") {
        return contents_of(ready, "sorTransparentContainer");
    }
    // They are octets of the container that only the UDM can place.
    for member in ["sorCmci", "sorSnpnSi", "sorSnpnSiLs", "storeSorCmciInMe"] {
        if sor_info.get(member).is_some() {
            return Err(format!("SorInfo.{member} is not coded"));
        }
    }
    let ack = sor_info.get("ackInd").and_then(Value::as_bool);
    let ack = ack.ok_or("SorInfo.ackInd is mandatory (TS 29.503 SorInfo)")?;
    let (header, list) = encode_steering(sor_info.get("steeringContainer"), ack)?;
    let mut out = vec![header];
    out.extend(hex_member::<16>(sor_info, "sorMacIausf")?);
    // The name has a small "s" in TS 29.503.
    out.extend(hex_member::<2>(sor_info, "countersor")?);
    out.extend(list.unwrap_or_default());
    fits(out)
}

/// The contents of the UE parameters update transparent container (from octet 4) for an
/// `UpuInfo` of the UDM (TS 29.503 §6.1.6.2.33): those of its `upuTransparentContainer`, or
/// built of the single IEs.
pub fn upu_container(upu_info: &Value) -> Result<Vec<u8>, String> {
    if let Some(ready) = upu_info.get("upuTransparentContainer") {
        return contents_of(ready, "upuTransparentContainer");
    }
    let header = match upu_info.get("upuHeader") {
        Some(_) => hex_member::<1>(upu_info, "upuHeader")?[0],
        // Figure 9.11.3.53A.6: bit 1 the UPU data type 0, bit 2 ACK, bit 3 REG.
        None => {
            let set = |member: &str| upu_info.get(member).and_then(Value::as_bool) == Some(true);
            (u8::from(set("upuAckInd")) << 1) | (u8::from(set("upuRegInd")) << 2)
        }
    };
    let list = upu_info.get("upuDataList").and_then(Value::as_array);
    let list = list.ok_or("UpuInfo.upuDataList is mandatory without a container")?;
    let mut out = vec![header];
    out.extend(hex_member::<16>(upu_info, "upuMacIausf")?);
    out.extend(hex_member::<2>(upu_info, "counterUpu")?);
    out.extend(encode_upu_data_list(list)?);
    fits(out)
}

/// The octets from octet 4 on of an IE that the SBI carries "starting from octet 1" (TS
/// 29.503 Table 6.1.6.3.2-1): behind the IEI and the two octets of the length.
fn contents_of(ie: &Value, member: &str) -> Result<Vec<u8>, String> {
    let octets = ie.as_str().and_then(base64::decode);
    let octets = octets.ok_or(format!("{member} is not base64"))?;
    match octets.get(1..3) {
        // An IE of type 6 with a length of at least 20 octets.
        Some(length)
            if octets.len() >= 20
                && usize::from(u16::from_be_bytes([length[0], length[1]])) == octets.len() - 3 =>
        {
            Ok(octets[3..].to_vec())
        }
        _ => Err(format!("{member} is not a whole IE")),
    }
}

/// The `N` octets of a member in hexadecimal digits.
fn hex_member<const N: usize>(info: &Value, member: &str) -> Result<[u8; N], String> {
    let mut octets = [0; N];
    let digits = info.get(member).and_then(Value::as_str);
    digits
        .and_then(|digits| hex::decode_to_slice(digits, &mut octets).ok())
        .map(|()| octets)
        .ok_or(format!("{member} is not {N} octets in hexadecimal digits"))
}

fn fits(contents: Vec<u8>) -> Result<Vec<u8>, String> {
    match u16::try_from(contents.len()) {
        Ok(_) => Ok(contents),
        Err(_) => Err("the container exceeds its length field".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MAC: &str = "000102030405060708090a0b0c0d0e0f";

    /// TS 24.501 figures 9.11.3.51.1, 9.11.3.51.2 and 9.11.3.51.5: header, MAC, counter and
    /// what the UE is steered with.
    #[test]
    fn a_sor_container_has_its_octets_in_order_3494() {
        let coded = |steering: Value, ack: bool| {
            let mut info = json!({ "ackInd": ack, "sorMacIausf": MAC, "countersor": "0102" });
            if !steering.is_null() {
                info["steeringContainer"] = steering;
            }
            hex::encode(sor_container(&info).expect("coded"))
        };
        let list = json!([{ "plmnId": { "mcc": "001", "mnc": "01" }, "accessTechList": ["NR"] }]);
        assert_eq!(coded(list, true), format!("0e{MAC}010200f1100800"));
        assert_eq!(coded(json!("qrs="), false), format!("02{MAC}0102aabb"));
        assert_eq!(coded(Value::Null, true), format!("0c{MAC}0102"));
    }

    /// Figures 9.11.3.53A.1, 9.11.3.53A.4B and 9.11.3.53A.6: ACK is bit 2 and REG bit 3.
    #[test]
    fn a_upu_container_has_its_octets_in_order_3494() {
        let coded = |more: Value| {
            let mut info = json!({
                "upuDataList": [{ "routingId": "1234" }],
                "upuMacIausf": MAC,
                "counterUpu": "0102",
            });
            for (member, value) in more.as_object().expect("object") {
                info[member] = value.clone();
            }
            hex::encode(upu_container(&info).expect("coded"))
        };
        for (more, header) in [
            (json!({}), "00"),
            (json!({ "upuAckInd": true }), "02"),
            (json!({ "upuRegInd": true }), "04"),
            (json!({ "upuAckInd": true, "upuHeader": "06" }), "06"),
        ] {
            assert_eq!(coded(more), format!("{header}{MAC}01020400022143"));
        }
    }

    /// TS 29.503 Table 6.1.6.3.2-1: a ready container starts with its IEI.
    #[test]
    fn a_ready_container_loses_its_iei_and_length_3494() {
        let ie = |octets: &[u8]| json!(base64::encode(octets));
        let mut whole = vec![0x73, 0, 17];
        whole.extend([0x55; 17]);
        let info = json!({ "sorTransparentContainer": ie(&whole) });
        assert_eq!(sor_container(&info), Ok(vec![0x55; 17]));
        let info = json!({ "upuTransparentContainer": ie(&whole) });
        assert_eq!(upu_container(&info), Ok(vec![0x55; 17]));
        for bad in [&whole[..19], &whole[3..], &[]] {
            let info = json!({ "sorTransparentContainer": ie(bad) });
            assert!(sor_container(&info).is_err(), "{bad:?}");
        }
        // The length is one too short, one too long, and wrong in its first octet.
        for length in [16_u16, 18, 0x0111] {
            let mut bad = whole.clone();
            bad[1..3].copy_from_slice(&length.to_be_bytes());
            let info = json!({ "sorTransparentContainer": ie(&bad) });
            assert!(sor_container(&info).is_err(), "length {length}");
            let info = json!({ "upuTransparentContainer": ie(&bad) });
            assert!(upu_container(&info).is_err(), "length {length}");
        }
    }

    /// What cannot be coded is an error, and the error does not show the content.
    #[test]
    fn nothing_is_guessed_3494() {
        let good = json!({ "ackInd": true, "sorMacIausf": MAC, "countersor": "0102" });
        for (member, value) in [
            ("ackInd", Value::Null),
            ("sorMacIausf", json!("0001")),
            ("sorMacIausf", json!("zz0102030405060708090a0b0c0d0e0f")),
            ("countersor", json!("01")),
            ("steeringContainer", json!(7)),
            ("steeringContainer", json!([])),
            ("sorCmci", json!("AA==")),
            ("sorSnpnSi", json!("AA==")),
            ("sorSnpnSiLs", json!("AA==")),
            ("storeSorCmciInMe", json!(true)),
        ] {
            let mut info = good.clone();
            info[member] = value;
            let error = sor_container(&info).expect_err(member);
            assert!(!error.contains("0102"), "{error}");
        }
        let upu = json!({ "upuMacIausf": MAC, "counterUpu": "0102" });
        assert!(upu_container(&upu).is_err());
        let long = "A".repeat(4 * 21_900);
        let mut info = good;
        info["steeringContainer"] = json!(long);
        assert!(
            sor_container(&info).is_err(),
            "longer than its length field"
        );
    }
}
