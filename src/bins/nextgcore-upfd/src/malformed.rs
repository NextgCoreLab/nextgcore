//! PFCP messages with a fault that the sender must be told of: a wrong length (#2753, TS 29.244
//! §7.6.3, §7.6.7), another protocol version (#2754, §7.6.2), and a rule without one of its
//! mandatory IEs (#2755, §7.6.6).

use crate::n4_build::{pfcp_ie, pfcp_type, ParsedIe};

/// Whether this UP function reads the IEs inside this one.
fn is_grouped(ie_type: u16) -> bool {
    matches!(
        ie_type,
        pfcp_ie::CREATE_PDR
            | pfcp_ie::PDI
            | pfcp_ie::CREATE_FAR
            | pfcp_ie::FORWARDING_PARAMETERS
            | pfcp_ie::CREATE_URR
            | pfcp_ie::CREATE_QER
            | pfcp_ie::UPDATE_PDR
            | pfcp_ie::UPDATE_FAR
            | pfcp_ie::UPDATE_FORWARDING_PARAMETERS
            | pfcp_ie::UPDATE_URR
            | pfcp_ie::UPDATE_QER
            | pfcp_ie::REMOVE_PDR
            | pfcp_ie::REMOVE_FAR
            | pfcp_ie::REMOVE_URR
            | pfcp_ie::REMOVE_QER
            | pfcp_ie::QUERY_URR
            | pfcp_ie::CREATE_BAR
            | pfcp_ie::UPDATE_BAR
            | pfcp_ie::REMOVE_BAR
            | pfcp_ie::ETHERNET_PACKET_FILTER
            | pfcp_ie::PFCP_SESSION_RETENTION_INFORMATION
            | pfcp_ie::TSC_MANAGEMENT_INFORMATION_WITHIN_SESSION_MODIFICATION_REQUEST
            | pfcp_ie::CREATE_SRR
            | pfcp_ie::UPDATE_SRR
            | pfcp_ie::REMOVE_SRR
    )
}

/// A length that does not fit, and the type of the IE that has it, unless less than the type
/// is left of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WrongLength(pub(crate) Option<u16>);

/// Whether the length of each IE in `ies` fits, at every level.
pub(crate) fn check_lengths(mut ies: &[u8]) -> Result<(), WrongLength> {
    while !ies.is_empty() {
        let ie_type = ies.get(..2).map(|t| u16::from_be_bytes([t[0], t[1]]));
        let value = ies.get(2..4).and_then(|l| {
            let length = usize::from(u16::from_be_bytes([l[0], l[1]]));
            ies.get(4..4 + length)
        });
        let (Some(ie_type), Some(value)) = (ie_type, value) else {
            return Err(WrongLength(ie_type));
        };
        if is_grouped(ie_type) {
            check_lengths(value).map_err(|WrongLength(t)| WrongLength(t.or(Some(ie_type))))?;
        }
        ies = &ies[4 + value.len()..];
    }
    Ok(())
}

/// The mandatory IE that `body`, the value of a `grouped` IE with the rule ID `id`, does not
/// have. The Source Interface of its PDI is one, too.
pub(crate) fn missing_ie(grouped: u16, id: u16, body: &[u8]) -> Option<u16> {
    let ies = ParsedIe::parse_all(body);
    let more: &[u16] = match grouped {
        pfcp_ie::CREATE_PDR => &[pfcp_ie::PRECEDENCE, pfcp_ie::PDI],
        pfcp_ie::CREATE_FAR => &[pfcp_ie::APPLY_ACTION],
        _ => &[],
    };
    let mut mandatory = std::iter::once(id).chain(more.iter().copied());
    if let Some(missing) = mandatory.find(|t| ParsedIe::find_ie(&ies, *t).is_none()) {
        return Some(missing);
    }
    // An empty PDI is not a missing IE but a wrong one: its parser refuses it.
    let pdi = ParsedIe::find_ie(&ies, pfcp_ie::PDI).filter(|pdi| !pdi.value.is_empty())?;
    ParsedIe::find_ie(&ParsedIe::parse_all(&pdi.value), pfcp_ie::SOURCE_INTERFACE)
        .is_none()
        .then_some(pfcp_ie::SOURCE_INTERFACE)
}

/// The PFCP Version Not Supported Response to `message`, if it is of another version. It is
/// the header alone, of version 1 (§7.4.4.7). The same response is not answered.
pub(crate) fn version_not_supported(message: &[u8]) -> Option<[u8; 8]> {
    let (flags, message_type) = (*message.first()?, *message.get(1)?);
    if flags >> 5 == 1 || message_type == pfcp_type::VERSION_NOT_SUPPORTED_RESPONSE {
        return None;
    }
    let at = if flags & 1 == 0 { 4 } else { 12 };
    let sequence = message.get(at..at + 4)?;
    let mut response = [
        0x20,
        pfcp_type::VERSION_NOT_SUPPORTED_RESPONSE,
        0,
        4,
        0,
        0,
        0,
        0,
    ];
    response[4..7].copy_from_slice(&sequence[..3]);
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ie(ie_type: u16, value: &[u8]) -> Vec<u8> {
        let length = value.len() as u16;
        [&ie_type.to_be_bytes()[..], &length.to_be_bytes(), value].concat()
    }

    /// Each cut of a message is found, wherever it is, and named by the innermost IE of which
    /// the type is left.
    #[test]
    fn each_cut_is_found_2753() {
        let interface = ie(pfcp_ie::SOURCE_INTERFACE, &[0]);
        let pdi = ie(pfcp_ie::PDI, &interface);
        let id = ie(pfcp_ie::PDR_ID, &[0, 1]);
        let whole = ie(pfcp_ie::CREATE_PDR, &[id.clone(), pdi.clone()].concat());
        assert_eq!(check_lengths(&[]), Ok(()));
        assert_eq!(check_lengths(&whole), Ok(()));
        for end in 1..whole.len() {
            let named = (end >= 2).then_some(pfcp_ie::CREATE_PDR);
            assert_eq!(
                check_lengths(&whole[..end]),
                Err(WrongLength(named)),
                "{end}"
            );
        }

        // The Create PDR fits, and what is in it does not.
        for (cut, named) in [
            (1, pfcp_ie::SOURCE_INTERFACE),
            (3, pfcp_ie::SOURCE_INTERFACE),
            (4, pfcp_ie::PDI),
        ] {
            let pdi = ie(pfcp_ie::PDI, &interface[..interface.len() - cut]);
            let pdr = ie(pfcp_ie::CREATE_PDR, &[id.clone(), pdi].concat());
            let found = check_lengths(&pdr);
            assert_eq!(found, Err(WrongLength(Some(named))), "{cut} less");
        }
        // An IE that is not read, and an empty one, which removes something.
        assert_eq!(check_lengths(&ie(1000, &[0, 1, 0xff])), Ok(()));
        let empty = ie(pfcp_ie::UPDATE_FORWARDING_PARAMETERS, &[]);
        assert_eq!(check_lengths(&ie(pfcp_ie::UPDATE_FAR, &empty)), Ok(()));
    }

    /// The answer has version 1 and the sequence number of the message, which is behind the
    /// SEID if there is one.
    #[test]
    fn another_version_is_answered_2754() {
        let node = [0x40, 5, 0, 4, 1, 2, 3, 0];
        let answer = Some([0x20, 11, 0, 4, 1, 2, 3, 0]);
        assert_eq!(version_not_supported(&node), answer);
        let mut session = vec![0x41, 50, 0, 12, 9, 9, 9, 9, 9, 9, 9, 9, 1, 2, 3, 0];
        assert_eq!(version_not_supported(&session), answer);
        assert_eq!(version_not_supported(&session[..15]), None, "cut");
        session[0] = 0x21;
        assert_eq!(version_not_supported(&session), None, "version 1");
        assert_eq!(version_not_supported(&[0x40, 11, 0, 4, 1, 2, 3, 0]), None);
        assert_eq!(version_not_supported(&node[..7]), None, "cut");
        assert_eq!(version_not_supported(&[]), None);
    }
}
