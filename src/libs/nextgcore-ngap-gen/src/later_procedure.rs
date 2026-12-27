//! The PDU around the messages of a procedure that a later release added. The `NGAP-PDU`
//! generated from the Release 17 module does not have the procedure, so the PDU is made and
//! read here: the CHOICE index, the procedure code, the criticality, and the message as an
//! open type.

use asn1_codecs::{PerCodecError, PerCodecErrorCause};

use crate::generated::Criticality;

/// The first octet of the PDU: the index of the CHOICE, which has an extension marker.
pub(crate) const INITIATING_MESSAGE: u8 = 0x00;
pub(crate) const SUCCESSFUL_OUTCOME: u8 = 0x20;
pub(crate) const UNSUCCESSFUL_OUTCOME: u8 = 0x40;

/// The PDU with `message`, of a procedure with criticality "reject".
pub(crate) fn encode(
    choice: u8,
    procedure_code: u8,
    message: Vec<u8>,
) -> Result<Vec<u8>, PerCodecError> {
    let mut pdu = vec![choice, procedure_code, Criticality::REJECT << 6];
    // The length of an open type (X.691 §11.9): one octet, or two from 128 on.
    match u16::try_from(message.len()) {
        Ok(len @ 0..=0x7F) => pdu.push(len as u8),
        Ok(len @ 0x80..=0x3FFF) => pdu.extend((0x8000 | len).to_be_bytes()),
        _ => return Err(error("the message is longer than 16383 octets")),
    }
    pdu.extend(message);
    Ok(pdu)
}

/// The first octet and the message of a PDU of the procedure. `None` for another procedure.
pub(crate) fn decode(pdu: &[u8], procedure_code: u8) -> Result<Option<(u8, &[u8])>, PerCodecError> {
    let [choice, code, _, rest @ ..] = pdu else {
        return Ok(None);
    };
    if *code != procedure_code {
        return Ok(None);
    }
    let (len, message) = match rest {
        [len @ 0..=0x7F, message @ ..] => (usize::from(*len), message),
        [high @ 0x80..=0xBF, low, message @ ..] => {
            (usize::from(high & 0x3F) << 8 | usize::from(*low), message)
        }
        _ => return Err(error("the length of the message cannot be read")),
    };
    match message.get(..len) {
        Some(message) => Ok(Some((*choice, message))),
        None => Err(error("the message is cut off")),
    }
}

pub(crate) fn error(what: &str) -> PerCodecError {
    PerCodecError::new(PerCodecErrorCause::Generic, what)
}
