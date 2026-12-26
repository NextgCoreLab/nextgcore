//! The messages of the Broadcast Session Transport procedure (TS 38.413 §8.17.5), which
//! Release 18 added. The `NGAP-PDU` generated from the Release 17 module has no such
//! procedure, so the PDU around them is made and read here: the CHOICE index, the procedure
//! code, the criticality, and the message as an open type.

use crate::generated::{
    self as g, BroadcastSessionTransportFailure, BroadcastSessionTransportRequest,
    BroadcastSessionTransportResponse,
};
use asn1_codecs::{PerCodecError, PerCodecErrorCause};

#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Request(BroadcastSessionTransportRequest),
    Response(BroadcastSessionTransportResponse),
    Failure(BroadcastSessionTransportFailure),
}

/// Encode one PDU of the procedure.
pub fn encode(message: &Message) -> Result<Vec<u8>, PerCodecError> {
    let (choice, value) = match message {
        Message::Request(m) => (0x00, crate::encode_contained(m)?),
        Message::Response(m) => (0x20, crate::encode_contained(m)?),
        Message::Failure(m) => (0x40, crate::encode_contained(m)?),
    };
    let reject = g::Criticality::REJECT << 6;
    let mut pdu = vec![choice, g::ID_BROADCAST_SESSION_TRANSPORT, reject];
    // The length of an open type (X.691 §11.9): one octet, or two from 128 on.
    match u16::try_from(value.len()) {
        Ok(len @ 0..=0x7F) => pdu.push(len as u8),
        Ok(len @ 0x80..=0x3FFF) => pdu.extend((0x8000 | len).to_be_bytes()),
        _ => return Err(error("the message is longer than 16383 octets")),
    }
    pdu.extend(value);
    Ok(pdu)
}

/// Decode one PDU of the procedure, skipping IEs that the schema does not know. `None` for
/// a PDU of another procedure.
pub fn decode(pdu: &[u8]) -> Result<Option<Message>, PerCodecError> {
    let [choice, g::ID_BROADCAST_SESSION_TRANSPORT, _, rest @ ..] = pdu else {
        return Ok(None);
    };
    let (len, value) = match rest {
        [len @ 0..=0x7F, value @ ..] => (usize::from(*len), value),
        [high @ 0x80..=0xBF, low, value @ ..] => {
            (usize::from(high & 0x3F) << 8 | usize::from(*low), value)
        }
        _ => return Err(error("the length of the message cannot be read")),
    };
    let Some(value) = value.get(..len) else {
        return Err(error("the message is cut off"));
    };
    macro_rules! message {
        ($kind:ident, $message:ident) => {
            crate::decode_contained_with_unknown_ies::<$message>(value)
                .map(|(m, _)| Some(Message::$kind(m)))
        };
    }
    match choice {
        0x00 => message!(Request, BroadcastSessionTransportRequest),
        0x20 => message!(Response, BroadcastSessionTransportResponse),
        0x40 => message!(Failure, BroadcastSessionTransportFailure),
        _ => Err(error("the kind of message is unknown")),
    }
}

fn error(what: &str) -> PerCodecError {
    PerCodecError::new(PerCodecErrorCause::Generic, what)
}
