//! The messages of the Broadcast Session Transport procedure (TS 38.413 §8.17.5), which
//! Release 18 added.

use crate::generated::{
    self as g, BroadcastSessionTransportFailure, BroadcastSessionTransportRequest,
    BroadcastSessionTransportResponse,
};
use crate::later_procedure::{
    self as pdu, INITIATING_MESSAGE, SUCCESSFUL_OUTCOME, UNSUCCESSFUL_OUTCOME,
};
use asn1_codecs::PerCodecError;

#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Request(BroadcastSessionTransportRequest),
    Response(BroadcastSessionTransportResponse),
    Failure(BroadcastSessionTransportFailure),
}

/// Encode one PDU of the procedure.
pub fn encode(message: &Message) -> Result<Vec<u8>, PerCodecError> {
    let (choice, value) = match message {
        Message::Request(m) => (INITIATING_MESSAGE, crate::encode_contained(m)?),
        Message::Response(m) => (SUCCESSFUL_OUTCOME, crate::encode_contained(m)?),
        Message::Failure(m) => (UNSUCCESSFUL_OUTCOME, crate::encode_contained(m)?),
    };
    pdu::encode(choice, g::ID_BROADCAST_SESSION_TRANSPORT, value)
}

/// Decode one PDU of the procedure, skipping IEs that the schema does not know. `None` for
/// a PDU of another procedure.
pub fn decode(data: &[u8]) -> Result<Option<Message>, PerCodecError> {
    let Some((choice, value)) = pdu::decode(data, g::ID_BROADCAST_SESSION_TRANSPORT)? else {
        return Ok(None);
    };
    macro_rules! message {
        ($kind:ident, $message:ident) => {
            crate::decode_contained_with_unknown_ies::<$message>(value)
                .map(|(m, _)| Some(Message::$kind(m)))
        };
    }
    match choice {
        INITIATING_MESSAGE => message!(Request, BroadcastSessionTransportRequest),
        SUCCESSFUL_OUTCOME => message!(Response, BroadcastSessionTransportResponse),
        UNSUCCESSFUL_OUTCOME => message!(Failure, BroadcastSessionTransportFailure),
        _ => Err(pdu::error("the kind of message is unknown")),
    }
}
