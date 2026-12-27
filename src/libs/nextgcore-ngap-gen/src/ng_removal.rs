//! The messages of the NG Removal procedure (TS 38.413 §8.7.9), which Release 18 added.

use crate::generated::{self as g, NGRemovalFailure, NGRemovalRequest, NGRemovalResponse};
use crate::later_procedure::{
    self as pdu, INITIATING_MESSAGE, SUCCESSFUL_OUTCOME, UNSUCCESSFUL_OUTCOME,
};
use crate::UnknownIe;
use asn1_codecs::PerCodecError;

#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Request(NGRemovalRequest),
    Response(NGRemovalResponse),
    Failure(NGRemovalFailure),
}

/// Encode one PDU of the procedure.
pub fn encode(message: &Message) -> Result<Vec<u8>, PerCodecError> {
    let (choice, value) = match message {
        Message::Request(m) => (INITIATING_MESSAGE, crate::encode_contained(m)?),
        Message::Response(m) => (SUCCESSFUL_OUTCOME, crate::encode_contained(m)?),
        Message::Failure(m) => (UNSUCCESSFUL_OUTCOME, crate::encode_contained(m)?),
    };
    pdu::encode(choice, g::ID_NG_REMOVAL, value)
}

/// Decode one PDU of the procedure, with the IEs that the schema does not know. The receiver
/// must apply their criticality (TS 38.413 §10.3.4). `None` for a PDU of another procedure.
pub fn decode(data: &[u8]) -> Result<Option<(Message, Vec<UnknownIe>)>, PerCodecError> {
    let Some((choice, value)) = pdu::decode(data, g::ID_NG_REMOVAL)? else {
        return Ok(None);
    };
    macro_rules! message {
        ($kind:ident, $message:ident) => {
            crate::decode_contained_with_unknown_ies::<$message>(value)
                .map(|(m, unknown)| Some((Message::$kind(m), unknown)))
        };
    }
    match choice {
        INITIATING_MESSAGE => message!(Request, NGRemovalRequest),
        SUCCESSFUL_OUTCOME => message!(Response, NGRemovalResponse),
        UNSUCCESSFUL_OUTCOME => message!(Failure, NGRemovalFailure),
        _ => Err(pdu::error("the kind of message is unknown")),
    }
}
