//! Connection management sublayer: CP-DATA, CP-ACK and CP-ERROR (TS 24.011 clauses 7.2 and 8.1)

use crate::reader::{put_lv, Reader};
use crate::{SmsError, SmsResult};
use std::fmt;

/// Protocol discriminator of SMS messages. TS 24.011 clause 8.1.2 leaves the value to TS 24.007.
pub const PROTOCOL_DISCRIMINATOR: u8 = 0x09;

/// Largest RPDU in a CP-DATA message (TS 24.011 clause 8.1.4.1)
pub const MAX_USER_DATA: usize = 248;

const CP_DATA: u8 = 0x01;
const CP_ACK: u8 = 0x04;
const CP_ERROR: u8 = 0x10;

/// Transaction identifier. The layout (flag in bit 8, value in bits 7 to 5) is that of TS 24.007.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransactionId {
    flag: bool,
    value: u8,
}

impl TransactionId {
    /// `flag` is false in the messages of the side that started the transaction. `value` is 0 to 6:
    /// a message with 7 is ignored by its receiver (TS 24.011 clause 9.2.2).
    pub fn new(flag: bool, value: u8) -> SmsResult<Self> {
        if value > 6 {
            return Err(SmsError::Value("transaction identifier"));
        }
        Ok(Self { flag, value })
    }

    /// The transaction identifier flag
    pub fn flag(self) -> bool {
        self.flag
    }

    /// The value, 0 to 6
    pub fn value(self) -> u8 {
        self.value
    }

    /// The same transaction as the other side writes it
    pub fn of_peer(self) -> Self {
        Self {
            flag: !self.flag,
            ..self
        }
    }
}

/// CP-Cause (TS 24.011 table 8.2)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CpCause(pub u8);

impl CpCause {
    /// Network failure
    pub const NETWORK_FAILURE: Self = Self(17);
    /// Congestion
    pub const CONGESTION: Self = Self(22);
    /// Invalid Transaction Identifier value
    pub const INVALID_TRANSACTION_IDENTIFIER: Self = Self(81);
    /// Semantically incorrect message
    pub const SEMANTICALLY_INCORRECT: Self = Self(95);
    /// Invalid mandatory information
    pub const INVALID_MANDATORY_INFORMATION: Self = Self(96);
    /// Message type non-existent or not implemented
    pub const MESSAGE_TYPE_NOT_IMPLEMENTED: Self = Self(97);
    /// Message not compatible with the short message protocol state
    pub const NOT_COMPATIBLE_WITH_STATE: Self = Self(98);
    /// Information element non-existent or not implemented
    pub const INFORMATION_ELEMENT_NOT_IMPLEMENTED: Self = Self(99);
    /// Protocol error, unspecified
    pub const PROTOCOL_ERROR: Self = Self(111);

    /// The cause to act on: a value that is not in the table counts as 111
    pub fn effective(self) -> Self {
        match self.0 {
            17 | 22 | 81 | 95..=99 => self,
            _ => Self::PROTOCOL_ERROR,
        }
    }
}

/// A CP message
#[derive(Clone, PartialEq, Eq)]
pub enum CpMessage {
    /// CP-DATA
    Data {
        /// Transaction identifier
        ti: TransactionId,
        /// The RPDU, see [`crate::rp::RpMessage`]
        user_data: Vec<u8>,
    },
    /// CP-ACK
    Ack {
        /// Transaction identifier
        ti: TransactionId,
    },
    /// CP-ERROR
    Error {
        /// Transaction identifier
        ti: TransactionId,
        /// The cause as received, see [`CpCause::effective`]
        cause: CpCause,
    },
}

/// A CP message that could not be decoded
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpFault {
    /// What is wrong
    pub error: SmsError,
    /// The CP-ERROR to answer with (TS 24.011 clause 9.2). `None`: the message is ignored.
    pub answer: Option<(TransactionId, CpCause)>,
}

impl CpMessage {
    /// The transaction identifier
    pub fn ti(&self) -> TransactionId {
        match self {
            Self::Data { ti, .. } | Self::Ack { ti } | Self::Error { ti, .. } => *ti,
        }
    }

    /// Encodes the message
    pub fn encode(&self) -> SmsResult<Vec<u8>> {
        let ti = self.ti();
        let first = u8::from(ti.flag) << 7 | ti.value << 4 | PROTOCOL_DISCRIMINATOR;
        Ok(match self {
            Self::Data { user_data, .. } => {
                let mut out = vec![first, CP_DATA];
                put_lv(&mut out, user_data, MAX_USER_DATA, "CP-User data")?;
                out
            }
            Self::Ack { .. } => vec![first, CP_ACK],
            Self::Error { cause, .. } => vec![first, CP_ERROR, cause.0 & 0x7f],
        })
    }

    /// Decodes a message. Octets after the last known element are ignored. An RPDU longer than
    /// [`MAX_USER_DATA`] is returned: a greater length is not an error (TS 24.011 clause 9.1).
    pub fn decode(octets: &[u8]) -> Result<Self, CpFault> {
        let ignored = |error| CpFault {
            error,
            answer: None,
        };
        let mut r = Reader::new(octets);
        let first = r.octet("protocol discriminator").map_err(ignored)?;
        if first & 0x0f != PROTOCOL_DISCRIMINATOR {
            return Err(ignored(SmsError::ProtocolDiscriminator(first & 0x0f)));
        }
        let message_type = r.octet("message type").map_err(ignored)?;
        let ti = TransactionId::new(first & 0x80 != 0, first >> 4 & 0x07).map_err(ignored)?;
        let refused = |error, cause| CpFault {
            error,
            answer: Some((ti.of_peer(), cause)),
        };
        match message_type {
            CP_DATA => {
                let invalid = |e| refused(e, CpCause::INVALID_MANDATORY_INFORMATION);
                let user_data = r.lv("CP-User data").map_err(invalid)?;
                if user_data.is_empty() {
                    return Err(invalid(SmsError::Length("CP-User data")));
                }
                Ok(Self::Data {
                    ti,
                    user_data: user_data.to_vec(),
                })
            }
            CP_ACK => Ok(Self::Ack { ti }),
            CP_ERROR => Ok(Self::Error {
                ti,
                cause: CpCause(r.octet("CP-Cause").map_err(ignored)? & 0x7f),
            }),
            other => Err(refused(
                SmsError::MessageType(other),
                CpCause::MESSAGE_TYPE_NOT_IMPLEMENTED,
            )),
        }
    }
}

/// The RPDU holds the text and the numbers: only its length is shown.
impl fmt::Debug for CpMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Data { ti, user_data } => f
                .debug_struct("CpData")
                .field("ti", ti)
                .field("user_data_octets", &user_data.len())
                .finish(),
            Self::Ack { ti } => f.debug_struct("CpAck").field("ti", ti).finish(),
            Self::Error { ti, cause } => f
                .debug_struct("CpError")
                .field("ti", ti)
                .field("cause", cause)
                .finish(),
        }
    }
}
