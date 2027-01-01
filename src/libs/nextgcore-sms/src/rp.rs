//! Relay layer: RP-DATA, RP-ACK, RP-ERROR and RP-SMMA (TS 24.011 clauses 7.3 and 8.2)

use crate::address::Address;
use crate::reader::{put_lv, Reader};
use crate::{Direction, SmsError, SmsResult};
use std::fmt;

/// Largest TPDU in an RP message (TS 24.011 clause 8.2.5.3)
pub const MAX_USER_DATA: usize = 232;

const USER_DATA_IEI: u8 = 0x41;

// Message type indicators of the mobile station. Those of the network are one higher.
const RP_DATA: u8 = 0;
const RP_ACK: u8 = 2;
const RP_ERROR: u8 = 4;
const RP_SMMA: u8 = 6;

/// What an RP-ERROR answers. Decides how a cause is read (TS 24.011 table 8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    /// A mobile originated transfer
    MobileOriginated,
    /// A mobile terminated transfer
    MobileTerminated,
    /// A memory available notification
    MemoryAvailable,
}

/// RP-Cause (TS 24.011 table 8.4)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RpCause(pub u8);

impl RpCause {
    /// Unassigned (unallocated) number
    pub const UNASSIGNED_NUMBER: Self = Self(1);
    /// Operator determined barring
    pub const OPERATOR_DETERMINED_BARRING: Self = Self(8);
    /// Call barred
    pub const CALL_BARRED: Self = Self(10);
    /// Short message transfer rejected
    pub const TRANSFER_REJECTED: Self = Self(21);
    /// Memory capacity exceeded
    pub const MEMORY_CAPACITY_EXCEEDED: Self = Self(22);
    /// Destination out of order
    pub const DESTINATION_OUT_OF_ORDER: Self = Self(27);
    /// Unidentified subscriber
    pub const UNIDENTIFIED_SUBSCRIBER: Self = Self(28);
    /// Facility rejected
    pub const FACILITY_REJECTED: Self = Self(29);
    /// Unknown subscriber
    pub const UNKNOWN_SUBSCRIBER: Self = Self(30);
    /// Network out of order
    pub const NETWORK_OUT_OF_ORDER: Self = Self(38);
    /// Temporary failure
    pub const TEMPORARY_FAILURE: Self = Self(41);
    /// Congestion
    pub const CONGESTION: Self = Self(42);
    /// Resources unavailable, unspecified
    pub const RESOURCES_UNAVAILABLE: Self = Self(47);
    /// Requested facility not subscribed
    pub const FACILITY_NOT_SUBSCRIBED: Self = Self(50);
    /// Requested facility not implemented
    pub const FACILITY_NOT_IMPLEMENTED: Self = Self(69);
    /// Invalid short message transfer reference value
    pub const INVALID_REFERENCE: Self = Self(81);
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
    /// Interworking, unspecified
    pub const INTERWORKING: Self = Self(127);

    /// The cause to act on: a value that the table does not have for this attempt counts as 41,
    /// or as 111 in a mobile terminated transfer
    pub fn effective(self, attempt: Attempt) -> Self {
        let (listed, other) = match attempt {
            Attempt::MobileOriginated => (
                matches!(
                    self.0,
                    1 | 8 | 10 | 11 | 21 | 27..=30 | 38 | 41 | 42 | 47 | 50 | 69 | 81 | 95..=99 | 111 | 127
                ),
                Self::TEMPORARY_FAILURE,
            ),
            Attempt::MobileTerminated => (
                matches!(self.0, 22 | 81 | 95..=99 | 111),
                Self::PROTOCOL_ERROR,
            ),
            Attempt::MemoryAvailable => (
                matches!(self.0, 30 | 38 | 41 | 42 | 47 | 69 | 95..=99 | 111 | 127),
                Self::TEMPORARY_FAILURE,
            ),
        };
        if listed {
            self
        } else {
            other
        }
    }
}

/// An RP message
#[derive(Clone, PartialEq, Eq)]
pub enum RpMessage {
    /// RP-DATA
    Data {
        /// Message reference
        reference: u8,
        /// The service centre: the destination of a mobile station's message, the originator of a
        /// network's. The other address of the message is always empty.
        service_centre: Address,
        /// The TPDU, see [`crate::tpdu::Tpdu`]
        user_data: Vec<u8>,
    },
    /// RP-ACK
    Ack {
        /// Message reference
        reference: u8,
        /// The TPDU, if there is one
        user_data: Option<Vec<u8>>,
    },
    /// RP-ERROR
    Error {
        /// Message reference
        reference: u8,
        /// The cause as received, see [`RpCause::effective`]
        cause: RpCause,
        /// The diagnostic field of the cause
        diagnostic: Option<u8>,
        /// The TPDU, if there is one
        user_data: Option<Vec<u8>>,
    },
    /// RP-SMMA, only from the mobile station
    Smma {
        /// Message reference
        reference: u8,
    },
}

/// An RP message that could not be decoded
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpFault {
    /// What is wrong
    pub error: SmsError,
    /// The RP-ERROR to answer with: message reference and cause (TS 24.011 clause 9.3).
    /// `None`: the message is ignored.
    pub answer: Option<(u8, RpCause)>,
}

impl RpMessage {
    /// The message reference
    pub fn reference(&self) -> u8 {
        match self {
            Self::Data { reference, .. }
            | Self::Ack { reference, .. }
            | Self::Error { reference, .. }
            | Self::Smma { reference } => *reference,
        }
    }

    /// Encodes the message for the given direction
    pub fn encode(&self, direction: Direction) -> SmsResult<Vec<u8>> {
        let from_network = u8::from(direction == Direction::NetworkToMs);
        let mut out = Vec::new();
        match self {
            Self::Data {
                reference,
                service_centre,
                user_data,
            } => {
                out.extend([RP_DATA + from_network, *reference]);
                // originator, then destination
                match direction {
                    Direction::MsToNetwork => {
                        out.push(0);
                        service_centre.encode_rp(&mut out)?;
                    }
                    Direction::NetworkToMs => {
                        service_centre.encode_rp(&mut out)?;
                        out.push(0);
                    }
                }
                put_lv(&mut out, user_data, MAX_USER_DATA, "RP-User data")?;
            }
            Self::Ack {
                reference,
                user_data,
            } => {
                out.extend([RP_ACK + from_network, *reference]);
                put_user_data(&mut out, user_data.as_deref())?;
            }
            Self::Error {
                reference,
                cause,
                diagnostic,
                user_data,
            } => {
                out.extend([RP_ERROR + from_network, *reference]);
                out.push(1 + u8::from(diagnostic.is_some()));
                out.push(cause.0 & 0x7f);
                out.extend(diagnostic);
                put_user_data(&mut out, user_data.as_deref())?;
            }
            Self::Smma { reference } => {
                if direction == Direction::NetworkToMs {
                    return Err(SmsError::MessageType(RP_SMMA));
                }
                out.extend([RP_SMMA, *reference]);
            }
        }
        Ok(out)
    }

    /// Decodes a message that came in the given direction. Octets after the last known element are
    /// ignored, and elements longer than specified are not an error (TS 24.011 clause 9.1). An
    /// RP-ERROR with a fault is returned as one with cause 111 and nothing else (clause 9.3.4).
    pub fn decode(direction: Direction, octets: &[u8]) -> Result<Self, RpFault> {
        let ignored = |error| RpFault {
            error,
            answer: None,
        };
        let mut r = Reader::new(octets);
        // the other bits are spare
        let mti = r.octet("message type indicator").map_err(ignored)? & 0x07;
        let reference = r.octet("message reference").map_err(ignored)?;
        let refused = |error, cause| RpFault {
            error,
            answer: Some((reference, cause)),
        };
        let invalid = |error| refused(error, RpCause::INVALID_MANDATORY_INFORMATION);
        let unknown = || {
            refused(
                SmsError::MessageType(mti),
                RpCause::MESSAGE_TYPE_NOT_IMPLEMENTED,
            )
        };
        let base = match direction {
            Direction::MsToNetwork => mti,
            Direction::NetworkToMs => mti.checked_sub(1).ok_or_else(unknown)?,
        };
        match base {
            RP_DATA => decode_data(direction, reference, &mut r).map_err(invalid),
            RP_ACK => Ok(Self::Ack {
                reference,
                user_data: get_user_data(&mut r).map_err(invalid)?,
            }),
            RP_ERROR => Ok(decode_error(reference, &mut r).unwrap_or(Self::Error {
                reference,
                cause: RpCause::PROTOCOL_ERROR,
                diagnostic: None,
                user_data: None,
            })),
            RP_SMMA if direction == Direction::MsToNetwork => Ok(Self::Smma { reference }),
            _ => Err(unknown()),
        }
    }
}

fn decode_data(direction: Direction, reference: u8, r: &mut Reader<'_>) -> SmsResult<RpMessage> {
    let originator = r.lv("RP-Originator Address")?;
    let destination = r.lv("RP-Destination Address")?;
    // The other address should be empty, but a message with both is not rejected (clause 7.3.1).
    let service_centre = Address::decode_rp(match direction {
        Direction::MsToNetwork => destination,
        Direction::NetworkToMs => originator,
    })?;
    let user_data = r.lv("RP-User data")?;
    if user_data.is_empty() {
        return Err(SmsError::Length("RP-User data"));
    }
    Ok(RpMessage::Data {
        reference,
        service_centre,
        user_data: user_data.to_vec(),
    })
}

fn decode_error(reference: u8, r: &mut Reader<'_>) -> SmsResult<RpMessage> {
    let cause = r.lv("RP-Cause")?;
    let (value, diagnostic) = cause.split_first().ok_or(SmsError::Length("RP-Cause"))?;
    Ok(RpMessage::Error {
        reference,
        cause: RpCause(value & 0x7f),
        diagnostic: diagnostic.first().copied(),
        user_data: get_user_data(r)?,
    })
}

fn put_user_data(out: &mut Vec<u8>, user_data: Option<&[u8]>) -> SmsResult<()> {
    if let Some(user_data) = user_data {
        out.push(USER_DATA_IEI);
        put_lv(out, user_data, MAX_USER_DATA, "RP-User data")?;
    }
    Ok(())
}

/// The optional user data. Another element in its place is unknown here and ignored with all that
/// follows.
fn get_user_data(r: &mut Reader<'_>) -> SmsResult<Option<Vec<u8>>> {
    if r.is_empty() || r.octet("RP-User data")? != USER_DATA_IEI {
        return Ok(None);
    }
    Ok(Some(r.lv("RP-User data")?.to_vec()))
}

/// The TPDU holds the text and a number: only its length is shown.
impl fmt::Debug for RpMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let length = |user_data: &Option<Vec<u8>>| user_data.as_ref().map(Vec::len);
        match self {
            Self::Data {
                reference,
                service_centre,
                user_data,
            } => f
                .debug_struct("RpData")
                .field("reference", reference)
                .field("service_centre", service_centre)
                .field("user_data_octets", &user_data.len())
                .finish(),
            Self::Ack {
                reference,
                user_data,
            } => f
                .debug_struct("RpAck")
                .field("reference", reference)
                .field("user_data_octets", &length(user_data))
                .finish(),
            Self::Error {
                reference,
                cause,
                diagnostic,
                user_data,
            } => f
                .debug_struct("RpError")
                .field("reference", reference)
                .field("cause", cause)
                .field("diagnostic", diagnostic)
                .field("user_data_octets", &length(user_data))
                .finish(),
            Self::Smma { reference } => f
                .debug_struct("RpSmma")
                .field("reference", reference)
                .finish(),
        }
    }
}
