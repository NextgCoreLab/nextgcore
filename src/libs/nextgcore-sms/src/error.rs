//! SMS error type

use thiserror::Error;

/// Result of the SMS codecs
pub type SmsResult<T> = Result<T, SmsError>;

/// What is wrong with a message. Names the field, never its content.
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmsError {
    /// The message ends inside this field
    #[error("the message ends inside {0}")]
    TooShort(&'static str),

    /// The field is longer than its specification allows
    #[error("{field} is longer than {max}")]
    TooLong {
        /// Name of the field
        field: &'static str,
        /// The largest permitted length
        max: usize,
    },

    /// The length of the field does not fit its content
    #[error("the length of {0} does not fit its content")]
    Length(&'static str),

    /// The field has a value that is reserved or not permitted
    #[error("{0} has a value that is not permitted")]
    Value(&'static str),

    /// Not the protocol discriminator of SMS messages
    #[error("protocol discriminator {0} is not the one of SMS messages")]
    ProtocolDiscriminator(u8),

    /// A message type that is unknown, or not defined in this direction
    #[error("unknown message type {0}")]
    MessageType(u8),

    /// The TP-Validity-Period has a reserved format (TS 23.040 clause 9.2.3.12.3)
    #[error("TP-Validity-Period has a format that is not supported")]
    ValidityPeriod,
}
