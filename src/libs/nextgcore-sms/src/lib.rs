//! NextGCore Short Message Service Protocol Library
//!
//! The three layers of a short message as they cross the NAS SMS container, without any I/O,
//! timer or state machine:
//!
//! - [`cp`]: CP-DATA, CP-ACK and CP-ERROR (TS 24.011 clauses 7.2 and 8.1)
//! - [`rp`]: RP-DATA, RP-ACK, RP-ERROR and RP-SMMA (TS 24.011 clauses 7.3 and 8.2)
//! - [`tpdu`]: SMS-SUBMIT, SMS-DELIVER, SMS-STATUS-REPORT and the two reports (TS 23.040
//!   clause 9.2), with [`address`], [`time`] and [`user_data`]
//!
//! [`data_coding`] reads TP-DCS, and [`gsm7`] has the GSM 7 bit default alphabet (TS 23.038). Text in
//! this alphabet is in the user data as septets.
//!
//! No type of this crate shows the text of a message or the digits of an address in its `Debug`
//! output, and no error carries them.
//!
//! # Example
//!
//! ```rust
//! use nextgcore_sms::address::{Address, NumberingPlan, TypeOfNumber};
//! use nextgcore_sms::cp::{CpMessage, TransactionId};
//! use nextgcore_sms::rp::RpMessage;
//! use nextgcore_sms::gsm7;
//! use nextgcore_sms::tpdu::{Submit, Tpdu};
//! use nextgcore_sms::user_data::UserData;
//! use nextgcore_sms::{Direction, SmsError};
//!
//! # fn main() -> Result<(), SmsError> {
//! let to = Address::from_digits(TypeOfNumber::International, NumberingPlan::Isdn, "15550100")?;
//! let centre = Address::from_digits(TypeOfNumber::International, NumberingPlan::Isdn, "15550199")?;
//! let submit = Submit::new(1, to, 0, UserData::from_septets(None, &gsm7::encode("hi")?)?);
//! let rpdu = RpMessage::Data {
//!     reference: 1,
//!     service_centre: centre,
//!     user_data: Tpdu::Submit(submit).encode()?,
//! };
//! let message = CpMessage::Data {
//!     ti: TransactionId::new(false, 0)?,
//!     user_data: rpdu.encode(Direction::MsToNetwork)?,
//! };
//! let octets = message.encode()?;
//! assert_eq!(CpMessage::decode(&octets), Ok(message));
//! # Ok(())
//! # }
//! ```

pub mod address;
pub mod cp;
pub mod data_coding;
pub mod error;
pub mod gsm7;
mod reader;
pub mod rp;
pub mod time;
pub mod tpdu;
pub mod user_data;

#[cfg(test)]
mod property_tests;

pub use error::{SmsError, SmsResult};

/// Which way a message goes. The same octet means another message in the other direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From the mobile station to the network (and on to the service centre).
    MsToNetwork,
    /// From the network (and the service centre) to the mobile station.
    NetworkToMs,
}
