//! A RADIUS client that carries EAP to an authentication server (RFC 2865, RFC 3579).
//!
//! It sends Access-Requests and reads the answers. It does not look into the EAP methods, and
//! it has no accounting, no RADIUS over TLS and no requests from the server.
//!
//! RADIUS protects its packets with MD5 and a shared secret, and it encrypts nothing here. The
//! path to the server belongs in a protected network.

mod client;
mod packet;
mod secret;

pub use client::{fits_as_user_name, Answer, Client, Conversation, Error, Server, Timing};
pub use packet::{Attribute, CALLED_STATION_ID, CALLING_STATION_ID, NAS_IDENTIFIER};
pub use secret::{Secret, SecretError};
