//! A RADIUS client that carries EAP to an authentication server (RFC 2865, RFC 3579).
//!
//! It sends Access-Requests and reads the answers. It does not look into the EAP methods. It
//! reads and answers the requests of a server for a session that is up (RFC 5176), the caller
//! having the socket for them. It has no accounting and no RADIUS over TLS.
//!
//! RADIUS protects its packets with MD5 and a shared secret, and it encrypts nothing here. The
//! path to the server belongs in a protected network.

mod client;
mod packet;
mod secret;
mod server;
mod vendor;

pub use client::{fits_as_user_name, Answer, Client, Conversation, Error, Server, Timing};
pub use packet::{
    Attribute, ACCT_SESSION_ID, CALLED_STATION_ID, CALLING_STATION_ID, MAX_PACKET, NAS_IDENTIFIER,
};
pub use secret::{Secret, SecretError};
pub use server::{ErrorCause, Kind, Request};
