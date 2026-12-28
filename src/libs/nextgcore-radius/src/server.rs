//! Requests that a server sends to this client (RFC 5176), and the answers to them.

use crate::packet::{
    message_authenticator, push, response_authenticator, split, whole, Attribute, HEADER,
    MESSAGE_AUTHENTICATOR,
};
use crate::Secret;
use hmac::digest::{CtOutput, Output};
use hmac::Mac;
use md5::Md5;

const DISCONNECT_REQUEST: u8 = 40;
const COA_REQUEST: u8 = 43;

const PROXY_STATE: u8 = 33;
const EVENT_TIMESTAMP: u8 = 55;
const ERROR_CAUSE: u8 = 101;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The end of a session.
    Disconnect,
    /// Another authorization of a session.
    ChangeOfAuthorization,
}

/// Why a request is refused (RFC 5176 §3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ErrorCause {
    UnsupportedAttribute = 401,
    MissingAttribute = 402,
    NasIdentificationMismatch = 403,
    InvalidRequest = 404,
    UnsupportedService = 405,
    UnsupportedExtension = 406,
    InvalidAttributeValue = 407,
    SessionContextNotFound = 503,
}

/// A request that is proven to be from a server with the secret.
#[derive(Debug, Clone)]
pub struct Request {
    pub kind: Kind,
    /// All attributes but the Message-Authenticator, the Event-Timestamp and the Proxy-State.
    pub attributes: Vec<Attribute>,
    /// The Event-Timestamp: when the server sent it first, in seconds since 1970.
    pub sent: Option<u32>,
    code: u8,
    identifier: u8,
    authenticator: [u8; 16],
    proxies: Vec<Attribute>,
}

impl Request {
    /// Reads `datagram`. `None`: it is no such request, or not from a server that has the
    /// secret, and it gets no answer (RFC 5176 §2.3, §3.4).
    ///
    /// The Message-Authenticator is required, although RFC 5176 leaves it to the server: the
    /// Request Authenticator is a plain MD5 checksum.
    pub fn decode(datagram: &[u8], secret: &Secret) -> Option<Self> {
        let code = *datagram.first()?;
        let kind = match code {
            DISCONNECT_REQUEST => Kind::Disconnect,
            COA_REQUEST => Kind::ChangeOfAuthorization,
            _ => return None,
        };
        let packet = whole(datagram)?;
        let mut request = Self {
            kind,
            attributes: Vec::new(),
            sent: None,
            code,
            identifier: packet[1],
            authenticator: packet[4..HEADER].try_into().ok()?,
            proxies: Vec::new(),
        };
        let mut received_mac = None;
        for (at, kind, value) in split(packet)? {
            let attribute = || Attribute {
                kind,
                value: value.to_vec(),
            };
            match kind {
                MESSAGE_AUTHENTICATOR if received_mac.is_some() => return None,
                MESSAGE_AUTHENTICATOR => {
                    received_mac = Some((at, <[u8; 16]>::try_from(value).ok()?));
                }
                EVENT_TIMESTAMP if request.sent.is_some() => return None,
                EVENT_TIMESTAMP => {
                    let seconds = <[u8; 4]>::try_from(value).ok()?;
                    request.sent = Some(u32::from_be_bytes(seconds));
                }
                PROXY_STATE => request.proxies.push(attribute()),
                _ => request.attributes.push(attribute()),
            }
        }
        // Each over a packet whose Request Authenticator is all zero (§2.3, §3.4).
        let expected = response_authenticator(packet, &[0; 16], secret);
        let received = Output::<Md5>::clone_from_slice(&request.authenticator);
        let proven = CtOutput::<Md5>::new(received) == CtOutput::new(expected);
        let (mac_at, received_mac) = received_mac?;
        let mut signed = packet.to_vec();
        signed[4..HEADER].fill(0);
        signed[mac_at..mac_at + 16].fill(0);
        let mac = message_authenticator(&signed, secret).verify_slice(&received_mac);
        (proven && mac.is_ok()).then_some(request)
    }

    /// The same for a packet that is sent again, and for no other one (§2.3).
    pub fn key(&self) -> (u8, [u8; 16]) {
        (self.identifier, self.authenticator)
    }

    /// The values of the attributes `kind`.
    pub fn values(&self, kind: u8) -> impl Iterator<Item = &[u8]> {
        let of_kind = self.attributes.iter().filter(move |a| a.kind == kind);
        of_kind.map(|a| a.value.as_slice())
    }

    /// The Disconnect-ACK or CoA-ACK.
    pub fn ack(&self, secret: &Secret) -> Vec<u8> {
        self.answer(1, None, secret)
    }

    /// The Disconnect-NAK or CoA-NAK.
    pub fn nak(&self, cause: ErrorCause, secret: &Secret) -> Vec<u8> {
        self.answer(2, Some(cause), secret)
    }

    /// Not longer than a request with an Event-Timestamp: the Error-Cause takes its place.
    fn answer(&self, step: u8, cause: Option<ErrorCause>, secret: &Secret) -> Vec<u8> {
        let mut packet = vec![self.code + step, self.identifier, 0, 0];
        packet.extend_from_slice(&self.authenticator);
        let fits = "a value that came in an attribute fits into one";
        push(&mut packet, MESSAGE_AUTHENTICATOR, &[0; 16]).expect(fits);
        if let Some(cause) = cause {
            push(&mut packet, ERROR_CAUSE, &(cause as u32).to_be_bytes()).expect(fits);
        }
        // §3.1: unchanged and in their order.
        for proxy in &self.proxies {
            push(&mut packet, proxy.kind, &proxy.value).expect(fits);
        }
        let length = (packet.len() as u16).to_be_bytes();
        packet[2..4].copy_from_slice(&length);
        let mac = message_authenticator(&packet, secret).finalize();
        packet[HEADER + 2..HEADER + 18].copy_from_slice(&mac.into_bytes());
        let proof = response_authenticator(&packet, &self.authenticator, secret);
        packet[4..HEADER].copy_from_slice(&proof);
        packet
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{tests::SECRET, MAX_PACKET};
    use hmac::Hmac;
    use md5::Digest;

    /// As a server makes it, with a Message-Authenticator for each one in `attributes` that is
    /// all zero. Not with the functions of this library.
    fn request(code: u8, attributes: &[(u8, &[u8])], secret: &[u8]) -> Vec<u8> {
        let mut packet = vec![code, 9, 0, 0];
        packet.extend([0; 16]);
        let mut mac_at = None;
        for (kind, value) in attributes {
            packet.extend([*kind, value.len() as u8 + 2]);
            if *kind == 80 && *value == [0; 16] {
                mac_at = Some(packet.len());
            }
            packet.extend(*value);
        }
        let length = (packet.len() as u16).to_be_bytes();
        packet[2..4].copy_from_slice(&length);
        if let Some(at) = mac_at {
            let mut mac = <Hmac<Md5> as Mac>::new_from_slice(secret).unwrap();
            mac.update(&packet);
            packet[at..at + 16].copy_from_slice(&mac.finalize().into_bytes());
        }
        let proof = Md5::digest([&packet, secret].concat());
        packet[4..20].copy_from_slice(&proof);
        packet
    }

    const MAC: (u8, &[u8]) = (80, &[0; 16]);
    const TIME: (u8, &[u8]) = (55, &[0, 0, 1, 2]);

    fn decode(packet: &[u8]) -> Option<Request> {
        Request::decode(packet, &Secret::of(SECRET))
    }

    #[test]
    fn a_request_is_read_3682() {
        let attributes = [(44, &b"id"[..]), MAC, (33, b"p1"), TIME, (33, b"p2")];
        let mut packet = request(40, &attributes, SECRET);
        // What is after its length is padding.
        packet.extend([1, 2, 3]);
        let read = decode(&packet).unwrap();
        assert_eq!((read.kind, read.sent), (Kind::Disconnect, Some(258)));
        assert_eq!(read.values(44).collect::<Vec<_>>(), [b"id"]);
        assert_eq!(read.attributes.len(), 1);
        assert_eq!(read.key(), (9, packet[4..20].try_into().unwrap()));
        let change = decode(&request(43, &[MAC], SECRET)).unwrap();
        assert_eq!(
            (change.kind, change.sent),
            (Kind::ChangeOfAuthorization, None)
        );
        let shown = format!("{read:?}");
        assert!(!shown.contains("105, 100"), "no value is shown: {shown}");
    }

    #[test]
    fn what_is_not_proven_is_no_request_3682() {
        let good = request(40, &[(44, b"id"), MAC, TIME], SECRET);
        assert!(decode(&good).is_some());
        // Each octet counts, the length and the authenticators too.
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 1;
            assert!(decode(&bad).is_none(), "octet {at}");
        }
        for length in 0..good.len() {
            assert!(decode(&good[..length]).is_none(), "{length} octets");
        }
        let id = (44, &b"id"[..]);
        let wrong_mac = (80, &[7; 16][..]);
        for (why, packet) in [
            ("another secret", request(40, &[id, MAC], b"other")),
            ("no Message-Authenticator", request(40, &[id], SECRET)),
            ("a wrong one", request(40, &[id, wrong_mac], SECRET)),
            ("two", request(40, &[wrong_mac, MAC], SECRET)),
            ("a short one", request(40, &[(80, &[0; 15])], SECRET)),
            ("two times", request(40, &[MAC, TIME, TIME], SECRET)),
            ("a short time", request(40, &[MAC, (55, &[1])], SECRET)),
            ("an Access-Request", request(1, &[id, MAC], SECRET)),
            ("an ACK", request(41, &[id, MAC], SECRET)),
        ] {
            assert!(decode(&packet).is_none(), "{why}");
        }
        // No packet is so short, or so long.
        for length in [0u16, 19, 4097] {
            let mut packet = vec![40; 5000];
            packet[2..4].copy_from_slice(&length.to_be_bytes());
            assert!(decode(&packet).is_none(), "{length}");
        }
        let long = [(33, &[7; 253][..]); 16];
        let long = request(40, &[&[MAC][..], &long].concat(), SECRET);
        assert_eq!(long.len(), 4118);
        assert!(decode(&long).is_none());
    }

    #[test]
    fn the_answers_are_proven_and_keep_the_proxies_3682() {
        let attributes = [(33, &b"p1"[..]), (44, b"id"), MAC, (33, b"p2")];
        for (code, ack, nak) in [(40, 41, 42), (43, 44, 45)] {
            let asked = request(code, &attributes, SECRET);
            let read = decode(&asked).unwrap();
            let secret = Secret::of(SECRET);
            let proxies = [&[33, 4][..], b"p1", &[33, 4], b"p2"].concat();
            let cause = [101, 6, 0, 0, 1, 247];
            for (answer, code, rest) in [
                (read.ack(&secret), ack, proxies.clone()),
                (
                    read.nak(ErrorCause::SessionContextNotFound, &secret),
                    nak,
                    [&cause[..], &proxies].concat(),
                ),
            ] {
                assert_eq!(answer[..2], [code, 9]);
                assert_eq!(answer[2..4], (answer.len() as u16).to_be_bytes());
                assert_eq!(answer[20..22], [80, 18]);
                assert_eq!(answer[38..], rest);
                let mut of_request = answer.clone();
                of_request[4..20].copy_from_slice(&asked[4..20]);
                let proof = Md5::digest([&of_request, SECRET].concat());
                assert_eq!(answer[4..20], proof[..]);
                of_request[22..38].fill(0);
                let mut mac = <Hmac<Md5> as Mac>::new_from_slice(SECRET).unwrap();
                mac.update(&of_request);
                assert_eq!(answer[22..38], mac.finalize().into_bytes()[..]);
            }
        }
    }

    #[test]
    fn the_longest_request_has_an_answer_3682() {
        let state = [7; 253];
        let mut attributes = vec![(33, &state[..]); 15];
        attributes.extend([MAC, TIME, (33, &state[..225])]);
        let packet = request(40, &attributes, SECRET);
        assert_eq!(packet.len(), MAX_PACKET);
        let nak = decode(&packet).unwrap();
        let nak = nak.nak(ErrorCause::MissingAttribute, &Secret::of(SECRET));
        assert_eq!(nak.len(), MAX_PACKET);
    }
}
