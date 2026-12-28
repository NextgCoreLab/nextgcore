//! RADIUS packets (RFC 2865 §3, §5) with an EAP packet in them (RFC 3579 §3).

use crate::Secret;
use hmac::digest::{CtOutput, Output};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use std::fmt;

const ACCESS_REQUEST: u8 = 1;
const ACCESS_ACCEPT: u8 = 2;
const ACCESS_REJECT: u8 = 3;
const ACCESS_CHALLENGE: u8 = 11;

const USER_NAME: u8 = 1;
const STATE: u8 = 24;
const SESSION_TIMEOUT: u8 = 27;
pub const CALLED_STATION_ID: u8 = 30;
pub const CALLING_STATION_ID: u8 = 31;
pub const NAS_IDENTIFIER: u8 = 32;
pub const ACCT_SESSION_ID: u8 = 44;
const EAP_MESSAGE: u8 = 79;
pub(crate) const MESSAGE_AUTHENTICATOR: u8 = 80;

pub(crate) const HEADER: usize = 20;
/// RFC 2865 §3: the longest packet.
pub const MAX_PACKET: usize = 4096;
/// The longest value of an attribute.
pub(crate) const MAX_VALUE: usize = 253;

/// An attribute: its type and its value, of 1 to 253 octets.
#[derive(Clone, PartialEq, Eq)]
pub struct Attribute {
    pub kind: u8,
    pub value: Vec<u8>,
}

/// A value can be the identity of a subscriber.
impl fmt::Debug for Attribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Attribute({}, {} octets)", self.kind, self.value.len())
    }
}

/// What goes into an Access-Request.
pub(crate) struct AccessRequest<'a> {
    pub user_name: &'a [u8],
    pub attributes: &'a [Attribute],
    /// The State of the Access-Challenge that this request answers.
    pub state: Option<&'a [u8]>,
    pub eap: &'a [u8],
}

impl AccessRequest<'_> {
    /// The packet, or `None` when something in it is empty or too long.
    pub fn encode(
        &self,
        identifier: u8,
        authenticator: &[u8; 16],
        secret: &Secret,
    ) -> Option<Vec<u8>> {
        let mut packet = vec![ACCESS_REQUEST, identifier, 0, 0];
        packet.extend_from_slice(authenticator);
        // In each request and at the first place, against forged answers made with an MD5
        // collision (CVE-2024-3596).
        push(&mut packet, MESSAGE_AUTHENTICATOR, &[0; 16])?;
        push(&mut packet, USER_NAME, self.user_name)?;
        for attribute in self.attributes {
            push(&mut packet, attribute.kind, &attribute.value)?;
        }
        if let Some(state) = self.state {
            push(&mut packet, STATE, state)?;
        }
        if self.eap.is_empty() {
            return None;
        }
        for part in self.eap.chunks(MAX_VALUE) {
            push(&mut packet, EAP_MESSAGE, part)?;
        }
        if packet.len() > MAX_PACKET {
            return None;
        }
        let length = (packet.len() as u16).to_be_bytes();
        packet[2..4].copy_from_slice(&length);
        let mac = message_authenticator(&packet, secret)
            .finalize()
            .into_bytes();
        packet[HEADER + 2..HEADER + 18].copy_from_slice(&mac);
        Some(packet)
    }
}

pub(crate) fn push(packet: &mut Vec<u8>, kind: u8, value: &[u8]) -> Option<()> {
    if value.is_empty() || value.len() > MAX_VALUE {
        return None;
    }
    packet.extend_from_slice(&[kind, value.len() as u8 + 2]);
    packet.extend_from_slice(value);
    Some(())
}

/// The packet at the start of `datagram`. What is after its length is padding. `None`: it is
/// shorter than its length says, or the length cannot be one.
pub(crate) fn whole(datagram: &[u8]) -> Option<&[u8]> {
    let &[high, low] = datagram.get(2..4)? else {
        return None;
    };
    let length = usize::from(u16::from_be_bytes([high, low]));
    let possible = (HEADER..=MAX_PACKET).contains(&length);
    datagram.get(..length).filter(|_| possible)
}

/// The attributes of `packet`: where the value begins, the type, and the value. `None` when one
/// does not end within the packet.
pub(crate) fn split(packet: &[u8]) -> Option<Vec<(usize, u8, &[u8])>> {
    let mut attributes = Vec::new();
    let mut at = HEADER;
    while at < packet.len() {
        let size = usize::from(*packet.get(at + 1)?);
        // A size below 2 gives no range, and so no value.
        attributes.push((at + 2, packet[at], packet.get(at + 2..at + size)?));
        at += size;
    }
    Some(attributes)
}

/// RFC 3579 §3.2, over a packet whose Message-Authenticator is all zero.
pub(crate) fn message_authenticator(packet: &[u8], secret: &Secret) -> Hmac<Md5> {
    let mut mac =
        <Hmac<Md5> as Mac>::new_from_slice(secret.octets()).expect("HMAC takes any key length");
    mac.update(packet);
    mac
}

/// RFC 2865 §3: of an answer, with the authenticator of its request.
pub(crate) fn response_authenticator(
    packet: &[u8],
    request: &[u8; 16],
    secret: &Secret,
) -> Output<Md5> {
    let mut md5 = Md5::new();
    md5.update(&packet[..4]);
    md5.update(request);
    md5.update(&packet[HEADER..]);
    md5.update(secret.octets());
    md5.finalize()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Code {
    Accept,
    Reject,
    Challenge,
}

/// An answer of the server that is proven to be one.
pub(crate) struct Response {
    pub code: Code,
    /// The EAP-Message attributes, put together.
    pub eap: Vec<u8>,
    pub state: Option<Vec<u8>>,
    pub session_timeout: Option<u32>,
    /// All attributes but the EAP-Message and the Message-Authenticator.
    pub attributes: Vec<Attribute>,
}

impl Response {
    /// Reads `datagram` as the answer to the request with this identifier and authenticator.
    /// `None`: it is not one, or not from a server that has the secret, and it has to be
    /// treated as if it had not come (RFC 2865 §3, RFC 3579 §3.1, §3.2).
    pub fn decode(
        datagram: &[u8],
        identifier: u8,
        request_authenticator: &[u8; 16],
        secret: &Secret,
    ) -> Option<Self> {
        let packet = whole(datagram)?;
        let code = match packet[0] {
            ACCESS_ACCEPT => Code::Accept,
            ACCESS_REJECT => Code::Reject,
            ACCESS_CHALLENGE => Code::Challenge,
            _ => return None,
        };
        if packet[1] != identifier {
            return None;
        }

        let mut response = Self {
            code,
            eap: Vec::new(),
            state: None,
            session_timeout: None,
            attributes: Vec::new(),
        };
        let mut received_mac = None;
        for (at, kind, value) in split(packet)? {
            match kind {
                MESSAGE_AUTHENTICATOR if received_mac.is_some() => return None,
                MESSAGE_AUTHENTICATOR => {
                    received_mac = Some((at, <[u8; 16]>::try_from(value).ok()?))
                }
                EAP_MESSAGE => response.eap.extend_from_slice(value),
                _ => {
                    match kind {
                        STATE => response.state = Some(value.to_vec()),
                        SESSION_TIMEOUT => {
                            let seconds = <[u8; 4]>::try_from(value).ok()?;
                            response.session_timeout = Some(u32::from_be_bytes(seconds));
                        }
                        _ => {}
                    }
                    response.attributes.push(Attribute {
                        kind,
                        value: value.to_vec(),
                    });
                }
            }
        }

        let (mac_at, received_mac) = received_mac?;
        let mut signed = packet.to_vec();
        signed[4..HEADER].copy_from_slice(request_authenticator);
        signed[mac_at..mac_at + 16].fill(0);
        message_authenticator(&signed, secret)
            .verify_slice(&received_mac)
            .ok()?;
        let expected = response_authenticator(packet, request_authenticator, secret);
        let received = Output::<Md5>::clone_from_slice(&packet[4..HEADER]);
        // Both comparisons take the same time wherever the first difference is.
        (CtOutput::<Md5>::new(received) == CtOutput::new(expected)).then_some(response)
    }
}

/// The code and the identifier of an EAP packet whose length is right (RFC 3748 §4).
pub(crate) fn eap_header(eap: &[u8]) -> Option<(u8, u8)> {
    let &[code, identifier, high, low, ..] = eap else {
        return None;
    };
    (usize::from(u16::from_be_bytes([high, low])) == eap.len()).then_some((code, identifier))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const SECRET: &[u8] = b"xyzzy5461";

    /// An answer as a server with `secret` makes it, with `attributes` after its
    /// Message-Authenticator.
    pub fn answer(code: u8, request: &[u8], attributes: &[(u8, &[u8])], secret: &[u8]) -> Vec<u8> {
        let mut all = vec![(MESSAGE_AUTHENTICATOR, &[0u8; 16][..])];
        all.extend_from_slice(attributes);
        signed_answer(code, request, &all, secret)
    }

    /// With the right Message-Authenticator in the place of one that is all zero.
    fn signed_answer(
        code: u8,
        request: &[u8],
        attributes: &[(u8, &[u8])],
        secret: &[u8],
    ) -> Vec<u8> {
        let secret = Secret::of(secret);
        let authenticator = <[u8; 16]>::try_from(&request[4..20]).unwrap();
        let mut packet = vec![code, request[1], 0, 0];
        packet.extend_from_slice(&authenticator);
        let mut mac_at = None;
        for (kind, value) in attributes {
            if *kind == MESSAGE_AUTHENTICATOR && *value == [0; 16] {
                mac_at = Some(packet.len() + 2);
            }
            packet.extend_from_slice(&[*kind, value.len() as u8 + 2]);
            packet.extend_from_slice(value);
        }
        let length = (packet.len() as u16).to_be_bytes();
        packet[2..4].copy_from_slice(&length);
        sign(&mut packet, mac_at, &authenticator, &secret);
        packet
    }

    fn sign(packet: &mut [u8], mac_at: Option<usize>, request: &[u8; 16], secret: &Secret) {
        packet[4..20].copy_from_slice(request);
        if let Some(at) = mac_at {
            packet[at..at + 16].fill(0);
            let mac = message_authenticator(packet, secret)
                .finalize()
                .into_bytes();
            packet[at..at + 16].copy_from_slice(&mac);
        }
        let proof = response_authenticator(packet, request, secret);
        packet[4..20].copy_from_slice(&proof);
    }

    fn request() -> Vec<u8> {
        AccessRequest {
            user_name: b"nemo",
            attributes: &[Attribute {
                kind: NAS_IDENTIFIER,
                value: b"smf".to_vec(),
            }],
            state: Some(&[7, 7]),
            eap: &[2, 1, 0, 9, 1, b'n', b'e', b'm', b'o'],
        }
        .encode(42, &AUTHENTICATOR, &Secret::of(SECRET))
        .unwrap()
    }

    const AUTHENTICATOR: [u8; 16] = [
        0x0f, 0x40, 0x3f, 0x94, 0x73, 0x97, 0x80, 0x57, 0xbd, 0x83, 0xd5, 0xcb, 0x98, 0xf4, 0x22,
        0x7a,
    ];

    fn decode(datagram: &[u8]) -> Option<Response> {
        Response::decode(datagram, 42, &AUTHENTICATOR, &Secret::of(SECRET))
    }

    /// The Message-Authenticator is from Python's `hmac` and `hashlib`.
    #[test]
    fn a_request_on_the_wire() {
        let mut expected = vec![1, 42, 0, 64];
        expected.extend_from_slice(&AUTHENTICATOR);
        expected.extend_from_slice(&[80, 18]);
        expected.extend_from_slice(&PYTHON_MAC);
        expected.extend_from_slice(&[1, 6, b'n', b'e', b'm', b'o', 32, 5, b's', b'm', b'f']);
        expected.extend_from_slice(&[24, 4, 7, 7]);
        expected.extend_from_slice(&[79, 11, 2, 1, 0, 9, 1, b'n', b'e', b'm', b'o']);
        assert_eq!(request(), expected);
    }

    const PYTHON_MAC: [u8; 16] = [
        0xde, 0x1e, 0x27, 0x98, 0x32, 0x68, 0x74, 0x3d, 0x8e, 0xf4, 0x90, 0xa4, 0x5a, 0x89, 0xf6,
        0xc7,
    ];

    /// The Access-Accept of RFC 2865 §7.1.
    #[test]
    fn the_response_authenticator_of_the_rfc() {
        let packet = [
            0x02, 0x00, 0x00, 0x26, 0x86, 0xfe, 0x22, 0x0e, 0x76, 0x24, 0xba, 0x2a, 0x10, 0x05,
            0xf6, 0xbf, 0x9b, 0x55, 0xe0, 0xb2, 0x06, 0x06, 0x00, 0x00, 0x00, 0x01, 0x0f, 0x06,
            0x00, 0x00, 0x00, 0x00, 0x0e, 0x06, 0xc0, 0xa8, 0x01, 0x03,
        ];
        let proof = response_authenticator(&packet, &AUTHENTICATOR, &Secret::of(SECRET));
        assert_eq!(proof[..], packet[4..20]);
        // It has no Message-Authenticator: not good enough here.
        let decoded = Response::decode(&packet, 0, &AUTHENTICATOR, &Secret::of(SECRET));
        assert!(decoded.is_none());
    }

    #[test]
    fn a_long_eap_packet_is_split_and_put_together() {
        let eap: Vec<u8> = (0..600u16).map(|n| n as u8).collect();
        let encode = |eap: &[u8]| {
            let request = AccessRequest {
                user_name: b"nemo",
                attributes: &[],
                state: None,
                eap,
            };
            request.encode(42, &AUTHENTICATOR, &Secret::of(SECRET))
        };
        let packet = encode(&eap).unwrap();
        assert_eq!(packet.len(), 20 + 18 + 6 + 600 + 3 * 2);
        assert_eq!(&packet[44..46], &[79, 255]);
        assert_eq!(&packet[44 + 2 * 255..][..2], &[79, 96]);
        let parts: Vec<_> = eap.chunks(253).map(|part| (79, part)).collect();
        let answer = answer(11, &packet, &parts, SECRET);
        assert_eq!(decode(&answer).unwrap().eap, eap);

        assert!(encode(&[]).is_none());
        assert!(encode(&[1; 4020]).is_some());
        assert_eq!(encode(&[1; 4020]).unwrap().len(), MAX_PACKET);
        assert!(encode(&[1; 4021]).is_none());
    }

    #[test]
    fn a_value_that_does_not_fit_is_refused() {
        let secret = Secret::of(SECRET);
        for (name, ok) in [(0, false), (1, true), (253, true), (254, false)] {
            let request = AccessRequest {
                user_name: &vec![b'a'; name],
                attributes: &[],
                state: None,
                eap: &[2, 1, 0, 4],
            };
            let encoded = request.encode(1, &AUTHENTICATOR, &secret);
            assert_eq!(encoded.is_some(), ok, "{name}");
        }
    }

    #[test]
    fn an_answer_is_read() {
        let attributes: [(u8, &[u8]); 4] = [
            (24, &[1, 2, 3]),
            (27, &[0, 0, 0, 30]),
            (79, &[1, 9, 0, 4]),
            (25, b"class"),
        ];
        for (code, expected) in [(2, Code::Accept), (3, Code::Reject), (11, Code::Challenge)] {
            let mut datagram = answer(code, &request(), &attributes, SECRET);
            datagram.extend_from_slice(&[0, 0, 0]); // padding
            let read = decode(&datagram).unwrap();
            assert_eq!(read.code, expected);
            assert_eq!(read.eap, [1, 9, 0, 4]);
            assert_eq!(read.state.as_deref(), Some(&[1, 2, 3][..]));
            assert_eq!(read.session_timeout, Some(30));
            let kinds: Vec<u8> = read.attributes.iter().map(|a| a.kind).collect();
            assert_eq!(kinds, [24, 27, 25]);
        }
    }

    #[test]
    fn an_answer_that_is_not_proven_is_dropped() {
        let eap: (u8, &[u8]) = (79, &[3, 9, 0, 4]);
        let good = answer(2, &request(), &[eap], SECRET);
        assert!(decode(&good).is_some());
        // Every octet of it is protected, the code included.
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 1;
            assert!(decode(&bad).is_none(), "octet {at}");
        }
        assert!(decode(&answer(2, &request(), &[eap], b"other")).is_none());
        // Right for another request.
        let mut other = request();
        other[4] ^= 1;
        assert!(decode(&answer(2, &other, &[eap], SECRET)).is_none());
        let mut other = request();
        other[1] = 43;
        assert!(decode(&answer(2, &other, &[eap], SECRET)).is_none());
        // Without a Message-Authenticator, and with a second one.
        let zero: (u8, &[u8]) = (80, &[0; 16]);
        assert!(decode(&signed_answer(2, &request(), &[zero, eap], SECRET)).is_some());
        assert!(decode(&signed_answer(2, &request(), &[eap], SECRET)).is_none());
        let wrong: (u8, &[u8]) = (80, &[1; 16]);
        assert!(decode(&signed_answer(2, &request(), &[wrong, eap, zero], SECRET)).is_none());
        // The MAC alone is wrong: an MD5 sum can be forged, so the other proof is not enough.
        assert!(decode(&signed_answer(2, &request(), &[wrong, eap], SECRET)).is_none());
        // The Response Authenticator alone is wrong: the MAC does not cover it.
        let mut bad = good;
        bad[4] ^= 1;
        assert!(decode(&bad).is_none());
    }

    #[test]
    fn a_malformed_answer_is_dropped() {
        let good = answer(2, &request(), &[(79, &[3, 9, 0, 4])], SECRET);
        for length in 0..good.len() {
            assert!(decode(&good[..length]).is_none(), "{length}");
        }
        for (at, value) in [
            (39, 0),
            (39, 1),
            (39, 7),
            (39, 255),
            (21, 17),
            (2, 0xFF),
            (3, 19),
        ] {
            let mut bad = good.clone();
            bad[at] = value;
            assert!(decode(&bad).is_none(), "octet {at} = {value}");
        }
        assert!(decode(&answer(5, &request(), &[], SECRET)).is_none());
        assert!(decode(&[]).is_none());
        assert!(decode(&answer(2, &request(), &[(27, &[1])], SECRET)).is_none());
    }

    /// Wrong lengths under right proofs, so that the lengths alone are the reason.
    #[test]
    fn a_wrong_length_is_dropped_whoever_signed_it() {
        let secret = Secret::of(SECRET);
        let good = answer(2, &request(), &[(79, &[3, 9, 0, 4])], SECRET);
        let signed = |mut packet: Vec<u8>| {
            sign(&mut packet, Some(22), &AUTHENTICATOR, &secret);
            packet
        };
        // The EAP-Message starts at octet 38: its length is octet 39.
        for (length, ok) in [(6, true), (0, false), (1, false), (7, false), (255, false)] {
            let mut packet = good.clone();
            packet[39] = length;
            assert_eq!(decode(&signed(packet)).is_some(), ok, "attribute {length}");
        }
        // A type without a length at the end.
        let mut packet = good.clone();
        packet.push(79);
        packet[3] += 1;
        assert!(decode(&signed(packet)).is_none());
        for length in [0, 19] {
            let mut packet = good.clone();
            packet[2..4].copy_from_slice(&u16::to_be_bytes(length));
            assert!(decode(&signed(packet)).is_none(), "packet {length}");
        }
        // 4096 octets and 4097.
        for (last, ok) in [(231, true), (232, false)] {
            let full = [0; 253];
            let mut all: Vec<(u8, &[u8])> = vec![(79, &full); 15];
            all.push((79, &full[..last]));
            let packet = answer(2, &request(), &all, SECRET);
            assert_eq!(packet.len(), 3865 + last);
            assert_eq!(decode(&packet).is_some(), ok, "packet {}", packet.len());
        }
    }

    /// The attributes are read before the proof is checked, so they can be anything.
    #[test]
    fn noise_is_dropped() {
        for length in 20..300u16 {
            for _ in 0..20 {
                let mut datagram: Vec<u8> = (0..length).map(|_| rand::random()).collect();
                datagram[..2].copy_from_slice(&[2, 42]);
                datagram[2..4].copy_from_slice(&length.to_be_bytes());
                assert!(decode(&datagram).is_none());
            }
        }
    }

    #[test]
    fn the_eap_header_is_checked() {
        assert_eq!(eap_header(&[1, 7, 0, 5, 1]), Some((1, 7)));
        for bad in [&[][..], &[1, 7, 0], &[1, 7, 0, 5], &[1, 7, 0, 4, 1]] {
            assert_eq!(eap_header(bad), None);
        }
    }

    #[test]
    fn debug_does_not_show_a_value() {
        let attribute = Attribute {
            kind: CALLING_STATION_ID,
            value: b"12345".to_vec(),
        };
        assert_eq!(format!("{attribute:?}"), "Attribute(31, 5 octets)");
    }
}
