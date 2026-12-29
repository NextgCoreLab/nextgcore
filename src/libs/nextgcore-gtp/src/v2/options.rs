//! The protocol configuration options that a UE and the PGW exchange.

use bytes::Bytes;

use super::ie::{Gtp2BearerContextIe, Gtp2Ie, Gtp2IeType};
use super::message::Gtp2Message;

/// The PCO (TS 29.274 §8.13) or the extended PCO (§8.128) of a message: never both. The nodes
/// between the UE and the PGW pass the contents on as they are (TS 24.008 §10.5.6.3).
///
/// They can hold the UE's PAP or CHAP data, so `Debug` gives only their size.
#[derive(Clone, PartialEq, Eq)]
pub struct ProtocolOptions {
    extended: bool,
    contents: Bytes,
}

impl std::fmt::Debug for ProtocolOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = if self.extended { "ePCO" } else { "PCO" };
        write!(f, "{name} of {} octets", self.contents.len())
    }
}

impl ProtocolOptions {
    /// `None` for empty contents, which no message carries.
    pub fn new(extended: bool, contents: &[u8]) -> Option<Self> {
        (!contents.is_empty()).then(|| Self {
            extended,
            contents: Bytes::copy_from_slice(contents),
        })
    }

    /// The options of a message. With both IEs, which is an error of the sender, the extended
    /// ones.
    pub fn of(msg: &Gtp2Message) -> Option<Self> {
        Self::read(|ie_type| msg.get_ie(ie_type, 0))
    }

    /// Those of a Bearer Context, which go before those of its message (TS 29.274 Tables 7.2.3-2
    /// and 7.2.15-2).
    pub fn of_bearer(bearer: &Gtp2BearerContextIe) -> Option<Self> {
        Self::read(|ie_type| bearer.get_ie(ie_type, 0))
    }

    fn read<'a>(ie_of: impl Fn(u8) -> Option<&'a Gtp2Ie>) -> Option<Self> {
        let read =
            |ie_type: Gtp2IeType, extended| Self::new(extended, &ie_of(ie_type as u8)?.value);
        read(Gtp2IeType::Epco, true).or_else(|| read(Gtp2IeType::Pco, false))
    }

    /// Whether they are the extended ones.
    pub fn extended(&self) -> bool {
        self.extended
    }

    /// From the octet of the configuration protocol on.
    pub fn contents(&self) -> &[u8] {
        &self.contents
    }

    /// The IE, with instance 0.
    pub fn to_ie(&self) -> Gtp2Ie {
        let ie_type = match self.extended {
            true => Gtp2IeType::Epco,
            false => Gtp2IeType::Pco,
        };
        Gtp2Ie::new(ie_type as u8, 0, self.contents.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::{Gtp2Header, Gtp2IndicationIe, Gtp2MessageType};

    fn message(ies: &[(u8, &[u8])]) -> Gtp2Message {
        let header = Gtp2Header::new(Gtp2MessageType::CreateSessionRequest as u8, 7, 1);
        let mut msg = Gtp2Message::new(header);
        for (ie_type, value) in ies {
            msg.add_ie(Gtp2Ie::from_slice(*ie_type, 0, value));
        }
        msg
    }

    #[test]
    fn a_message_has_one_kind_of_options_3775() {
        let of = |ies: &[(u8, &[u8])]| ProtocolOptions::of(&message(ies));
        let (pco, epco) = ([0x80, 0, 0x0d, 0], [0x80, 0, 0x03, 0]);
        assert_eq!(of(&[(78, &pco)]), ProtocolOptions::new(false, &pco));
        assert_eq!(of(&[(197, &epco)]), ProtocolOptions::new(true, &epco));
        let both = of(&[(78, &pco), (197, &epco)]).unwrap();
        assert!(both.extended() && both.contents() == epco);
        assert_eq!(of(&[(78, &[]), (197, &[])]), None);
        assert_eq!(of(&[]), None);
        assert_eq!((both.to_ie().ie_type, both.to_ie().instance), (197, 0));
        assert_eq!(of(&[(78, &pco)]).unwrap().to_ie().ie_type, 78);
    }

    /// More than the 253 octets of a PCO, with the two-octet length of the IE.
    #[test]
    fn large_extended_options_survive_the_wire_3775() {
        let contents: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        let sent = message(&[(197, &contents)]).encode();
        let got = Gtp2Message::decode(&mut Bytes::copy_from_slice(&sent)).unwrap();
        assert_eq!(ProtocolOptions::of(&got).unwrap().contents(), contents);
    }

    #[test]
    fn the_contents_are_not_in_the_debug_text_3775() {
        // PAP (C023H) with a password.
        let contents = b"\x80\xc0\x23\x0dpass-of-user!";
        let text = format!("{:?}", ProtocolOptions::new(false, contents));
        assert_eq!(text, "Some(PCO of 17 octets)");
    }

    /// TS 29.274 Figure 8.12-1: EPCOSI is bit 7 of octet 10, the sixth of the value.
    #[test]
    fn the_support_of_extended_options_is_in_octet_10_3775() {
        let flags = Gtp2IndicationIe {
            crsi: true,
            epcosi: true,
            ..Default::default()
        };
        let ie = flags.to_ie(0);
        assert_eq!(ie.value.as_ref(), [0, 0x10, 0, 0, 0, 0x40]);
        assert_eq!(Gtp2IndicationIe::decode(&ie.value).unwrap(), flags);
        let mut encoded = bytes::BytesMut::new();
        flags.encode(&mut encoded, 0);
        assert_eq!(encoded.as_ref(), [77, 0, 6, 0, 0, 0x10, 0, 0, 0, 0x40]);
        // Without it the IE is as short as before.
        assert_eq!(Gtp2IndicationIe::new().to_ie(0).value.len(), 3);
        let short = Gtp2IndicationIe::decode(&Bytes::from_static(&[0, 0, 0]));
        assert!(!short.unwrap().epcosi);
    }
}
