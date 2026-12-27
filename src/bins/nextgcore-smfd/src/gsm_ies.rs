//! The optional IEs of a 5GSM message that a UE sent (TS 24.501 §8.3, TS 24.007 §11.2.4).
//!
//! Each IE is read by its own format, and one that this SMF does not know by the format its
//! IEI stands for, so an IE is found whatever is before it (#2671).

/// The optional IEs of a PDU SESSION ESTABLISHMENT REQUEST (Table 8.3.1.1.1).
pub(crate) fn establishment_request(message: &[u8]) -> Ies<'_> {
    // After the Integrity protection maximum data rate.
    Ies::new(message.get(6..), &[(0x55, 2)])
}

/// Those of a PDU SESSION MODIFICATION REQUEST (Table 8.3.7.1.1). A PDU SESSION MODIFICATION
/// COMMAND has the same IEIs for its 5GSM cause, QoS rules and QoS flow descriptions.
pub(crate) fn modification(message: &[u8]) -> Ies<'_> {
    Ies::new(message.get(4..), &[(0x59, 1), (0x55, 2), (0x13, 2)])
}

/// Goes through the IEs: the IEI and the value. `None` for the value of an IE that does not end
/// within the message, which is the last one.
///
/// The IEI of a type 1 IE is given with the low half 0, as in `0x90`, and its value is the
/// whole octet.
#[derive(Debug, Clone)]
pub(crate) struct Ies<'a> {
    rest: &'a [u8],
    /// The IEs of the message with an IEI and a value but no length, with the length of the
    /// value.
    without_length: &'static [(u8, usize)],
}

impl<'a> Ies<'a> {
    fn new(ies: Option<&'a [u8]>, without_length: &'static [(u8, usize)]) -> Self {
        Self {
            rest: ies.unwrap_or_default(),
            without_length,
        }
    }

    /// The value of the IE `iei`. A repeated one is ignored (TS 24.501 §7.6.3). `Err` when it
    /// does not end within the message.
    pub(crate) fn value_of(mut self, iei: u8) -> Result<Option<&'a [u8]>, ()> {
        match self.find(|(at, _)| *at == iei) {
            Some((_, value)) => value.map(Some).ok_or(()),
            None => Ok(None),
        }
    }

    /// The low half of the type 1 IE `iei`.
    pub(crate) fn half_octet(self, iei: u8) -> Option<u8> {
        Some(self.value_of(iei).ok()??.first()? & 0x0F)
    }
}

impl<'a> Iterator for Ies<'a> {
    type Item = (u8, Option<&'a [u8]>);

    fn next(&mut self) -> Option<Self::Item> {
        let (&iei, after) = self.rest.split_first()?;
        if iei >= 0x80 {
            let (octet, rest) = self.rest.split_at(1);
            self.rest = rest;
            return Some((iei & 0xF0, Some(octet)));
        }
        let fixed = self.without_length.iter().find(|(tv, _)| *tv == iei);
        let (head, len) = match (fixed, iei, after) {
            (Some((_, len)), ..) => (0, *len),
            (None, 0x70..=0x7F, [high, low, ..]) => {
                (2, usize::from(u16::from_be_bytes([*high, *low])))
            }
            (None, 0x00..=0x6F, [len, ..]) => (1, usize::from(*len)),
            _ => (after.len() + 1, 0),
        };
        let value = after.get(head..).and_then(|v| v.split_at_checked(len));
        self.rest = value.map(|(_, rest)| rest).unwrap_or_default();
        Some((iei, value.map(|(value, _)| value)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{modification_integrity_rate, parse_establishment_request};

    /// Octets that look like a PDU session type, an SSC mode and an always-on request.
    const LOOKALIKE: [u8; 5] = [0x95, 0xA3, 0xB1, 0x95, 0xA3];

    fn establishment(ies: &[u8]) -> (Option<u8>, Option<u8>, Option<bool>) {
        let message = [&[0x2E, 5, 2, 0xC1, 0xFF, 0xFF][..], ies].concat();
        let read = parse_establishment_request(&message).expect("a request");
        (
            read.requested_pdu_session_type,
            read.requested_ssc_mode,
            read.always_on_requested,
        )
    }

    fn with_length(iei: u8, long: bool) -> Vec<u8> {
        let len: &[u8] = if long { &[0, 5] } else { &[5] };
        [&[iei][..], len, &LOOKALIKE].concat()
    }

    /// #2671: each IE of Table 8.3.1.1.1 with content that looks like other IEs, before the
    /// ones that are read, and unknown ones.
    #[test]
    fn no_ie_loses_the_place_of_the_next_2671() {
        let mut others: Vec<Vec<u8>> = vec![vec![0x55, 0x95, 0xA3], vec![0xC1], vec![0xF9]];
        let short = [0x28, 0x39, 0x66, 0x6E, 0x6F, 0x1F, 0x29, 0x34, 0x35];
        others.extend(short.map(|iei| with_length(iei, false)));
        others.extend([0x7B, 0x74, 0x72, 0x70].map(|iei| with_length(iei, true)));
        // Not of this message.
        others.extend([0x13, 0x59, 0x6A].map(|iei| with_length(iei, false)));
        others.push(with_length(0x7D, true));
        for other in &others {
            let first = [other, &[0x91, 0xA1, 0xB1][..]].concat();
            let expected = (Some(1), Some(1), Some(true));
            assert_eq!(establishment(&first), expected, "{other:02x?}");
            let last = [&[0x91, 0xA1][..], other].concat();
            let expected = (Some(1), Some(1), None);
            assert_eq!(establishment(&last), expected, "{other:02x?}");
        }
        let all = [others.concat(), vec![0x92, 0xA1]].concat();
        assert_eq!(establishment(&all), (Some(2), Some(1), None));
    }

    /// TS 24.501 §7.6.3: the first one counts.
    #[test]
    fn a_repeated_ie_is_ignored_2671() {
        let twice = [0x91, 0xA1, 0xB1, 0x95, 0xA3, 0xB0];
        assert_eq!(establishment(&twice), (Some(1), Some(1), Some(true)));
    }

    /// What was read before an IE that is cut off stays.
    #[test]
    fn an_ie_that_does_not_end_is_the_last_2671() {
        for cut in [
            &[0x28][..],
            &[0x28, 6, 0x95, 0xA3],
            &[0x74],
            &[0x74, 0],
            &[0x74, 0, 3, 0x95, 0xA3],
            &[0x74, 0xFF, 0xFF, 0x95],
            &[0x55, 0x95],
        ] {
            let ies = [&[0x91][..], cut].concat();
            assert_eq!(establishment(&ies), (Some(1), None, None), "{cut:02x?}");
        }
        let cut = [0x2E, 5, 5, 0xC9, 0x59, 36, 0x7A, 0, 9, 1];
        assert_eq!(modification(&cut).value_of(0x59), Ok(Some(&[36][..])));
        assert_eq!(modification(&cut).value_of(0x7A), Err(()));
        assert_eq!(modification(&cut).value_of(0x79), Ok(None));
        assert_eq!(modification(&cut[..3]).next(), None);
    }

    /// #3519, TS 24.501 Table 9.11.4.16.1: 4 to 6 are 1 to 3, and 0 and 7 are reserved.
    #[test]
    fn an_unused_ssc_mode_has_its_meaning_3519() {
        let read = |mode: u8| establishment(&[0x91, 0xA0 | mode]).1;
        let expected = [
            None,
            Some(1),
            Some(2),
            Some(3),
            Some(1),
            Some(2),
            Some(3),
            None,
        ];
        assert_eq!([0, 1, 2, 3, 4, 5, 6, 7].map(read), expected);
    }

    /// The rate in a modification request is found after any other IE.
    #[test]
    fn the_rate_is_found_after_the_other_ies_2671() {
        for iei in [0x7A, 0x79, 0x75, 0x7B, 0x74, 0x70, 0x72, 0x73, 0x7C] {
            let ies = [with_length(iei, true), vec![0x13, 0xFF, 0]].concat();
            let message = [&[0x2E, 5, 5, 0xC9, 0x59, 0x13][..], &ies].concat();
            let rate = modification_integrity_rate(&message);
            assert_eq!(rate, Some((0xFF, 0)), "{iei:02x}");
        }
    }
}
