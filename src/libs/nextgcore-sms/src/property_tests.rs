//! No input makes a decoder panic, and what is decoded survives another round

use crate::address::{Address, NumberingPlan, TypeOfNumber};
use crate::cp::{CpMessage, TransactionId};
use crate::data_coding::DataCoding;
use crate::gsm7;
use crate::rp::{RpCause, RpMessage};
use crate::time::{EnhancedPeriod, Timestamp, ValidityPeriod};
use crate::tpdu::{
    Carrier, Deliver, DeliverReport, FailureCause, Optional, Status, StatusReport, Submit,
    SubmitReport, Tpdu,
};
use crate::user_data::{
    Concatenation, ConcatenationReference, InformationElement, UserData, UserDataHeader,
};
use crate::Direction;
use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;

fn direction() -> impl Strategy<Value = Direction> {
    prop_oneof![Just(Direction::MsToNetwork), Just(Direction::NetworkToMs)]
}

fn carrier() -> impl Strategy<Value = Carrier> {
    prop_oneof![
        Just(Carrier::RpData),
        Just(Carrier::RpAck),
        Just(Carrier::RpError)
    ]
}

fn digits_address() -> impl Strategy<Value = Address> {
    (
        prop_oneof![
            Just(TypeOfNumber::Unknown),
            Just(TypeOfNumber::International),
            Just(TypeOfNumber::National),
            Just(TypeOfNumber::Abbreviated),
        ],
        "[0-9*#abc]{1,20}",
    )
        .prop_map(|(ton, digits)| {
            let address = Address::from_digits(ton, NumberingPlan::Isdn, &digits).unwrap();
            assert_eq!(address.digits(), Some(digits));
            assert_eq!(address.type_of_number(), ton);
            address
        })
}

fn address() -> impl Strategy<Value = Address> {
    prop_oneof![
        digits_address(),
        "[0-9*]{0,18}".prop_map(|d| {
            let address =
                Address::from_digits(TypeOfNumber::Emergency, NumberingPlan::Unknown, &d).unwrap();
            assert_eq!(address.type_of_number(), TypeOfNumber::Emergency);
            address
        }),
        vec(0u8..0x80, 0..=11).prop_map(|septets| {
            let address = Address::from_septets(&septets).unwrap();
            assert_eq!(address.septets(), Some(septets));
            address
        }),
    ]
}

fn header() -> impl Strategy<Value = UserDataHeader> {
    vec(
        (any::<u8>(), vec(any::<u8>(), 0..8))
            .prop_map(|(id, data)| InformationElement { id, data }),
        0..4,
    )
    .prop_map(|elements| UserDataHeader { elements })
}

fn user_data() -> impl Strategy<Value = UserData> {
    prop_oneof![
        (option::of(header()), vec(0u8..0x80, 0..=110)).prop_map(|(header, septets)| {
            let data = UserData::from_septets(header.as_ref(), &septets).unwrap();
            assert_eq!(data.septets(), Ok(septets));
            assert_eq!(data.header(), header);
            data
        }),
        (option::of(header()), vec(any::<u8>(), 0..=90)).prop_map(|(header, octets)| {
            let data = UserData::from_octets(header.as_ref(), &octets).unwrap();
            assert_eq!(data.octets(), Ok(octets.as_slice()));
            assert_eq!(data.header(), header);
            data
        }),
        (option::of(header()), vec(any::<char>(), 0..=22)).prop_map(|(header, text)| {
            let text: String = text.into_iter().collect();
            let data = UserData::from_ucs2(header.as_ref(), &text).unwrap();
            assert_eq!(data.ucs2(), Ok(text));
            data
        }),
    ]
}

fn timestamp() -> impl Strategy<Value = Timestamp> {
    prop_oneof![
        // 2000-01-02 to 2099-12-30, so that the zone does not leave the century
        (946_771_200i64..4_102_272_000, -79i8..=79).prop_map(|(seconds, zone)| {
            let time = Timestamp::from_utc_seconds(seconds, zone).unwrap();
            assert_eq!(time.to_utc_seconds(), Some(seconds));
            assert_eq!(time.zone_quarters(), Some(zone));
            time
        }),
        any::<[u8; 7]>().prop_map(|octets| {
            let time = Timestamp::from_octets(octets);
            let _ = (time.to_utc_seconds(), time.zone_quarters());
            time
        }),
    ]
}

fn validity_period() -> impl Strategy<Value = ValidityPeriod> {
    let period = prop_oneof![
        Just(EnhancedPeriod::None),
        any::<u8>().prop_map(EnhancedPeriod::Relative),
        (1u8..).prop_map(EnhancedPeriod::Seconds),
        (0u8..100, 0u8..60, 0u8..60).prop_map(|(hours, minutes, seconds)| EnhancedPeriod::Time {
            hours,
            minutes,
            seconds
        }),
    ];
    prop_oneof![
        any::<u8>().prop_map(ValidityPeriod::Relative),
        timestamp().prop_map(ValidityPeriod::Absolute),
        (any::<bool>(), period).prop_map(|(single_shot, period)| ValidityPeriod::Enhanced {
            single_shot,
            period
        }),
    ]
}

/// A TP-DCS as drawn if it fits the user data, else a plain one that does
fn fitting(dcs: u8, user_data: &UserData) -> u8 {
    match (user_data.in_septets(), DataCoding::of(dcs).counts_septets()) {
        (true, false) => 0,
        (false, true) => 4,
        _ => dcs,
    }
}

fn optional() -> impl Strategy<Value = Optional> {
    (
        option::of(any::<u8>()),
        option::of(any::<u8>()),
        option::of(user_data()),
    )
        .prop_map(|(protocol_identifier, dcs, user_data)| Optional {
            protocol_identifier,
            data_coding_scheme: match &user_data {
                Some(u) if dcs.is_some() || !u.in_septets() => Some(fitting(dcs.unwrap_or(4), u)),
                _ => dcs,
            },
            user_data,
        })
}

fn tpdu() -> impl Strategy<Value = Tpdu> {
    let cause = || option::of(any::<u8>().prop_map(FailureCause));
    prop_oneof![
        (
            any::<[bool; 3]>(),
            any::<[u8; 3]>(),
            address(),
            option::of(validity_period()),
            user_data()
        )
            .prop_map(|(flags, octets, destination, validity_period, user_data)| {
                Tpdu::Submit(Submit {
                    reject_duplicates: flags[0],
                    status_report_request: flags[1],
                    reply_path: flags[2],
                    message_reference: octets[0],
                    destination,
                    protocol_identifier: octets[1],
                    data_coding_scheme: fitting(octets[2], &user_data),
                    validity_period,
                    user_data,
                })
            }),
        (
            any::<[bool; 4]>(),
            any::<[u8; 2]>(),
            address(),
            timestamp(),
            user_data()
        )
            .prop_map(|(flags, octets, originator, time_stamp, user_data)| {
                Tpdu::Deliver(Deliver {
                    more_messages: flags[0],
                    loop_prevention: flags[1],
                    status_report_indication: flags[2],
                    reply_path: flags[3],
                    originator,
                    protocol_identifier: octets[0],
                    data_coding_scheme: fitting(octets[1], &user_data),
                    time_stamp,
                    user_data,
                })
            }),
        (cause(), optional()).prop_map(|(failure_cause, optional)| {
            Tpdu::DeliverReport(DeliverReport {
                failure_cause,
                optional,
            })
        }),
        (cause(), timestamp(), optional()).prop_map(|(failure_cause, time, optional)| {
            Tpdu::SubmitReport(SubmitReport {
                failure_cause,
                time_stamp: Some(time),
                optional,
            })
        }),
        (
            any::<[bool; 3]>(),
            any::<[u8; 2]>(),
            address(),
            timestamp(),
            timestamp(),
            optional()
        )
            .prop_map(|(flags, octets, recipient, time, discharge, optional)| {
                Tpdu::StatusReport(StatusReport {
                    more_messages: flags[0],
                    loop_prevention: flags[1],
                    of_command: flags[2],
                    message_reference: octets[0],
                    recipient,
                    time_stamp: time,
                    discharge_time: discharge,
                    status: Status(octets[1]),
                    optional,
                })
            }),
    ]
}

/// Uses every reader of a decoded TPDU
fn read_all(tpdu: &Tpdu) {
    let (address, user_data) = match tpdu {
        Tpdu::Submit(t) => (Some(&t.destination), Some(&t.user_data)),
        Tpdu::Deliver(t) => (Some(&t.originator), Some(&t.user_data)),
        Tpdu::StatusReport(t) => (Some(&t.recipient), t.optional.user_data.as_ref()),
        Tpdu::DeliverReport(t) => (None, t.optional.user_data.as_ref()),
        Tpdu::SubmitReport(t) => (None, t.optional.user_data.as_ref()),
    };
    if let Some(a) = address {
        let _ = (a.digits(), a.septets(), a.numbering_plan());
    }
    if let Some(u) = user_data {
        let _ = u.ucs2();
        let _ = u.header().and_then(|h| h.concatenation());
        if let Ok(septets) = u.septets() {
            let text = gsm7::decode(&septets);
            assert_eq!(gsm7::decode(&gsm7::encode(&text).unwrap()), text);
        }
        // exactly one reading, and the decoder has checked its length
        assert_eq!(u.septets().is_ok(), u.in_septets());
        assert_eq!(u.octets().is_ok(), !u.in_septets());
    }
    let _ = format!("{tpdu:?}");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn any_octets_as_cp_message(octets in vec(any::<u8>(), 0..300)) {
        if let Ok(message) = CpMessage::decode(&octets) {
            if let Ok(again) = message.encode() {
                prop_assert_eq!(CpMessage::decode(&again), Ok(message));
            }
        }
    }

    #[test]
    fn any_octets_as_rp_message(
        direction in direction(),
        mti in 0u8..8,
        octets in vec(any::<u8>(), 0..300),
    ) {
        let octets = [vec![mti], octets].concat();
        if let Ok(message) = RpMessage::decode(direction, &octets) {
            if let Ok(again) = message.encode(direction) {
                prop_assert_eq!(RpMessage::decode(direction, &again), Ok(message));
            }
        }
    }

    #[test]
    fn any_octets_as_tpdu(
        direction in direction(),
        carrier in carrier(),
        octets in vec(any::<u8>(), 0..200),
    ) {
        if let Ok(tpdu) = Tpdu::decode(direction, carrier, &octets) {
            read_all(&tpdu);
            if let Ok(again) = tpdu.encode() {
                prop_assert_eq!(Tpdu::decode(direction, carrier, &again), Ok(tpdu));
            }
        }
    }

    /// Nearly valid input gets further than random octets
    #[test]
    fn changed_tpdu(
        tpdu in tpdu(),
        changes in vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
        cut in any::<prop::sample::Index>(),
    ) {
        let (direction, carrier) = (tpdu.direction(), tpdu.carrier());
        if let Ok(mut octets) = tpdu.encode() {
            for (at, value) in changes {
                let at = at.index(octets.len());
                octets[at] = value;
            }
            for end in [octets.len(), cut.index(octets.len())] {
                if let Ok(tpdu) = Tpdu::decode(direction, carrier, &octets[..end]) {
                    read_all(&tpdu);
                }
            }
        }
    }

    #[test]
    fn tpdu_round_trip(tpdu in tpdu()) {
        match tpdu.encode() {
            Ok(octets) => {
                prop_assert!(octets.len() <= 164);
                let again = Tpdu::decode(tpdu.direction(), tpdu.carrier(), &octets);
                prop_assert_eq!(again, Ok(tpdu));
            }
            // only this one has a limit for the message as a whole
            Err(_) => prop_assert!(matches!(tpdu, Tpdu::StatusReport(_))),
        }
    }

    #[test]
    fn rp_and_cp_round_trip(
        direction in direction(),
        kind in 0..4,
        reference in any::<u8>(),
        service_centre in digits_address(),
        cause in 0u8..0x80,
        diagnostic in option::of(any::<u8>()),
        tpdu in vec(any::<u8>(), 1..=232),
        with_tpdu in any::<bool>(),
        flag in any::<bool>(),
        ti in 0u8..7,
    ) {
        let user_data = with_tpdu.then(|| tpdu.clone());
        let message = match kind {
            0 => RpMessage::Data { reference, service_centre, user_data: tpdu },
            1 => RpMessage::Ack { reference, user_data },
            2 => RpMessage::Error { reference, cause: RpCause(cause), diagnostic, user_data },
            _ => RpMessage::Smma { reference },
        };
        if kind == 3 && direction == Direction::NetworkToMs {
            prop_assert!(message.encode(direction).is_err());
            return Ok(());
        }
        let rpdu = message.encode(direction).unwrap();
        prop_assert_eq!(RpMessage::decode(direction, &rpdu), Ok(message));
        let message = CpMessage::Data { ti: TransactionId::new(flag, ti).unwrap(), user_data: rpdu };
        let octets = message.encode().unwrap();
        prop_assert_eq!(CpMessage::decode(&octets), Ok(message));
    }

    #[test]
    fn concatenation_round_trip(reference in any::<u16>(), total in 1u8.., number in any::<u8>()) {
        let sequence = number % total + 1;
        for reference in [
            ConcatenationReference::Short(reference as u8),
            ConcatenationReference::Long(reference),
        ] {
            let part = Concatenation { reference, total, sequence };
            let header = UserDataHeader::concatenated(part).unwrap();
            prop_assert_eq!(header.concatenation(), Some(part));
        }
    }
}
