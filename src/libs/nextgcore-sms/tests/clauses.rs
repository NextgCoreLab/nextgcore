//! Values and rules that TS 24.011 and TS 23.040 state, one test per clause

use nextgcore_sms::address::{Address, NumberingPlan, TypeOfNumber};
use nextgcore_sms::cp::{self, CpCause, CpMessage, TransactionId};
use nextgcore_sms::data_coding::{Alphabet, DataCoding};
use nextgcore_sms::gsm7;
use nextgcore_sms::rp::{self, Attempt, RpCause, RpMessage};
use nextgcore_sms::time::{relative_period, EnhancedPeriod, Timestamp, ValidityPeriod};
use nextgcore_sms::tpdu::{
    failure_cause, Carrier, DeliverReport, FailureCause, Optional, Status, StatusReport, Submit,
    Tpdu,
};
use nextgcore_sms::user_data::{
    Concatenation, ConcatenationReference, InformationElement, UserData, UserDataHeader,
};
use nextgcore_sms::{Direction, SmsError};
use std::time::Duration;
use Direction::{MsToNetwork, NetworkToMs};

fn number(digits: &str) -> Address {
    Address::from_digits(TypeOfNumber::International, NumberingPlan::Isdn, digits).unwrap()
}

fn octets(s: &str) -> Vec<u8> {
    hex::decode(s.replace(' ', "")).unwrap()
}

fn header(reference: ConcatenationReference) -> UserDataHeader {
    UserDataHeader::concatenated(Concatenation {
        reference,
        total: 2,
        sequence: 1,
    })
    .unwrap()
}

/// TS 23.040 clauses 9.2.3.24.1 and 9.2.3.24.8: how much text fits beside the header
#[test]
fn capacity_of_a_part() {
    let short = header(ConcatenationReference::Short(1));
    let long = header(ConcatenationReference::Long(1));
    for (header, septets, octets, ucs2) in [
        (None, 160, 140, 70),
        (Some(&short), 153, 134, 67),
        (Some(&long), 152, 133, 66),
    ] {
        assert!(UserData::from_septets(header, &vec![1; septets]).is_ok());
        assert!(UserData::from_septets(header, &vec![1; septets + 1]).is_err());
        assert!(UserData::from_octets(header, &vec![1; octets]).is_ok());
        assert!(UserData::from_octets(header, &vec![1; octets + 1]).is_err());
        assert!(UserData::from_ucs2(header, &"é".repeat(ucs2)).is_ok());
        assert!(UserData::from_ucs2(header, &"é".repeat(ucs2 + 1)).is_err());
    }
}

/// TS 23.040 clause 9.2.3.24: duplicated elements, and elements to ignore
#[test]
fn concatenation_elements() {
    let element = |id, data: &[u8]| InformationElement {
        id,
        data: data.to_vec(),
    };
    let of = |elements: Vec<InformationElement>| UserDataHeader { elements }.concatenation();
    let part = |reference, total, sequence| {
        Some(Concatenation {
            reference,
            total,
            sequence,
        })
    };
    let short = ConcatenationReference::Short;
    // the last one counts, also of the two kinds
    assert_eq!(
        of(vec![element(0, &[1, 2, 1]), element(0, &[7, 3, 2])]),
        part(short(7), 3, 2)
    );
    assert_eq!(
        of(vec![element(0, &[1, 2, 1]), element(8, &[1, 2, 3, 2])]),
        part(ConcatenationReference::Long(0x0102), 3, 2)
    );
    // no parts, part 0, a part behind the last one, a wrong length: ignored
    for bad in [
        &[1, 0, 0][..],
        &[1, 2, 0],
        &[1, 2, 3],
        &[1, 2],
        &[1, 2, 1, 0],
    ] {
        assert_eq!(of(vec![element(0, bad)]), None, "{bad:?}");
        assert_eq!(
            of(vec![element(0, &[5, 2, 1]), element(0, bad)]),
            part(short(5), 2, 1)
        );
    }
    let zero = Concatenation {
        reference: short(1),
        total: 1,
        sequence: 0,
    };
    assert!(UserDataHeader::concatenated(zero).is_err());
}

/// TS 23.040 clause 9.2.3.24: a header whose last element does not fit is ignored, the text is not
#[test]
fn malformed_header_is_ignored() {
    let message = octets("41 05 05a12143f5 00 04 06 0400 0301 01 aa");
    let Ok(Tpdu::Submit(submit)) = Tpdu::decode(MsToNetwork, Carrier::RpData, &message) else {
        panic!("not decoded");
    };
    assert_eq!(submit.user_data.header(), Some(UserDataHeader::default()));
    assert_eq!(submit.user_data.octets(), Ok(&[0xaa][..]));
}

/// TS 23.038 clause 4, each coding group
#[test]
fn data_coding() {
    use Alphabet::{Data8, Gsm7, Ucs2};
    for (values, alphabet, compressed) in [
        // general data coding, without and with a class, and marked for deletion
        (&[0x00, 0x03, 0x10, 0x13, 0x40, 0x53][..], Gsm7, false),
        (&[0x04, 0x14, 0x17, 0x44, 0x57], Data8, false),
        (&[0x08, 0x18, 0x1b, 0x48, 0x5b], Ucs2, false),
        (&[0x20, 0x30, 0x33, 0x60, 0x73], Gsm7, true),
        (&[0x24, 0x34, 0x64, 0x77], Data8, true),
        (&[0x28, 0x38, 0x68, 0x7b], Ucs2, true),
        // the reserved character set and the reserved groups are as 00
        (&[0x0c, 0x1f, 0x2c, 0x3f, 0x4c, 0x7f], Gsm7, false),
        (&[0x80, 0x84, 0x88, 0x9f, 0xa4, 0xb8, 0xbf], Gsm7, false),
        // message waiting
        (&[0xc0, 0xc8, 0xcb, 0xd0, 0xdb], Gsm7, false),
        (&[0xe0, 0xe3, 0xe8, 0xeb], Ucs2, false),
        // data coding and message class
        (&[0xf0, 0xf3], Gsm7, false),
        (&[0xf4, 0xf7], Data8, false),
    ] {
        for dcs in values {
            let coding = DataCoding::of(*dcs);
            assert_eq!(
                (coding.alphabet, coding.compressed),
                (alphabet, compressed),
                "{dcs:#x}"
            );
            let septets = alphabet == Gsm7 && !compressed;
            assert_eq!(DataCoding::of(*dcs).counts_septets(), septets, "{dcs:#x}");
        }
    }
}

/// TS 23.038 clause 4: a class is there with bit 4 of general data coding, and in the last group
#[test]
fn message_class() {
    for (dcs, class) in [
        (0x00, None),
        (0x03, None),
        (0x10, Some(0)),
        (0x15, Some(1)),
        (0x7a, Some(2)),
        (0xf0, Some(0)),
        (0xf7, Some(3)),
        // reserved character set, reserved group, message waiting
        (0x1f, None),
        (0x93, None),
        (0xd9, None),
        (0xe1, None),
    ] {
        assert_eq!(DataCoding::of(dcs).class, class, "{dcs:#x}");
    }
}

/// TS 23.038 clauses 6.2.1 and 6.2.1.1: what a receiver shows for codes without a character
#[test]
fn codes_of_the_alphabet() {
    for code in 0..0x80 {
        let text = gsm7::decode(&[code]);
        assert_eq!(text.chars().count(), 1);
        if code != 0x1b {
            assert_eq!(gsm7::encode(&text), Ok(vec![code]), "{code:#x}");
        }
        // behind the escape: a character of its own, a space, or that of the default alphabet
        let extended = gsm7::decode(&[0x1b, code]);
        match code {
            0x0a | 0x14 | 0x28 | 0x29 | 0x2f | 0x3c..=0x3e | 0x40 | 0x65 => {
                assert_ne!(extended, text);
                assert_eq!(gsm7::encode(&extended), Ok(vec![0x1b, code]), "{code:#x}");
            }
            0x1b => assert_eq!(extended, " "),
            _ => assert_eq!(extended, text, "{code:#x}"),
        }
    }
    assert_eq!(gsm7::decode(&[0x61, 0x1b]), "a ");
    for text in ["ç", "П", "😀", "`", "\t", "a\u{1b}"] {
        assert_eq!(
            gsm7::encode(text),
            Err(SmsError::Value(
                "character of the GSM 7 bit default alphabet"
            )),
            "{text:?}"
        );
    }
}

/// TS 23.040 clause 9.2.3.16: 8 septets are 7 octets
#[test]
fn length_follows_the_data_coding() {
    let decode = |dcs: u8, length: u8, n: usize| {
        let text = "00".repeat(n);
        let message = format!("01 05 05a12143f5 00 {dcs:02x} {length:02x} {text}");
        Tpdu::decode(MsToNetwork, Carrier::RpData, &octets(&message))
    };
    for (dcs, right, wrong) in [(0x00, 7, 8), (0x04, 8, 7), (0x08, 8, 7), (0x20, 8, 7)] {
        let tpdu = decode(dcs, 8, right).unwrap();
        let Tpdu::Submit(submit) = &tpdu else {
            panic!("{tpdu:?}");
        };
        assert_eq!(submit.user_data.in_septets(), dcs == 0);
        assert!(decode(dcs, 8, wrong).is_err(), "{dcs:#x}");
        // and a message whose TP-DCS does not fit is not written
        let other = Submit {
            data_coding_scheme: if dcs == 0 { 4 } else { 0 },
            ..submit.clone()
        };
        assert_eq!(
            Tpdu::Submit(other).encode(),
            Err(SmsError::Value("TP-Data-Coding-Scheme"))
        );
    }
}

/// TS 23.040 clause 9.2.3.12.1
#[test]
fn relative_validity_period() {
    let minutes = |n: u64| Duration::from_secs(n * 60);
    for (octet, period) in [
        (0, minutes(5)),
        (143, minutes(12 * 60)),
        (144, minutes(12 * 60 + 30)),
        (167, minutes(24 * 60)),
        (168, minutes(2 * 24 * 60)),
        (196, minutes(30 * 24 * 60)),
        (197, minutes(5 * 7 * 24 * 60)),
        (255, minutes(63 * 7 * 24 * 60)),
    ] {
        assert_eq!(relative_period(octet), period, "{octet}");
        assert_eq!(ValidityPeriod::Relative(octet).duration(), Some(period));
    }
}

/// TS 23.040 clause 9.2.3.12.3
#[test]
fn enhanced_validity_period() {
    let enhanced = |period| ValidityPeriod::Enhanced {
        single_shot: false,
        period,
    };
    for (field, period, duration) in [
        ("00000000000000", EnhancedPeriod::None, None),
        ("01000000000000", EnhancedPeriod::Relative(0), Some(300)),
        ("02ff0000000000", EnhancedPeriod::Seconds(255), Some(255)),
        (
            "03995495000000",
            EnhancedPeriod::Time {
                hours: 99,
                minutes: 45,
                seconds: 59,
            },
            Some(99 * 3600 + 45 * 60 + 59),
        ),
    ] {
        let mut submit = Submit::new(
            5,
            number("12345"),
            0,
            UserData::from_septets(None, &[]).unwrap(),
        );
        submit.validity_period = Some(enhanced(period));
        let message = Tpdu::Submit(submit);
        assert_eq!(
            message.encode(),
            Ok(octets(&format!("09 05 05912143f5 00 00 {field} 00"))),
            "{field}"
        );
        assert_eq!(
            enhanced(period).duration(),
            duration.map(Duration::from_secs)
        );
    }
    // every reserved bit and format, and numbers that are no time
    for field in [
        "08", "10", "20", "80", "04", "05", "06", "07", "0200", "030a", "030006", "03000006",
    ] {
        let message = octets(&format!("09 05 05912143f5 00 00 {field:0<14} 00"));
        let fault = Tpdu::decode(MsToNetwork, Carrier::RpData, &message).unwrap_err();
        assert_eq!(
            failure_cause(fault),
            FailureCause::VP_NOT_SUPPORTED,
            "{field}"
        );
    }
}

/// TS 23.040 clause 9.2.3.11, with the time zones of the United Kingdom as it has them
#[test]
fn time_zone() {
    let with_zone = |zone| Timestamp::from_octets([0x72, 0x10, 0x10, 0x21, 0, 0, zone]);
    assert_eq!(with_zone(0b0000_0000).zone_quarters(), Some(0));
    assert_eq!(with_zone(0b0100_0000).zone_quarters(), Some(4));
    // 2027-01-01 12:00:00 is 1798804800 in GMT; an hour ahead, it was noon an hour before
    assert_eq!(with_zone(0x00).to_utc_seconds(), Some(1_798_804_800));
    assert_eq!(with_zone(0x40).to_utc_seconds(), Some(1_798_801_200));
    // bit 3 is the sign
    assert_eq!(with_zone(0x48).to_utc_seconds(), Some(1_798_808_400));
    assert_eq!(
        Timestamp::from_utc_seconds(1_798_808_400, -4),
        Ok(with_zone(0x48))
    );
}

#[test]
fn octets_that_are_no_time() {
    let time = |s: &str| Timestamp::from_octets(octets(s).try_into().unwrap()).to_utc_seconds();
    assert!(time("42209200000000").is_some(), "29 February 2024");
    for (octets, why) in [
        ("72209200000000", "29 February 2027"),
        ("72401300000000", "31 April"),
        ("72001000000000", "month 0"),
        ("72311000000000", "month 13"),
        ("72100000000000", "day 0"),
        ("72101042000000", "hour 24"),
        ("72101000060000", "minute 60"),
        ("72101000000600", "second 60"),
        ("7a101000000000", "a digit above 9"),
        ("721010000000a0", "a zone digit above 9"),
    ] {
        assert_eq!(time(octets), None, "{why}");
    }
    assert!(Timestamp::from_utc_seconds(946_684_799, 0).is_err(), "1999");
    assert!(Timestamp::from_utc_seconds(946_684_800, 0).is_ok());
    assert!(Timestamp::from_utc_seconds(4_102_444_799, 0).is_ok());
    assert!(
        Timestamp::from_utc_seconds(4_102_444_800, 0).is_err(),
        "2100"
    );
    assert!(Timestamp::from_utc_seconds(0, 80).is_err());
    assert!(Timestamp::from_utc_seconds(i64::MAX, 1).is_err());
    assert!(Timestamp::from_utc_seconds(i64::MIN, -1).is_err());
}

/// TS 23.040 clauses 9.1.2.3 and 9.1.2.5
#[test]
fn addresses() {
    let of = |field: &str| {
        let message = octets(&format!("01 05 {field} 00 00 00"));
        match Tpdu::decode(MsToNetwork, Carrier::RpData, &message) {
            Ok(Tpdu::Submit(submit)) => Ok(submit.destination),
            Ok(other) => panic!("{other:?}"),
            Err(e) => Err(e),
        }
    };
    let digits = |field: &str| of(field).unwrap().digits().unwrap();
    assert_eq!(digits("05 91 21 43 f5"), "12345");
    assert_eq!(digits("05 91 ba dc fe"), "*#abc");
    assert_eq!(
        digits("06 91 21 f3 54"),
        "12345",
        "a fill value between the digits"
    );
    assert_eq!(digits("00 91"), "");
    // values that are not assigned read as unknown
    let spare = of("02 ff a0 21").unwrap();
    assert_eq!(spare.type_of_number(), TypeOfNumber::Unknown);
    assert_eq!(spare.numbering_plan(), NumberingPlan::Unknown);
    // 12 octets is the longest address, 20 digits or, with an extended type, 18
    assert_eq!(digits(&format!("14 91 {}", "11".repeat(10))).len(), 20);
    assert!(of(&format!("15 91 {}", "11".repeat(11))).is_err());
    assert!(of(&format!("13 f1 90 {}", "11".repeat(10))).is_err());
    let from = |digits: &str| {
        Address::from_digits(TypeOfNumber::National, NumberingPlan::Isdn, digits).map(|_| ())
    };
    assert!(from(&"1".repeat(20)).is_ok());
    assert!(from(&"1".repeat(21)).is_err());
    assert_eq!(from("12+"), Err(SmsError::Value("address digit")));
    assert!(Address::from_septets(&[1; 11]).is_ok());
    assert!(Address::from_septets(&[1; 12]).is_err());
    assert_eq!(
        Address::from_septets(&[0x80]),
        Err(SmsError::Value("septet"))
    );
}

/// TS 23.040 clauses 9.2.2.1a and 9.2.2.2a: unused bits in the report of an RP-ERROR and an RP-ACK
#[test]
fn reports_with_unused_bits() {
    let decode = |direction, carrier, s: &str| Tpdu::decode(direction, carrier, &octets(s));
    for first in ["04", "08", "10", "20", "80"] {
        assert_eq!(
            decode(MsToNetwork, Carrier::RpError, first),
            Ok(Tpdu::DeliverReport(DeliverReport {
                failure_cause: Some(FailureCause::UNSPECIFIED),
                ..Default::default()
            }))
        );
        assert_eq!(
            decode(MsToNetwork, Carrier::RpAck, &format!("{first}00")),
            Ok(Tpdu::DeliverReport(DeliverReport::default()))
        );
    }
    let Ok(Tpdu::SubmitReport(report)) = decode(NetworkToMs, Carrier::RpError, "05c5") else {
        panic!("not decoded");
    };
    assert_eq!(report.failure_cause, Some(FailureCause::UNSPECIFIED));
    assert!(Tpdu::SubmitReport(report).encode().is_err());
}

/// TS 23.040 clause 9.2.3.27: what follows the user data under a reserved or the extension bit
#[test]
fn parameter_indicator() {
    let optional = |s: &str| match Tpdu::decode(MsToNetwork, Carrier::RpAck, &octets(s)) {
        Ok(Tpdu::DeliverReport(report)) => Ok(report.optional),
        Ok(other) => panic!("{other:?}"),
        Err(e) => Err(e),
    };
    let data = Optional {
        data_coding_scheme: Some(4),
        user_data: Some(UserData::from_octets(None, &[0xaa]).unwrap()),
        ..Default::default()
    };
    assert_eq!(optional("00 06 04 01 aa"), Ok(data.clone()));
    assert_eq!(optional("00 0e 04 01 aa bbcc"), Ok(data.clone()));
    assert_eq!(optional("00 86 80 01 04 01 aa bbcc"), Ok(data));
    // 16 septets are 14 octets: of the 15 here the last one belongs to another field
    let text = "00".repeat(14);
    let septets = optional(&format!("00 0c 10 {text} bb")).unwrap();
    assert_eq!(septets.user_data.unwrap().raw(), [0; 14]);
    assert!(optional("00 06 04 01 aa bbcc").is_err());
    assert!(optional("00 86 80").is_err());
}

/// TS 23.040 clause 9.2.2.3: 143 octets with the shortest address, 131 guaranteed
#[test]
fn status_report_length() {
    let time = Timestamp::from_utc_seconds(1_798_804_800, 0).unwrap();
    let report = |digits: &str, header_field: Option<u8>, length: usize| {
        // as many septets as fill the octets
        let part = |n: usize| UserData::from_septets(None, &vec![0; n * 8 / 7]).unwrap();
        Tpdu::StatusReport(StatusReport {
            more_messages: false,
            loop_prevention: false,
            of_command: false,
            message_reference: 0,
            recipient: number(digits),
            time_stamp: time,
            discharge_time: time,
            status: Status::RECEIVED,
            optional: Optional {
                protocol_identifier: header_field,
                data_coding_scheme: header_field,
                user_data: Some(part(length)),
            },
        })
        .encode()
        .is_ok()
    };
    assert!(report(&"1".repeat(20), Some(0), 131));
    assert!(!report(&"1".repeat(20), Some(0), 132));
    let longest = |n: usize| {
        octets(&format!(
            "06 00 0091 {0} {0} 00 04 {2:02x} {1}",
            "72101021000000",
            "00".repeat(n),
            n * 8 / 7
        ))
    };
    let decode = |n| Tpdu::decode(NetworkToMs, Carrier::RpData, &longest(n));
    assert_eq!(longest(143).len(), 164);
    assert_eq!(decode(143).unwrap().encode(), Ok(longest(143)));
    assert!(decode(144).is_err());
}

/// TS 23.040 clauses 9.2.3.15 and 9.2.3.22
#[test]
fn reserved_status_and_failure_cause() {
    for status in [0x03, 0x0f, 0x26, 0x2f, 0x4a, 0x4f, 0x66, 0x6f, 0x80, 0xff] {
        assert_eq!(Status(status).effective(), Status::SERVICE_REJECTED);
    }
    for status in [0x00, 0x10, 0x25, 0x30, 0x49, 0x50, 0x65, 0x70, 0x7f] {
        assert_eq!(Status(status).effective(), Status(status));
    }
    assert!(Status(0x20).is_still_trying() && Status(0x3f).is_still_trying());
    assert!(!Status(0x00).is_still_trying() && !Status(0x26).is_still_trying());
    assert!(!Status(0x40).is_still_trying() && !Status(0x60).is_still_trying());
    for cause in [
        0x00, 0x7f, 0x83, 0x8e, 0x92, 0xa2, 0xb1, 0xbf, 0xc8, 0xcf, 0xd6, 0xdf,
    ] {
        assert_eq!(FailureCause(cause).effective(), FailureCause::UNSPECIFIED);
    }
    for cause in [
        0x80, 0x8f, 0x9f, 0xa0, 0xaf, 0xb0, 0xc0, 0xc7, 0xd0, 0xd5, 0xe0, 0xfe,
    ] {
        assert_eq!(FailureCause(cause).effective(), FailureCause(cause));
    }
    let command = Tpdu::decode(MsToNetwork, Carrier::RpData, &[0x02]).unwrap_err();
    assert_eq!(failure_cause(command), FailureCause::TPDU_NOT_SUPPORTED);
}

/// TS 23.040 clause 9.2.3.1: a mobile station reads the reserved type as SMS-DELIVER
#[test]
fn reserved_type_at_the_mobile_station() {
    let message = octets("07 05a12143f5 00 00 72101021000000 00");
    let decoded = Tpdu::decode(NetworkToMs, Carrier::RpData, &message);
    assert!(matches!(decoded, Ok(Tpdu::Deliver(_))));
}

/// TS 24.011 tables 8.2 and 8.4: causes that are not in the table
#[test]
fn causes() {
    let listed = |known: &[u8], effective: &dyn Fn(u8) -> u8, other: u8| {
        for cause in 0..=127 {
            let expected = if known.contains(&cause) { cause } else { other };
            assert_eq!(effective(cause), expected, "{cause}");
        }
    };
    listed(
        &[17, 22, 81, 95, 96, 97, 98, 99, 111],
        &|c| CpCause(c).effective().0,
        111,
    );
    listed(
        &[
            1, 8, 10, 11, 21, 27, 28, 29, 30, 38, 41, 42, 47, 50, 69, 81, 95, 96, 97, 98, 99, 111,
            127,
        ],
        &|c| RpCause(c).effective(Attempt::MobileOriginated).0,
        41,
    );
    listed(
        &[22, 81, 95, 96, 97, 98, 99, 111],
        &|c| RpCause(c).effective(Attempt::MobileTerminated).0,
        111,
    );
    listed(
        &[30, 38, 41, 42, 47, 69, 95, 96, 97, 98, 99, 111, 127],
        &|c| RpCause(c).effective(Attempt::MemoryAvailable).0,
        41,
    );
}

/// TS 24.011 clause 9.2: what is answered to a CP message with a fault
#[test]
fn answers_to_cp_faults() {
    let answer = |s: &str| CpMessage::decode(&octets(s)).unwrap_err().answer;
    let ti = |flag, value| TransactionId::new(flag, value).unwrap();
    assert_eq!(answer(""), None);
    assert_eq!(answer("09"), None, "too short for a message type");
    assert_eq!(answer("7901"), None, "transaction identifier 7");
    assert_eq!(answer("0501"), None, "another protocol");
    assert_eq!(answer("0910"), None, "a CP-ERROR is never answered");
    assert_eq!(
        answer("2907"),
        Some((ti(true, 2), CpCause::MESSAGE_TYPE_NOT_IMPLEMENTED))
    );
    assert_eq!(
        answer("a90105"),
        Some((ti(false, 2), CpCause::INVALID_MANDATORY_INFORMATION))
    );
}

/// TS 24.011 clause 9.3: what is answered to an RP message with a fault
#[test]
fn answers_to_rp_faults() {
    let answer = |direction, s: &str| RpMessage::decode(direction, &octets(s)).unwrap_err().answer;
    assert_eq!(answer(MsToNetwork, ""), None);
    assert_eq!(answer(MsToNetwork, "00"), None, "no message reference");
    for mti in ["01", "03", "05", "07"] {
        assert_eq!(
            answer(MsToNetwork, &format!("{mti}2a")),
            Some((42, RpCause::MESSAGE_TYPE_NOT_IMPLEMENTED))
        );
    }
    for mti in ["00", "02", "04", "06", "07"] {
        assert_eq!(
            answer(NetworkToMs, &format!("{mti}2a")),
            Some((42, RpCause::MESSAGE_TYPE_NOT_IMPLEMENTED))
        );
    }
    for message in ["002a", "002a0000", "002a00029121", "022a4105", "022a41"] {
        assert_eq!(
            answer(MsToNetwork, message),
            Some((42, RpCause::INVALID_MANDATORY_INFORMATION)),
            "{message}"
        );
    }
    // clause 9.3.4: an RP-ERROR with a fault is one with cause 111 and nothing else
    for message in ["042a", "042a00", "042a0516", "042a01164105"] {
        assert_eq!(
            RpMessage::decode(MsToNetwork, &octets(message)),
            Ok(RpMessage::Error {
                reference: 42,
                cause: RpCause::PROTOCOL_ERROR,
                diagnostic: None,
                user_data: None
            }),
            "{message}"
        );
    }
}

/// TS 24.011 clauses 7.3.1, 8.2.1 and 9.1: what is not an error
#[test]
fn rp_messages_to_accept() {
    let expected = RpMessage::Data {
        reference: 1,
        service_centre: number("1234567"),
        user_data: vec![0xaa],
    };
    for (message, why) in [
        ("00 01 00 0591214365f7 01 aa", "as specified"),
        ("00 01 0391 21f3 0591214365f7 01 aa", "both addresses"),
        ("f8 01 00 0591214365f7 01 aa", "spare bits"),
        (
            "00 01 00 0591214365f7 01 aa 5501ff",
            "an unknown element behind",
        ),
    ] {
        let decoded = RpMessage::decode(MsToNetwork, &octets(message));
        assert_eq!(decoded, Ok(expected.clone()), "{why}");
    }
}

/// TS 24.011 clauses 8.1.4.1 and 8.2.5.3, and clause 9.1 for the receiver
#[test]
fn longest_user_data() {
    let rp = |n| {
        RpMessage::Ack {
            reference: 0,
            user_data: Some(vec![0; n]),
        }
        .encode(MsToNetwork)
    };
    assert_eq!(rp(rp::MAX_USER_DATA).unwrap().len(), 2 + 234);
    assert!(rp(rp::MAX_USER_DATA + 1).is_err());
    let ti = TransactionId::new(false, 0).unwrap();
    let cp = |n| {
        CpMessage::Data {
            ti,
            user_data: vec![0; n],
        }
        .encode()
    };
    assert!(cp(cp::MAX_USER_DATA).is_ok());
    assert!(cp(cp::MAX_USER_DATA + 1).is_err());
    let longer = [vec![0x09, 0x01, 255], vec![0; 255]].concat();
    assert!(CpMessage::decode(&longer).is_ok());
}

/// Neither the text nor a number is in the debug output of any layer, nor in an error
#[test]
fn debug_shows_no_text_and_no_number() {
    let digits = "15550100123";
    let text = "secret words";
    let ascii: Vec<u8> = text.bytes().collect();
    let element = InformationElement {
        id: 0x22,
        data: ascii.clone(),
    };
    let header = UserDataHeader {
        elements: vec![element.clone()],
    };
    let mut shown = vec![
        format!("{:?}", number(digits)),
        format!("{:?}", Address::from_septets(&ascii[..6]).unwrap()),
        format!("{element:?} {header:?}"),
    ];
    for user_data in [
        UserData::from_septets(Some(&header), &ascii).unwrap(),
        UserData::from_octets(Some(&header), &ascii).unwrap(),
        UserData::from_ucs2(Some(&header), text).unwrap(),
    ] {
        shown.push(format!("{user_data:?}"));
        let dcs = if user_data.in_septets() { 0 } else { 8 };
        let tpdu = Tpdu::Submit(Submit::new(1, number(digits), dcs, user_data));
        let tpdu_octets = tpdu.encode().unwrap();
        let rp = RpMessage::Data {
            reference: 1,
            service_centre: number(digits),
            user_data: tpdu_octets.clone(),
        };
        let ti = TransactionId::new(false, 0).unwrap();
        let cp = CpMessage::Data {
            ti,
            user_data: rp.encode(MsToNetwork).unwrap(),
        };
        let ack = RpMessage::Ack {
            reference: 1,
            user_data: Some(tpdu_octets.clone()),
        };
        let error = RpMessage::Error {
            reference: 1,
            cause: RpCause::CONGESTION,
            diagnostic: None,
            user_data: Some(tpdu_octets.clone()),
        };
        shown.push(format!("{tpdu:?} {rp:?} {cp:?} {ack:?} {error:?}"));
        for end in 0..tpdu_octets.len() {
            let fault = Tpdu::decode(MsToNetwork, Carrier::RpData, &tpdu_octets[..end]);
            shown.push(fault.map_or_else(|e| format!("{e:?} {e}"), |t| format!("{t:?}")));
        }
    }
    let bad_digit = Address::from_digits(TypeOfNumber::Unknown, NumberingPlan::Isdn, "15550x");
    shown.push(format!("{bad_digit:?}"));
    // Any two octets or digits in a row, as text, in hex or as the list that `Vec<u8>` prints
    let list = |o: &[u8]| format!("{}, {}", o[0], o[1]);
    let number_octets = octets("515510 0021f3");
    let mut forbidden = vec!["555".to_string(), "secret".into(), "words".into()];
    for pair in ascii.windows(2).chain(number_octets.windows(2)) {
        forbidden.extend([list(pair), hex::encode(pair), hex::encode_upper(pair)]);
    }
    for output in shown {
        for needle in &forbidden {
            assert!(!output.contains(needle.as_str()), "{needle:?} in {output}");
        }
    }
}
