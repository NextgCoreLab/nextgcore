//! The expected octets are written by hand from TS 24.080 and X.690.
use super::*;

fn unhex(text: &str) -> Vec<u8> {
    let digits: String = text.split_whitespace().collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

fn invoke_of(trigger: Trigger, reporting: Reporting) -> TriggeredInvoke {
    TriggeredInvoke {
        trigger,
        reporting,
        reference: vec![0x0a, 0x1b],
        hgmlc_uri: "http://10.0.0.7/cb".to_string(),
        routing_identifier: b"r1".to_vec(),
        access_types: vec![],
        allowed_area: vec![],
        report_outside: None,
    }
}

fn register(parameter: Vec<u8>) -> Message {
    Message {
        kind: MessageType::Register,
        transaction: Transaction {
            value: 2,
            to_originator: false,
        },
        component: Some(Component::Invoke {
            id: 1,
            operation: operation::PERIODIC_TRIGGERED_INVOKE,
            parameter,
        }),
    }
}

/// #3098: an invoke for entering a tracking area, octet by octet.
#[test]
fn an_area_event_invoke_has_the_octets_of_the_specification() {
    let area = Area {
        area_type: AreaType::TrackingArea5gs,
        identification: unhex("00f110 000001"),
        extension: None,
    };
    let mut invoke = invoke_of(
        Trigger::EnteringArea(vec![area]),
        Reporting {
            one_time: false,
            minimum_interval: Some(10),
            maximum_interval: Some(300),
            sampling_interval: Some(5),
            duration: Some(3600),
            location: true,
        },
    );
    invoke.access_types = vec![0];
    let expected = unhex(
        "2b 3b 1c 5e
         a1 5c 020101 02016c
           30 54
             8001 00
             8105 040a000007
             a5 28
               8002 0640
               a10d 300b 800102 8106 00f110000001
               8201 01
               8301 0a
               8402 012c
               8501 05
               8602 0e10
               8702 0780
             8702 0a1b
             8812 687474703a2f2f31302e302e302e372f6362
             8a02 7231
             8b02 0780",
    );
    assert_eq!(register(invoke.encode()).encode(false), Some(expected));
}

/// #3098: a motion event, once and without a location: its members are tagged one lower
/// than an area event's, and the intervals between reports are left out.
#[test]
fn a_one_time_motion_event_invoke_leaves_the_intervals_out() {
    let mut invoke = invoke_of(
        Trigger::Motion(500),
        Reporting {
            one_time: true,
            minimum_interval: Some(10),
            maximum_interval: Some(300),
            sampling_interval: Some(5),
            duration: None,
            location: false,
        },
    );
    invoke.allowed_area = vec![Area {
        area_type: AreaType::Ncgi,
        identification: unhex("00f110 12345678"),
        extension: Some(0x90),
    }];
    invoke.report_outside = Some(true);
    let expected = unhex(
        "30 48
           8001 00
           8105 040a000007
           a6 0a  8002 01f4  8101 00  8401 05
           8702 0a1b
           8812 687474703a2f2f31302e302e302e372f6362
           8a02 7231
           af11 300f 800103 8107 00f11012345678 8201 90
           9001 01",
    );
    let got = invoke.encode();
    assert_eq!(got.len(), expected.len());
    assert_eq!(got, expected);
}

/// The leaving and inside events have bits 2 and 3 of `DeferredLocationEventType`.
#[test]
fn each_area_event_has_its_bit() {
    let area = |t: fn(Vec<Area>) -> Trigger| invoke_of(t(vec![]), Reporting::default()).encode();
    let has = |octets: &[u8], bits: &[u8]| octets.windows(bits.len()).any(|w| w == bits);
    assert!(has(&area(Trigger::EnteringArea), &[0x80, 2, 6, 0x40]));
    assert!(has(&area(Trigger::LeavingArea), &[0x80, 2, 5, 0x20]));
    assert!(has(&area(Trigger::InsideArea), &[0x80, 2, 4, 0x10]));
}

/// TS 24.571 §5.3.1: a component of more than 255 octets goes in the ExtendedFacility
/// IE, with an empty Facility IE, and only to a UE that supports it.
#[test]
fn a_long_component_needs_the_extended_facility_ie() {
    // The parameter is 4 octets longer than its content; the component adds 6 and 3.
    for (content, fits) in [(243, true), (244, false)] {
        let mut parameter = Vec::new();
        put(&mut parameter, SEQUENCE, &vec![0x05; content]);
        let message = register(parameter);
        let short = message.encode(false);
        assert_eq!(short.is_some(), fits, "{content}");
        let long = message.encode(true).expect("the UE supports it");
        assert_eq!(Message::decode(&long).as_ref(), Ok(&message), "{content}");
        if fits {
            assert_eq!(short.as_deref(), Some(&long[..]));
            assert_eq!(long[2..4], [0x1c, 255]);
        } else {
            assert_eq!(long[2..7], [0x1c, 0, 0xf1, 1, 0], "{:x?}", &long[..8]);
        }
    }
}

#[test]
fn integers_and_long_lengths_round_trip() {
    for (value, octets) in [
        (0, "00"),
        (127, "7f"),
        (128, "0080"),
        (300, "012c"),
        (8_640_000, "0083d600"),
        (-1, "ff"),
        (-129, "ff7f"),
    ] {
        let mut out = Vec::new();
        put_int(&mut out, INTEGER, value);
        assert_eq!(out[2..], unhex(octets), "{value}");
        assert_eq!(int(&out[2..]), Ok(value));
    }
    for len in [0, 127, 128, 255, 256, 65_536] {
        let mut out = Vec::new();
        put(&mut out, SEQUENCE, &vec![0; len]);
        assert_eq!(next(&out).map(|(_, v, r)| (v.len(), r.len())), Ok((len, 0)));
    }
}

/// #3098: the UE's answers and its event report, as a UE sends them.
#[test]
fn the_messages_of_a_ue_are_read() {
    let answer = |octets: &str| Message::decode(&unhex(octets)).unwrap();
    let accepted = answer("ab 2a 1c 05 a203 020101");
    assert_eq!(accepted.kind, MessageType::ReleaseComplete);
    assert_eq!(accepted.transaction.value, 2);
    assert!(accepted.transaction.to_originator);
    let result = |result| Some(Component::ReturnResult { id: 1, result });
    assert_eq!(accepted.component, result(None));
    // With the empty result spelled out, and after a Cause IE.
    assert_eq!(
        answer("ab 2a 08 02 e090 1c 0c a20a 020101 3005 02016c 3000").component,
        result(Some((108, vec![0x30, 0])))
    );
    assert_eq!(
        answer("ab 2a 1c 08 a306 020101 020115").component,
        Some(Component::ReturnError { id: 1, error: 21 })
    );
    assert_eq!(
        answer("ab 2a 1c 08 a406 020101 810101").component,
        Some(Component::Reject {
            id: Some(1),
            problem: UNRECOGNIZED_OPERATION
        })
    );
    assert_eq!(
        answer("ab 2a 1c 07 a405 0500 800102").component,
        Some(Component::Reject {
            id: None,
            problem: Problem::General(2)
        })
    );
    assert_eq!(answer("ab 2a").component, None);

    // A report with an SS version, a linked ID and members that the LMF does not use.
    let report = answer(
        "0b fb 1c 26 a124 020105 800101 02016b
           3019 800104 81020a1b 8209 687474703a2f2f612f 83020780 870102
         7f 01 00",
    );
    let Some(Component::Invoke {
        id: 5,
        operation: operation::EVENT_REPORT,
        parameter,
    }) = report.component
    else {
        panic!("{report:?}");
    };
    assert_eq!(
        decode_event_report(&parameter),
        Ok(EventReport {
            event: EventType::Motion,
            reference: vec![0x0a, 0x1b],
            hgmlc_uri: "http://a/".to_string(),
            termination: Some(TerminationCause::Normal),
        })
    );
    // The same in the indefinite form.
    let parameter = unhex("3080 800104 81020a1b 8209 687474703a2f2f612f 0000");
    assert_eq!(
        decode_event_report(&parameter).map(|r| r.event),
        Ok(EventType::Motion)
    );
}

#[test]
fn an_argument_that_cannot_be_used_has_its_error() {
    let uri = "8209 687474703a2f2f612f";
    let report = |members: &str| {
        let mut parameter = Vec::new();
        put(&mut parameter, SEQUENCE, &unhex(members));
        decode_event_report(&parameter)
    };
    let missing = Err(Some(error_code::DATA_MISSING));
    assert_eq!(report("800104 81020a1b"), missing);
    assert_eq!(report(&format!("800104 {uri}")), missing);
    assert_eq!(report(&format!("81020a1b {uri}")), missing);
    assert_eq!(
        report(&format!("800104 81020a1b {uri} 870109")),
        Err(Some(error_code::UNEXPECTED_DATA_VALUE))
    );
    assert_eq!(
        report(&format!("800109 81020a1b {uri}")).map(|r| r.event),
        Ok(EventType::Other(9))
    );
    assert_eq!(decode_event_report(&unhex("0400")), Err(None));
    assert_eq!(decode_event_report(&[]), Err(None));
    assert_eq!(report("800104 81020a1b 8201ff"), Err(None), "not UTF-8");
}

/// No octets of a UE can stop the LMF or keep it busy.
#[test]
fn malformed_messages_are_errors() {
    for octets in [
        "",
        "0b",
        "0c3b",
        "0b3f",
        "0b3b1c",
        "0b3b1c05a1",
        "0b3bf100",
        "0b3bf1ffff00",
        "0b3b1c02a180",
        "0b3b1c03a18202",
        "0b3b1c06a185ffffffffff",
        "0b3b1c04a1020201",
        "0b3b1c021f01",
    ] {
        assert!(Message::decode(&unhex(octets)).is_err(), "{octets}");
    }
    // Nested values of indefinite length end at a depth.
    assert!(next(&[0x30, 0x80].repeat(30_000)).is_err());
    let nested = [[0x30, 0x80].repeat(8), vec![0; 16]].concat();
    assert_eq!(
        next(&nested).map(|(_, v, r)| (v.len(), r.len())),
        Ok((28, 0))
    );
}

proptest::proptest! {
    #[test]
    fn any_octets_are_read_or_refused(octets in proptest::collection::vec(0u8.., 0..300)) {
        let _ = Message::decode(&octets);
        let _ = decode_event_report(&octets);
        let _ = decode_cancel(&octets);
    }
}

/// `GSN-Address` of the H-GMLC's callback URI.
#[test]
fn the_address_of_the_hgmlc_is_that_in_its_uri() {
    assert_eq!(gsn_address("http://10.0.0.7:8080/x"), [4, 10, 0, 0, 7]);
    assert_eq!(gsn_address("https://gmlc.example/x"), [4, 0, 0, 0, 0]);
    let v6 = gsn_address("http://[2001:db8::1]:80/x");
    assert_eq!((v6.len(), v6[0], v6[1], v6[16]), (17, 0x50, 0x20, 1));
}
