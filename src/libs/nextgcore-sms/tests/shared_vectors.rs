//! `shared-vectors.txt` is the same file as in nextgsim, whose codec was written apart from this
//! one. Every vector is a whole CP message, so the payload container of a NAS transport message.
//! Each value of a line is compared with the decoded message, and the message is coded again.

use nextgcore_sms::address::{Address, TypeOfNumber};
use nextgcore_sms::cp::CpMessage;
use nextgcore_sms::rp::RpMessage;
use nextgcore_sms::time::{Timestamp, ValidityPeriod};
use nextgcore_sms::tpdu::{Carrier, Tpdu};
use nextgcore_sms::user_data::UserData;
use nextgcore_sms::Direction;
use std::collections::BTreeMap;

type Fields = BTreeMap<&'static str, String>;

/// Enough of the GSM 7 bit default alphabet for the vectors: these characters have their ASCII
/// codes (TS 23.038 clause 6.2.1), and three are in the extension table (clause 6.2.1.1)
fn text(septets: &[u8]) -> String {
    let mut out = String::new();
    let mut septets = septets.iter();
    while let Some(septet) = septets.next() {
        out.push(match septet {
            0x1b => match septets.next() {
                Some(0x28) => '{',
                Some(0x29) => '}',
                Some(0x65) => '€',
                other => panic!("no vector has {other:?} of the extension table"),
            },
            c if c.is_ascii_alphanumeric() => char::from(*c),
            c => panic!("no vector has {c:#x}"),
        });
    }
    out
}

fn address(a: &Address) -> String {
    match (a.digits(), a.type_of_number()) {
        (Some(digits), TypeOfNumber::International) => format!("+{digits}"),
        (Some(digits), _) => digits,
        (None, _) => text(&a.septets().unwrap()),
    }
}

fn time(t: Timestamp) -> String {
    let [y, m, d, h, min, s, _] = t.octets().map(|o| format!("{:x}{:x}", o & 0xf, o >> 4));
    let zone = t.zone_quarters().unwrap();
    let sign = if zone < 0 { '-' } else { '+' };
    let minutes = u32::from(zone.unsigned_abs()) * 15;
    let (hours, minutes) = (minutes / 60, minutes % 60);
    format!("20{y}-{m}-{d}T{h}:{min}:{s}{sign}{hours:02}:{minutes:02}")
}

fn user_data(u: &UserData, out: &mut Fields) {
    out.insert("tp_udl", u.length().to_string());
    let text = if u.in_septets() {
        text(&u.septets().unwrap())
    } else {
        u.ucs2().unwrap()
    };
    out.insert("text", text);
    if u.has_header() {
        let header = &u.raw()[..=usize::from(u.raw()[0])];
        out.insert("tp_udhi", "1".into());
        out.insert("udh", hex::encode(header));
    }
}

fn tpdu(t: &Tpdu, out: &mut Fields) {
    let bit = |b: bool| u8::from(b).to_string();
    let hex = |o: u8| format!("{o:02x}");
    match t {
        Tpdu::Submit(t) => {
            out.insert("tp", "submit".into());
            out.insert("tp_mr", t.message_reference.to_string());
            out.insert("tp_da", address(&t.destination));
            out.insert("tp_srr", bit(t.status_report_request));
            out.insert("tp_rd", bit(t.reject_duplicates));
            out.insert("tp_pid", hex(t.protocol_identifier));
            out.insert("tp_dcs", hex(t.data_coding_scheme));
            match t.validity_period {
                None => {}
                Some(ValidityPeriod::Relative(vp)) => {
                    out.insert("tp_vp_relative", vp.to_string());
                }
                Some(other) => panic!("no vector has {other:?}"),
            }
            user_data(&t.user_data, out);
        }
        Tpdu::Deliver(t) => {
            out.insert("tp", "deliver".into());
            out.insert("tp_oa", address(&t.originator));
            out.insert("tp_mms", bit(!t.more_messages));
            out.insert("tp_pid", hex(t.protocol_identifier));
            out.insert("tp_dcs", hex(t.data_coding_scheme));
            out.insert("tp_scts", time(t.time_stamp));
            user_data(&t.user_data, out);
        }
        Tpdu::StatusReport(t) => {
            out.insert("tp", "status-report".into());
            out.insert("tp_mr", t.message_reference.to_string());
            out.insert("tp_ra", address(&t.recipient));
            out.insert("tp_mms", bit(!t.more_messages));
            out.insert("tp_scts", time(t.time_stamp));
            out.insert("tp_dt", time(t.discharge_time));
            out.insert("tp_st", hex(t.status.0));
        }
        Tpdu::SubmitReport(t) => {
            out.insert("tp", "submit-report".into());
            out.insert("tp_pi", "00".into());
            assert_eq!(t.optional, Default::default(), "TP-PI 00");
            out.insert("tp_scts", time(t.time_stamp.unwrap()));
            if let Some(cause) = t.failure_cause {
                out.insert("tp_fcs", hex(cause.0));
            }
        }
        Tpdu::DeliverReport(t) => {
            out.insert("tp", "deliver-report".into());
            out.insert("tp_pi", "00".into());
            assert_eq!(t.optional, Default::default(), "TP-PI 00");
            if let Some(cause) = t.failure_cause {
                out.insert("tp_fcs", hex(cause.0));
            }
        }
    }
}

/// The values of all layers, and the octets after the same way back. `None` if a layer refuses.
fn decode(direction: Direction, octets: &[u8]) -> Option<(Fields, Vec<u8>)> {
    let mut out = Fields::new();
    let cp = CpMessage::decode(octets).ok()?;
    out.insert("ti", cp.ti().value().to_string());
    out.insert("ti_flag", u8::from(cp.ti().flag()).to_string());
    let (ti, rpdu) = match &cp {
        CpMessage::Ack { .. } => {
            out.insert("cp", "ack".into());
            return Some((out, cp.encode().unwrap()));
        }
        CpMessage::Error { cause, .. } => {
            out.insert("cp", "error".into());
            out.insert("cp_cause", cause.0.to_string());
            return Some((out, cp.encode().unwrap()));
        }
        CpMessage::Data { ti, user_data } => (*ti, user_data),
    };
    out.insert("cp", "data".into());
    let mut rp = RpMessage::decode(direction, rpdu).ok()?;
    out.insert("rp_mr", rp.reference().to_string());
    let carried = match &mut rp {
        RpMessage::Data {
            service_centre,
            user_data,
            ..
        } => {
            out.insert("rp", "data".into());
            out.insert("sc", address(service_centre));
            Some((Carrier::RpData, user_data))
        }
        RpMessage::Ack { user_data, .. } => {
            out.insert("rp", "ack".into());
            user_data.as_mut().map(|u| (Carrier::RpAck, u))
        }
        RpMessage::Error {
            cause, user_data, ..
        } => {
            out.insert("rp", "error".into());
            out.insert("rp_cause", cause.0.to_string());
            user_data.as_mut().map(|u| (Carrier::RpError, u))
        }
        RpMessage::Smma { .. } => {
            out.insert("rp", "smma".into());
            None
        }
    };
    if let Some((carrier, octets)) = carried {
        let t = Tpdu::decode(direction, carrier, octets).ok()?;
        tpdu(&t, &mut out);
        *octets = t.encode().unwrap();
    }
    let again = CpMessage::Data {
        ti,
        user_data: rp.encode(direction).unwrap(),
    };
    Some((out, again.encode().unwrap()))
}

#[test]
fn shared_vectors() {
    let lines = include_str!("shared-vectors.txt")
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let mut count = 0;
    for line in lines {
        let columns: Vec<&'static str> = line.splitn(5, '|').map(str::trim).collect();
        let [name, _source, direction, hex, values] = columns[..] else {
            panic!("five columns expected: {line}");
        };
        let direction = match direction {
            "ms-n" => Direction::MsToNetwork,
            "n-ms" => Direction::NetworkToMs,
            other => panic!("{name}: {other}"),
        };
        let octets = hex::decode(hex).unwrap();
        let decoded = decode(direction, &octets);
        count += 1;
        if name.starts_with("bad-") {
            assert_eq!(decoded, None, "{name}");
            continue;
        }
        let expected: Fields = values
            .split(';')
            .map(|pair| pair.trim().split_once('=').unwrap())
            .map(|(key, value)| (key, value.to_string()))
            .collect();
        assert_eq!(decoded, Some((expected, octets)), "{name}");
    }
    assert_eq!(count, 29, "vectors read");
}
