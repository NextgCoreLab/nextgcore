//! The vectors of `vectors.txt`: decoded, compared field by field, and coded again to the same octets

use nextgcore_sms::address::{Address, NumberingPlan, TypeOfNumber};
use nextgcore_sms::cp::CpMessage;
use nextgcore_sms::rp::RpMessage;
use nextgcore_sms::time::{EnhancedPeriod, Timestamp, ValidityPeriod};
use nextgcore_sms::tpdu::{Carrier, Optional, Tpdu};
use nextgcore_sms::user_data::UserData;
use nextgcore_sms::Direction;

fn or_dash<T: ToString>(value: Option<T>) -> String {
    value.map_or("-".into(), |v| v.to_string())
}

fn address(a: &Address) -> String {
    let plan = match a.numbering_plan() {
        NumberingPlan::Unknown => 0,
        NumberingPlan::Isdn => 1,
        other => panic!("no vector has {other:?}"),
    };
    let ton = match a.type_of_number() {
        TypeOfNumber::Unknown => "unknown",
        TypeOfNumber::International => "international",
        TypeOfNumber::National => "national",
        TypeOfNumber::Alphanumeric => "alphanumeric",
        TypeOfNumber::Emergency => "emergency",
        other => panic!("no vector has {other:?}"),
    };
    let value = a.digits().or(a.septets().map(hex::encode)).unwrap();
    format!("{ton}/{plan}:{value}")
}

/// Read from the octets here, so that the calendar of the crate is compared with something
fn time(t: Timestamp) -> String {
    let [y, m, d, h, min, s, _] = t.octets().map(|o| format!("{:x}{:x}", o & 0xf, o >> 4));
    let zone = t.zone_quarters().unwrap();
    let utc = t.to_utc_seconds().unwrap();
    assert_eq!(Timestamp::from_utc_seconds(utc, zone), Ok(t));
    format!("20{y}-{m}-{d}T{h}:{min}:{s}/{zone}")
}

fn period(vp: Option<ValidityPeriod>) -> String {
    match vp {
        None => "-".into(),
        Some(ValidityPeriod::Relative(octet)) => format!("relative:{octet}"),
        Some(ValidityPeriod::Absolute(t)) => format!("absolute:{}", time(t)),
        Some(ValidityPeriod::Enhanced {
            single_shot: true,
            period:
                EnhancedPeriod::Time {
                    hours,
                    minutes,
                    seconds,
                },
        }) => format!("single-shot:{hours:02}:{minutes:02}:{seconds:02}"),
        Some(other) => panic!("no vector has {other:?}"),
    }
}

/// `unit` is the reading that the vector names
fn user_data(u: &UserData, unit: &str) -> String {
    let header = u.header().map(|h| {
        let elements = h.elements.iter();
        elements
            .map(|e| format!("{:02x}{:02x}{}", e.id, e.data.len(), hex::encode(&e.data)))
            .collect::<String>()
    });
    let text = match unit {
        "septets" => hex::encode(u.septets().unwrap()),
        "octets" => hex::encode(u.octets().unwrap()),
        "ucs2" => {
            let units = u.ucs2().unwrap().encode_utf16().collect::<Vec<_>>();
            units.iter().map(|c| format!("{c:04x}")).collect()
        }
        other => panic!("{other}"),
    };
    format!("udh={} {unit}={text}", or_dash(header))
}

fn optional(o: &Optional, unit: &str) -> String {
    format!(
        "pid={} dcs={} {}",
        or_dash(o.protocol_identifier),
        or_dash(o.data_coding_scheme),
        o.user_data
            .as_ref()
            .map_or("ud=-".into(), |u| user_data(u, unit))
    )
}

fn tpdu_fields(tpdu: &Tpdu, unit: &str) -> String {
    let bit = u8::from;
    match tpdu {
        Tpdu::Submit(t) => format!(
            "type=submit rd={} srr={} rp={} mr={} da={} pid={} dcs={} vp={} {}",
            bit(t.reject_duplicates),
            bit(t.status_report_request),
            bit(t.reply_path),
            t.message_reference,
            address(&t.destination),
            t.protocol_identifier,
            t.data_coding_scheme,
            period(t.validity_period),
            user_data(&t.user_data, unit)
        ),
        Tpdu::Deliver(t) => format!(
            "type=deliver mms={} lp={} sri={} rp={} oa={} pid={} dcs={} scts={} {}",
            bit(!t.more_messages),
            bit(t.loop_prevention),
            bit(t.status_report_indication),
            bit(t.reply_path),
            address(&t.originator),
            t.protocol_identifier,
            t.data_coding_scheme,
            time(t.time_stamp),
            user_data(&t.user_data, unit)
        ),
        Tpdu::DeliverReport(t) => format!(
            "type=deliver-report fcs={} {}",
            or_dash(t.failure_cause.map(|c| c.0)),
            optional(&t.optional, unit)
        ),
        Tpdu::SubmitReport(t) => format!(
            "type=submit-report fcs={} scts={} {}",
            or_dash(t.failure_cause.map(|c| c.0)),
            time(t.time_stamp.unwrap()),
            optional(&t.optional, unit)
        ),
        Tpdu::StatusReport(t) => format!(
            "type=status-report mms={} lp={} srq={} mr={} ra={} scts={} dt={} st={} {}",
            bit(!t.more_messages),
            bit(t.loop_prevention),
            bit(t.of_command),
            t.message_reference,
            address(&t.recipient),
            time(t.time_stamp),
            time(t.discharge_time),
            t.status.0,
            optional(&t.optional, unit)
        ),
    }
}

fn rp_fields(message: &RpMessage) -> String {
    let tpdu = |u: &Option<Vec<u8>>| or_dash(u.as_ref().map(hex::encode));
    match message {
        RpMessage::Data {
            reference,
            service_centre,
            user_data,
        } => format!(
            "type=data mr={reference} sc={} tpdu={}",
            address(service_centre),
            hex::encode(user_data)
        ),
        RpMessage::Ack {
            reference,
            user_data,
        } => format!("type=ack mr={reference} tpdu={}", tpdu(user_data)),
        RpMessage::Error {
            reference,
            cause,
            diagnostic,
            user_data,
        } => format!(
            "type=error mr={reference} cause={} diagnostic={} tpdu={}",
            cause.0,
            or_dash(*diagnostic),
            tpdu(user_data)
        ),
        RpMessage::Smma { reference } => format!("type=smma mr={reference}"),
    }
}

fn cp_fields(message: &CpMessage) -> String {
    let ti = format!(
        "flag={} ti={}",
        u8::from(message.ti().flag()),
        message.ti().value()
    );
    match message {
        CpMessage::Data { user_data, .. } => {
            format!("type=data {ti} rpdu={}", hex::encode(user_data))
        }
        CpMessage::Ack { .. } => format!("type=ack {ti}"),
        CpMessage::Error { cause, .. } => format!("type=error {ti} cause={}", cause.0),
    }
}

/// The fields and the octets of the message coded again, `None` if the decoder refuses it
fn decode(
    layer: &str,
    direction: Direction,
    octets: &[u8],
    unit: &str,
) -> Option<(String, Vec<u8>)> {
    let carrier = match layer {
        "cp" => {
            let message = CpMessage::decode(octets).ok()?;
            return Some((cp_fields(&message), message.encode().unwrap()));
        }
        "rp" => {
            let message = RpMessage::decode(direction, octets).ok()?;
            return Some((rp_fields(&message), message.encode(direction).unwrap()));
        }
        "tp-data" => Carrier::RpData,
        "tp-ack" => Carrier::RpAck,
        "tp-error" => Carrier::RpError,
        other => panic!("{other}"),
    };
    let tpdu = Tpdu::decode(direction, carrier, octets).ok()?;
    assert_eq!((tpdu.direction(), tpdu.carrier()), (direction, carrier));
    Some((tpdu_fields(&tpdu, unit), tpdu.encode().unwrap()))
}

#[test]
fn vectors() {
    let lines = include_str!("vectors.txt")
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let mut count = 0;
    for line in lines {
        let columns: Vec<&str> = line.split('|').map(str::trim).collect();
        let [name, _source, layer, direction, hex, fields] = columns[..] else {
            panic!("six columns expected: {line}");
        };
        let direction = match direction {
            "ms-n" => Direction::MsToNetwork,
            "n-ms" => Direction::NetworkToMs,
            other => panic!("{name}: {other}"),
        };
        let octets = hex::decode(hex.replace(' ', "")).unwrap();
        let unit = ["octets", "ucs2"]
            .into_iter()
            .find(|unit| fields.contains(&format!(" {unit}=")))
            .unwrap_or("septets");
        let decoded = decode(layer, direction, &octets, unit);
        let expected = (fields != "refused").then(|| (fields.to_string(), octets));
        assert_eq!(decoded, expected, "{name}");
        count += 1;
    }
    assert_eq!(count, 46, "vectors read");
}
