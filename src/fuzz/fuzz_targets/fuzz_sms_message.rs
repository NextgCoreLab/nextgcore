//! Short message fuzzer
//!
//! Exercises the decoders of `nextgcore_sms` that read octets of a UE: the CP and RP layer
//! (TS 24.011) and the TPDUs (TS 23.040) in both directions, and after them every reader of a
//! decoded message. The first byte selects the layer, the direction and the carrier, the rest is
//! the input. Nothing may panic, and a message that can be coded again has to decode to the same.
//!
//! Run with: cargo +nightly fuzz run fuzz_sms_message

#![no_main]

use libfuzzer_sys::fuzz_target;
use nextgcore_sms::address::Address;
use nextgcore_sms::cp::CpMessage;
use nextgcore_sms::gsm7;
use nextgcore_sms::rp::RpMessage;
use nextgcore_sms::tpdu::{Carrier, Tpdu};
use nextgcore_sms::user_data::UserData;
use nextgcore_sms::Direction;

const CARRIERS: [Carrier; 3] = [Carrier::RpData, Carrier::RpAck, Carrier::RpError];

fn cp(direction: Direction, octets: &[u8]) {
    let Ok(message) = CpMessage::decode(octets) else {
        return;
    };
    let _ = format!("{message:?}");
    if let Ok(again) = message.encode() {
        assert_eq!(CpMessage::decode(&again).as_ref(), Ok(&message));
    }
    if let CpMessage::Data { user_data, .. } = message {
        rp(direction, &user_data);
    }
}

fn rp(direction: Direction, octets: &[u8]) {
    let Ok(message) = RpMessage::decode(direction, octets) else {
        return;
    };
    let _ = format!("{message:?}");
    if let Ok(again) = message.encode(direction) {
        assert_eq!(RpMessage::decode(direction, &again).as_ref(), Ok(&message));
    }
    match message {
        RpMessage::Data {
            service_centre,
            user_data,
            ..
        } => {
            read_address(&service_centre);
            tp(direction, Carrier::RpData, &user_data);
        }
        RpMessage::Ack {
            user_data: Some(t), ..
        } => tp(direction, Carrier::RpAck, &t),
        RpMessage::Error {
            user_data: Some(t), ..
        } => tp(direction, Carrier::RpError, &t),
        _ => {}
    }
}

fn tp(direction: Direction, carrier: Carrier, octets: &[u8]) {
    let Ok(tpdu) = Tpdu::decode(direction, carrier, octets) else {
        return;
    };
    let _ = format!("{tpdu:?}");
    match &tpdu {
        Tpdu::Submit(t) => {
            read_address(&t.destination);
            read_user_data(&t.user_data);
            let _ = t.validity_period.map(|p| p.duration());
        }
        Tpdu::Deliver(t) => {
            read_address(&t.originator);
            read_user_data(&t.user_data);
            let _ = t.time_stamp.to_utc_seconds();
        }
        Tpdu::StatusReport(t) => {
            read_address(&t.recipient);
            let _ = (
                t.time_stamp.to_utc_seconds(),
                t.discharge_time.to_utc_seconds(),
            );
            t.optional.user_data.iter().for_each(read_user_data);
        }
        Tpdu::DeliverReport(t) => t.optional.user_data.iter().for_each(read_user_data),
        Tpdu::SubmitReport(t) => t.optional.user_data.iter().for_each(read_user_data),
    }
    if let Ok(again) = tpdu.encode() {
        assert_eq!(Tpdu::decode(direction, carrier, &again), Ok(tpdu));
    }
}

fn read_address(address: &Address) {
    let _ = (address.digits(), address.septets());
}

fn read_user_data(user_data: &UserData) {
    // one reading, as TP-DCS says, and the decoder has checked its length
    assert_eq!(user_data.septets().is_ok(), user_data.in_septets());
    assert_eq!(user_data.octets().is_ok(), !user_data.in_septets());
    let _ = user_data.ucs2();
    if let Ok(septets) = user_data.septets() {
        let text = gsm7::decode(&septets);
        assert_eq!(gsm7::encode(&text).map(|s| gsm7::decode(&s)), Ok(text));
    }
    let _ = user_data.header().and_then(|h| h.concatenation());
}

fuzz_target!(|data: &[u8]| {
    if let Some((&sel, octets)) = data.split_first() {
        let direction = if sel & 1 == 0 {
            Direction::MsToNetwork
        } else {
            Direction::NetworkToMs
        };
        match usize::from(sel >> 1) % 5 {
            0 => cp(direction, octets),
            1 => rp(direction, octets),
            n => tp(direction, CARRIERS[n - 2], octets),
        }
    }
});
