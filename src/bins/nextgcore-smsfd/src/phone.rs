//! A UE with SMS, at the AMF of the stand-in.

use crate::operations::{Activated, Smsf};
use crate::service::{Access, Activation, UplinkSms};
use crate::stand_in::{StandIn, AMF_ID};
use nextgcore_sms::cp::{CpMessage, TransactionId};
use nextgcore_sms::rp::{RpCause, RpMessage};
use nextgcore_sms::tpdu::{Carrier, Submit, Tpdu};
use nextgcore_sms::user_data::UserData;
use nextgcore_sms::Direction;
use std::sync::Arc;

/// The sender in the tests, and the one receiver that the stand-in knows.
pub const ALICE: &str = "imsi-999700000000001";
pub const BOB: &str = "imsi-999700000000002";
pub const ALICE_NUMBER: &str = "491700000001";
pub const BOB_NUMBER: &str = "491700000002";

pub struct Phone<'a> {
    pub core: &'a StandIn,
    pub smsf: Arc<Smsf>,
    pub supi: &'static str,
}

pub fn submit(text: &str) -> Submit {
    let to = crate::relay::address(&format!("+{BOB_NUMBER}")).unwrap();
    Submit::new(7, to, 8, UserData::from_ucs2(None, text).unwrap())
}

pub fn rp_data(reference: u8, tpdu: &[u8]) -> RpMessage {
    RpMessage::Data {
        reference,
        service_centre: crate::relay::address("+491700000000").unwrap(),
        user_data: tpdu.to_vec(),
    }
}

pub fn ti(flag: bool, value: u8) -> TransactionId {
    TransactionId::new(flag, value).unwrap()
}

impl<'a> Phone<'a> {
    /// It is not switched on yet.
    pub fn new(core: &'a StandIn, smsf: &Arc<Smsf>, supi: &'static str) -> Self {
        let smsf = smsf.clone();
        Self { core, smsf, supi }
    }

    pub async fn switch_on(&self) {
        let number = match self.supi {
            ALICE => ALICE_NUMBER,
            _ => BOB_NUMBER,
        };
        let wanted = Activation {
            supi: self.supi.to_string(),
            gpsi: Some(format!("msisdn-{number}")),
            amf_id: AMF_ID.to_string(),
            access: Access::ThreeGpp,
            additional_access: None,
            sent: None,
        };
        let on = self.smsf.activate(wanted).await;
        assert!(matches!(
            on,
            Ok(Activated::Created { .. } | Activated::Updated { .. })
        ));
    }

    pub fn says_octets(&self, octets: Vec<u8>) {
        let sms = UplinkSms {
            supi: self.supi.to_string(),
            record_id: "1".to_string(),
            gpsi: None,
            access: None,
            message: octets.into(),
        };
        self.smsf.uplink(sms, None).expect("a context");
    }

    pub fn says(&self, message: &CpMessage) {
        self.says_octets(message.encode().unwrap());
    }

    pub fn says_rp(&self, ti: TransactionId, message: &RpMessage) {
        let user_data = message.encode(Direction::MsToNetwork).unwrap();
        self.says(&CpMessage::Data { ti, user_data });
    }

    pub async fn gets(&self) -> CpMessage {
        self.core.next_for(self.supi).await.0
    }

    /// The next message is a CP-ACK.
    pub async fn gets_ack(&self, ti: TransactionId) {
        assert!(self.gets().await == CpMessage::Ack { ti });
    }

    /// The next message is a CP-DATA. Its TI and its RP message.
    pub async fn gets_rp(&self) -> (TransactionId, RpMessage) {
        let CpMessage::Data { ti, user_data } = self.gets().await else {
            panic!("no CP-DATA");
        };
        let message = RpMessage::decode(Direction::NetworkToMs, &user_data);
        (ti, message.expect("an RP message"))
    }

    /// Send `tpdu` in the transaction `value`, up to the answer. The last CP-ACK is not sent.
    pub async fn sends(&self, value: u8, tpdu: &[u8]) -> RpMessage {
        self.says_rp(ti(false, value), &rp_data(value, tpdu));
        self.gets_ack(ti(true, value)).await;
        let (at, answer) = self.gets_rp().await;
        assert_eq!(at, ti(true, value));
        assert_eq!(answer.reference(), value);
        answer
    }

    /// [`Self::sends`] for a message that is taken, with the last CP-ACK.
    pub async fn sends_well(&self, value: u8, submit: Submit) {
        let tpdu = Tpdu::Submit(submit).encode().unwrap();
        let answer = self.sends(value, &tpdu).await;
        assert!(matches!(answer, RpMessage::Ack { .. }));
        let ti = ti(false, value);
        self.says(&CpMessage::Ack { ti });
    }

    /// The next message is an RP-DATA. Its TI, its reference and its TPDU.
    pub async fn is_offered(&self) -> (TransactionId, u8, Tpdu) {
        let (ti, message) = self.gets_rp().await;
        let RpMessage::Data {
            reference,
            user_data,
            ..
        } = message
        else {
            panic!("no RP-DATA");
        };
        let tpdu = Tpdu::decode(Direction::NetworkToMs, Carrier::RpData, &user_data);
        (ti, reference, tpdu.expect("a TPDU"))
    }

    /// Take the next message, up to the last CP-ACK.
    pub async fn takes(&self) -> Tpdu {
        let (ti, reference, tpdu) = self.is_offered().await;
        self.says(&CpMessage::Ack { ti: ti.of_peer() });
        let user_data = None;
        self.says_rp(
            ti.of_peer(),
            &RpMessage::Ack {
                reference,
                user_data,
            },
        );
        self.gets_ack(ti).await;
        tpdu
    }

    /// Answer the next message with an RP-ERROR.
    pub async fn refuses(&self, cause: RpCause) {
        let (ti, reference, _) = self.is_offered().await;
        self.says(&CpMessage::Ack { ti: ti.of_peer() });
        let error = RpMessage::Error {
            reference,
            cause,
            diagnostic: None,
            user_data: None,
        };
        self.says_rp(ti.of_peer(), &error);
        self.gets_ack(ti).await;
    }
}
