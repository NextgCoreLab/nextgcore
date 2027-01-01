//! The messages that a UE sends (TS 23.502 §4.13.3.3): each is acknowledged, read, stored for
//! its receiver, and answered with an RP-ACK or an RP-ERROR.
//!
//! No log line has a message, a part of one, or a number in it.

use crate::messages::{Kind, Message, NotTaken, Taken};
use crate::metrics::MESSAGES;
use crate::operations::Smsf;
use crate::service::UplinkSms;
use crate::store::UeContext;
use crate::talk::{Begun, SENT_AT_MOST};
use crate::udm::{now, Refusal};
use nextgcore_sbi::owner_binding::same_nf_instance_id;
use nextgcore_sms::address::{Address, NumberingPlan, TypeOfNumber};
use nextgcore_sms::cp::{CpMessage, TransactionId};
use nextgcore_sms::rp::{RpCause, RpMessage};
use nextgcore_sms::time::{Timestamp, ValidityPeriod};
use nextgcore_sms::tpdu::{failure_cause, Carrier, FailureCause, Submit, SubmitReport, Tpdu};
use nextgcore_sms::{Direction, SmsResult};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

/// The time to find the receiver at the UDM. The UE waits 35 to 45 s for the RP-ACK (TR1M).
const FIND_TIMEOUT: Duration = Duration::from_secs(5);

/// The UE has no context here, or another AMF asks.
#[derive(Debug, PartialEq, Eq)]
pub struct NoContext;

/// Why a message is not taken: the cause of the RP-ERROR, and that of the SMS-SUBMIT-REPORT in
/// it.
#[derive(Debug, PartialEq, Eq)]
struct Refused(RpCause, Option<FailureCause>);

/// The address of `number`: digits, international with a `+`.
pub fn address(number: &str) -> SmsResult<Address> {
    let (ton, digits) = match number.strip_prefix('+') {
        Some(digits) => (TypeOfNumber::International, digits),
        None => (TypeOfNumber::Unknown, number),
    };
    Address::from_digits(ton, NumberingPlan::Isdn, digits)
}

/// TP-SCTS of a message that was stored at `at`. The SMSF has no time zone: it is UTC.
pub fn time_stamp(at: i64) -> Option<Timestamp> {
    Timestamp::from_utc_seconds(at, 0).ok()
}

/// The protocol identifiers that are between an operator and the phone or the SIM, not between
/// two subscribers (TS 23.040 §9.2.3.9): short message type 0, device triggering, ANSI-136
/// R-DATA, data download to the phone, its de-personalization, and data download to the SIM.
fn is_for_operators(protocol_identifier: u8) -> bool {
    matches!(protocol_identifier, 0x40 | 0x48 | 0x7c..=0x7f)
}

/// When a message that came at `now` is too old, or `None` when it is so already.
fn end_of(period: Option<ValidityPeriod>, now: i64, default: i64, max: i64) -> Option<i64> {
    let ends_at = match period {
        Some(ValidityPeriod::Absolute(at)) => at.to_utc_seconds()?,
        period => match period.and_then(ValidityPeriod::duration) {
            Some(d) => now.saturating_add(i64::try_from(d.as_secs()).unwrap_or(max)),
            None => now + default,
        },
    };
    Some(ends_at.min(now + max)).filter(|at| *at > now)
}

impl Smsf {
    /// A CP message of a UE, from the AMF `caller`. What follows goes on after this returns:
    /// the answers to the UE are requests of their own.
    pub fn uplink(self: &Arc<Self>, sms: UplinkSms, caller: Option<&str>) -> Result<(), NoContext> {
        let UplinkSms { supi, message, .. } = sms;
        let ue = self.store.get(&supi).ok_or(NoContext)?;
        if caller.is_some_and(|c| !same_nf_instance_id(c, &ue.amf_id)) {
            return Err(NoContext);
        }
        let talk = self.talks.of(&supi);
        let answer = match CpMessage::decode(&message) {
            Err(fault) => {
                log::info!("A CP message of a UE cannot be read: {}", fault.error);
                fault
                    .answer
                    .map(|(ti, cause)| CpMessage::Error { ti, cause })
            }
            Ok(message) if message.ti().flag() => talk.take(message),
            Ok(CpMessage::Data { ti, user_data }) => match talk.begin(ti, &user_data) {
                Begun::New(acked) => {
                    let smsf = self.clone();
                    tokio::spawn(async move {
                        smsf.originated(supi, ti, user_data, acked).await;
                    });
                    return Ok(());
                }
                Begun::Repeated => Some(CpMessage::Ack { ti: ti.of_peer() }),
                Begun::TooMany => {
                    log::warn!("A message of a UE is not read: too many of it wait for that");
                    None
                }
            },
            Ok(message) => {
                talk.acked(message.ti());
                None
            }
        };
        if let Some(answer) = answer {
            let smsf = self.clone();
            tokio::spawn(async move {
                let _ = smsf.send(&supi, &answer, false).await;
            });
        }
        Ok(())
    }

    /// A transaction that the UE began, to its end.
    async fn originated(
        self: Arc<Self>,
        supi: String,
        ti: TransactionId,
        rpdu: Vec<u8>,
        acked: Arc<Notify>,
    ) {
        let talk = self.talks.of(&supi);
        let ti = ti.of_peer();
        if let Err(why) = self.send(&supi, &CpMessage::Ack { ti }, false).await {
            log::info!("The CP-ACK to a UE: {why:?}");
        }
        let answer = {
            let _storing = talk.storing.lock().await;
            self.answer(&supi, &rpdu).await
        };
        talk.is_read();
        let answer = answer.and_then(|answer| answer.encode(Direction::NetworkToMs).ok());
        if let Some(user_data) = answer {
            let data = CpMessage::Data { ti, user_data };
            for _ in 0..SENT_AT_MOST {
                let is_last = self.store.messages.count_for(&supi) == 0;
                if let Err(why) = self.send(&supi, &data, is_last).await {
                    log::info!("The answer to a message of a UE: {why:?}");
                }
                let acked = tokio::time::timeout(self.timers.tc1, acked.notified());
                if acked.await.is_ok() {
                    break;
                }
            }
        }
        talk.end(&acked);
        // It is there now, also if it was not at the last attempt.
        self.deliver(&supi, true);
    }

    /// The RP message that answers `rpdu`, if it needs an answer.
    async fn answer(self: &Arc<Self>, supi: &str, rpdu: &[u8]) -> Option<RpMessage> {
        let error = |reference, Refused(cause, failure_cause)| {
            MESSAGES.inc(&["refused"]);
            // Without a cause of its own there is no SMS-SUBMIT-REPORT.
            let report = failure_cause.and_then(|cause| report(Some(cause), now()));
            RpMessage::Error {
                reference,
                cause,
                diagnostic: None,
                user_data: report,
            }
        };
        match RpMessage::decode(Direction::MsToNetwork, rpdu) {
            Err(fault) => {
                log::info!("An RP message of a UE cannot be read: {}", fault.error);
                let (reference, cause) = fault.answer?;
                Some(error(reference, Refused(cause, None)))
            }
            Ok(RpMessage::Data {
                reference,
                user_data,
                ..
            }) => Some(match self.take(supi, user_data).await {
                Ok(stored_at) => RpMessage::Ack {
                    reference,
                    user_data: report(None, stored_at),
                },
                Err(refused) => error(reference, refused),
            }),
            // The UE has room for messages again. They are tried after this transaction.
            Ok(RpMessage::Smma { reference }) => Some(RpMessage::Ack {
                reference,
                user_data: None,
            }),
            // To nothing that the SMSF has sent in this transaction.
            Ok(RpMessage::Ack { .. } | RpMessage::Error { .. }) => None,
        }
    }

    /// Store the SMS-SUBMIT `tpdu` of `supi` for its receiver. When it was stored.
    async fn take(self: &Arc<Self>, supi: &str, tpdu: Vec<u8>) -> Result<i64, Refused> {
        let failed = || {
            let cause = Some(FailureCause::SC_SYSTEM_FAILURE);
            Refused(RpCause::TEMPORARY_FAILURE, cause)
        };
        let ue = self.store.get(supi).ok_or_else(failed)?;
        let number = may_send(&ue)?;
        let submit = match Tpdu::decode(Direction::MsToNetwork, Carrier::RpData, &tpdu) {
            Ok(Tpdu::Submit(submit)) => submit,
            Ok(_) => return Err(unreadable(FailureCause::TPDU_NOT_SUPPORTED)),
            Err(error) => {
                log::info!("A TPDU of a UE cannot be read: {error}");
                return Err(unreadable(failure_cause(error)));
            }
        };
        if is_for_operators(submit.protocol_identifier) {
            return Err(unreadable(FailureCause::PID_ERROR));
        }
        let now = now();
        let limits = self.store.messages.limits();
        let (default, max) = (limits.default_validity, limits.max_validity);
        let ends_at = end_of(submit.validity_period, now, default, max)
            .ok_or_else(|| unreadable(FailureCause::VP_NOT_SUPPORTED))?;
        let to = self.receiver_of(&submit).await?;
        let message = Message {
            kind: Kind::Submit,
            to: to.clone(),
            from: Some((supi.to_string(), number)),
            tpdu,
            stored_at: now,
            ends_at,
            attempts: 0,
            next_at: now,
        };
        match self.store.take(message).await {
            Ok(Taken::Stored(_)) => {
                MESSAGES.inc(&["stored"]);
                self.deliver(&to, false);
                Ok(now)
            }
            Ok(Taken::Repeated(stored_at)) => {
                MESSAGES.inc(&["repeated"]);
                Ok(stored_at)
            }
            Err(NotTaken::Full) => {
                log::warn!("A message is refused: too many wait already");
                Err(Refused(RpCause::CONGESTION, Some(FailureCause::SC_BUSY)))
            }
            Err(NotTaken::NotKept) => Err(failed()),
        }
    }

    async fn receiver_of(&self, submit: &Submit) -> Result<String, Refused> {
        let unknown = || {
            let cause = Some(FailureCause::INVALID_SME_ADDRESS);
            Refused(RpCause::UNASSIGNED_NUMBER, cause)
        };
        let number = submit.destination.digits().ok_or_else(unknown)?;
        // No other number can be a GPSI.
        if !(5..=15).contains(&number.len()) || !number.bytes().all(|b| b.is_ascii_digit()) {
            return Err(unknown());
        }
        let found = tokio::time::timeout(FIND_TIMEOUT, self.udm.receiver(&number)).await;
        let found = found.unwrap_or_else(|_| {
            let why = format!("no answer of the UDM in {FIND_TIMEOUT:?}");
            Err(Refusal::Unavailable(why))
        });
        match found {
            Ok(receiver) if receiver.is_elsewhere => {
                let cause = Some(FailureCause::NO_SC_SUBSCRIPTION);
                Err(Refused(RpCause::NETWORK_OUT_OF_ORDER, cause))
            }
            Ok(receiver) => Ok(receiver.supi),
            Err(Refusal::UnknownUser) => Err(unknown()),
            Err(Refusal::NotAllowed) => {
                let cause = Some(FailureCause::DESTINATION_BARRED);
                Err(Refused(RpCause::TRANSFER_REJECTED, cause))
            }
            Err(Refusal::Unavailable(why)) => {
                log::warn!("The receiver of a message is not found: {why}");
                let cause = Some(FailureCause::SC_SYSTEM_FAILURE);
                Err(Refused(RpCause::TEMPORARY_FAILURE, cause))
            }
        }
    }
}

/// The number of `ue`, if it may send.
fn may_send(ue: &UeContext) -> Result<String, Refused> {
    if !ue.management.mo {
        return Err(Refused(RpCause::FACILITY_NOT_SUBSCRIBED, None));
    }
    if ue.management.mo_barred {
        return Err(Refused(RpCause::CALL_BARRED, None));
    }
    let number = ue.gpsi.as_deref().and_then(|g| g.strip_prefix("msisdn-"));
    let none = Refused(RpCause::UNIDENTIFIED_SUBSCRIBER, None);
    number.map(str::to_string).ok_or(none)
}

fn unreadable(cause: FailureCause) -> Refused {
    Refused(RpCause::PROTOCOL_ERROR, Some(cause))
}

/// An SMS-SUBMIT-REPORT for a message that came at `at`.
fn report(failure_cause: Option<FailureCause>, at: i64) -> Option<Vec<u8>> {
    let report = SubmitReport {
        failure_cause,
        time_stamp: Some(time_stamp(at)?),
        ..SubmitReport::default()
    };
    Tpdu::SubmitReport(report).encode().ok()
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;
