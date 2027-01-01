//! The delivery of the messages that wait (TS 23.502 §4.13.3.6), one after the other for each
//! receiver. The first one decides when the next attempt is, so the order holds.
//!
//! A message leaves the store when its receiver has it or refuses it, or when it is too old.
//! Its sender gets a status report then, if it wants one.
//!
//! No log line has a message, a part of one, or a number in it.

use crate::amf::NotNow;
use crate::messages::{Kind, Message};
use crate::metrics::DELIVERIES;
use crate::operations::Smsf;
use crate::relay::{address, time_stamp};
use crate::talk::{Open, Talk, SENT_AT_MOST};
use crate::udm::now;
use nextgcore_sms::cp::CpMessage;
use nextgcore_sms::rp::{Attempt, RpCause, RpMessage};
use nextgcore_sms::time::ValidityPeriod;
use nextgcore_sms::tpdu::{
    Carrier, Deliver, DeliverReport, FailureCause, Optional, Status, StatusReport, Submit, Tpdu,
};
use nextgcore_sms::Direction;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

const PERIOD: Duration = Duration::from_secs(1);

/// How many UEs are tried at the same time.
pub const AT_ONCE: usize = 256;

/// How often a busy UE is asked for again in one attempt.
const BUSY_MAX: usize = 15;

/// TP-Status "connection rejected by SME": a permanent error (TS 23.040 §9.2.3.15).
const REFUSED: Status = Status(0x42);

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Delivered,
    /// For good.
    Refused,
    /// The UE does not answer. What was the matter.
    NotReached(String),
    /// What was the matter.
    Failed(String),
}

fn failed(why: NotNow) -> Outcome {
    match why {
        NotNow::Busy => Outcome::Failed("the UE is busy".to_string()),
        NotNow::NotReached(why) => Outcome::NotReached(why),
        NotNow::Failed(why) => Outcome::Failed(why),
    }
}

/// Look every [`PERIOD`] for messages that are due or too old.
pub fn spawn(smsf: Arc<Smsf>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(PERIOD);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            smsf.deliver_due(now()).await;
        }
    })
}

impl Smsf {
    /// Try what is due at `now`, and end what is too old.
    pub async fn deliver_due(self: &Arc<Self>, now: i64) {
        for (id, message) in self.store.messages.too_old(now) {
            let talk = self.talks.of(&message.to);
            // Who delivers to this UE now looks at the age, too.
            if talk.try_claim() {
                // It can be over since the list was made.
                if self.store.messages.get(id).is_some() {
                    self.end(id, &message, Status::VALIDITY_PERIOD_EXPIRED)
                        .await;
                }
                self.end_order_if_idle(&message.to);
                self.release(&message.to, &talk);
            }
        }
        for supi in self.store.messages.due(now) {
            if self.attempts.available_permits() == 0 {
                break;
            }
            if self.may_receive(&supi) {
                self.deliver(&supi, false);
            }
        }
    }

    /// Whether `supi` is at this SMSF, with messages allowed. Otherwise they wait.
    fn may_receive(&self, supi: &str) -> bool {
        let ue = self.store.get(supi);
        ue.is_some_and(|ue| ue.management.mt && !ue.management.mt_barred)
    }

    /// Deliver what waits for `supi`, `early` also before the time of the next attempt. This
    /// does not wait for it.
    pub fn deliver(self: &Arc<Self>, supi: &str, early: bool) {
        let talk = self.talks.of(supi);
        if self.store.messages.count_for(supi) > 0 && talk.claim(early) {
            self.run(supi, talk, early);
        }
    }

    /// [`Self::deliver`] now, as `supi` is reported to be reachable. When nothing waits, this ends
    /// the order.
    pub fn is_back(self: &Arc<Self>, supi: &str) {
        let talk = self.talks.of(supi);
        if talk.claim_as_back() {
            self.run(supi, talk, true);
        }
    }

    fn release(self: &Arc<Self>, supi: &str, talk: &Arc<Talk>) {
        if let Some(early) = talk.release() {
            self.run(supi, talk.clone(), early);
        }
    }

    /// The caller has the claim. It ends with this, also when an attempt panics.
    fn run(self: &Arc<Self>, supi: &str, talk: Arc<Talk>, early: bool) {
        let (smsf, supi) = (self.clone(), supi.to_string());
        tokio::spawn(async move {
            let (this, to, with) = (smsf.clone(), supi.clone(), talk.clone());
            let done = tokio::spawn(async move { this.deliver_all(&to, &with, early).await });
            if done.await.is_err() {
                log::error!("The delivery to a UE has broken off");
            }
            smsf.end_order_if_idle(&supi);
            smsf.release(&supi, &talk);
        });
    }

    async fn deliver_all(self: &Arc<Self>, supi: &str, talk: &Talk, mut early: bool) {
        let mut is_reached = false;
        let mut was_there = false;
        while let Some((id, message)) = self.store.messages.first_for(supi) {
            let at = now();
            if message.ends_at <= at {
                self.end(id, &message, Status::VALIDITY_PERIOD_EXPIRED)
                    .await;
                continue;
            }
            if !(early || message.next_at <= at) || !self.may_receive(supi) {
                return;
            }
            let Ok(_permit) = self.attempts.acquire().await else {
                return;
            };
            let more = self.store.messages.count_for(supi) > 1;
            let outcome = match tpdu_of(&message, more) {
                Some(tpdu) => {
                    let reached = match is_reached {
                        true => Ok(()),
                        false => self.reach(supi).await,
                    };
                    match reached {
                        Ok(()) => {
                            was_there = true;
                            self.hand_over(supi, talk.open(), tpdu, !more).await
                        }
                        Err(why) => failed(why),
                    }
                }
                None => {
                    log::error!("A message that waits cannot be read. It is given up");
                    Outcome::Refused
                }
            };
            let is_absent = matches!(outcome, Outcome::NotReached(_));
            match outcome {
                Outcome::Delivered => {
                    is_reached = true;
                    early = true;
                    self.end(id, &message, Status::RECEIVED).await;
                }
                Outcome::Refused => {
                    early = true;
                    self.end(id, &message, REFUSED).await;
                }
                Outcome::NotReached(why) | Outcome::Failed(why) => {
                    log::info!("A message is not delivered now: {why}");
                    DELIVERIES.inc(&["failed"]);
                    // An attempt before its time leaves the next one where it is.
                    let was_due = message.next_at <= at;
                    if is_single_shot(&message) {
                        self.end(id, &message, Status::NO_RESPONSE).await;
                    } else if was_due && self.store.postpone(id, now()).await.is_err() {
                        log::error!("The next attempt for a message is not in the state file");
                    }
                    if is_absent {
                        self.order_reachability(supi, was_due).await;
                    } else if was_there {
                        talk.was_there();
                    }
                    return;
                }
            }
        }
    }

    async fn reach(&self, supi: &str) -> Result<(), NotNow> {
        for _ in 0..BUSY_MAX {
            let ue = self.store.get(supi).ok_or_else(gone)?;
            match self.amfs.reach(&ue.amf_id, supi).await {
                Err(NotNow::Busy) => tokio::time::sleep(self.timers.busy).await,
                done => return done,
            }
        }
        Err(NotNow::Busy)
    }

    /// Send a CP message to the UE, at the AMF that it has now. `is_last`: the SMSF has no
    /// other one for it.
    pub async fn send(&self, supi: &str, message: &CpMessage, is_last: bool) -> Result<(), NotNow> {
        let octets = message
            .encode()
            .map_err(|e| NotNow::Failed(format!("the CP message: {e}")))?;
        for _ in 0..BUSY_MAX {
            let ue = self.store.get(supi).ok_or_else(gone)?;
            let octets = octets.clone();
            match self.amfs.transfer(&ue.amf_id, supi, octets, is_last).await {
                Err(NotNow::Busy) => tokio::time::sleep(self.timers.busy).await,
                done => return done,
            }
        }
        Err(NotNow::Busy)
    }

    /// One RP-DATA to the UE, and what the UE says to it (TS 24.011 §5.3.2.2, §6.3.1).
    async fn hand_over(
        &self,
        supi: &str,
        mut open: Open<'_>,
        tpdu: Vec<u8>,
        is_last: bool,
    ) -> Outcome {
        let (ti, reference) = (open.ti, open.reference);
        let data = RpMessage::Data {
            reference,
            service_centre: self.service_centre.clone(),
            user_data: tpdu,
        };
        let user_data = match data.encode(Direction::NetworkToMs) {
            Ok(user_data) => user_data,
            Err(e) => {
                log::error!("A message that waits has no RP message: {e}. It is given up");
                return Outcome::Refused;
            }
        };
        let data = CpMessage::Data { ti, user_data };
        let until = Instant::now() + self.timers.tr1n;
        let mut event = None;
        for _ in 0..SENT_AT_MOST {
            if let Err(why) = self.send(supi, &data, false).await {
                return failed(why);
            }
            let acked_until = until.min(Instant::now() + self.timers.tc1);
            let got = tokio::time::timeout_at(acked_until, open.events.recv()).await;
            event = got.ok().flatten();
            if event.is_some() {
                break;
            }
        }
        // A CP-DATA without a CP-ACK before it is as good: the UE has the message.
        let Some(mut event) = event else {
            return Outcome::Failed("the UE sends no CP-ACK".to_string());
        };
        loop {
            match event {
                CpMessage::Data { user_data, .. } => {
                    let outcome = outcome_of(&user_data, reference);
                    let is_last = is_last && outcome.is_some();
                    // The UE sends it again if this does not come, and then gets another.
                    let _ = self.send(supi, &CpMessage::Ack { ti }, is_last).await;
                    if let Some(outcome) = outcome {
                        return outcome;
                    }
                }
                CpMessage::Error { cause, .. } => {
                    let cause = cause.effective().0;
                    return Outcome::Failed(format!("the UE answers CP-ERROR {cause}"));
                }
                CpMessage::Ack { .. } => {}
            }
            let next = tokio::time::timeout_at(until, open.events.recv()).await;
            let Ok(Some(next)) = next else {
                return Outcome::Failed("the UE sends no RP-ACK".to_string());
            };
            event = next;
        }
    }

    /// The message is delivered, refused or too old: `status` says which. The caller has the
    /// claim of its receiver.
    async fn end(self: &Arc<Self>, id: u64, message: &Message, status: Status) {
        DELIVERIES.inc(&[match status {
            Status::RECEIVED => "delivered",
            Status::VALIDITY_PERIOD_EXPIRED => "too_old",
            REFUSED => "refused",
            _ => "given_up",
        }]);
        // First the report: one too many is better than none.
        let report = report(message, status, now(), self.store.messages.limits());
        if let Some(report) = report {
            let to = report.to.clone();
            match self.store.take(report).await {
                Ok(_) => self.deliver(&to, false),
                Err(why) => log::warn!("A status report is lost: {why:?}"),
            }
        }
        if self.store.finish(id).await.is_err() {
            log::error!("A message that is over stays in the state file");
        }
    }
}

fn gone() -> NotNow {
    NotNow::Failed("the UE has no SMS any more".to_string())
}

/// What `rpdu` of the UE says to the RP-DATA with `reference`. `None`: nothing, as it is for
/// another one.
fn outcome_of(rpdu: &[u8], reference: u8) -> Option<Outcome> {
    match RpMessage::decode(Direction::MsToNetwork, rpdu) {
        Ok(RpMessage::Ack { reference: of, .. }) if of == reference => Some(Outcome::Delivered),
        Ok(RpMessage::Error {
            reference: of,
            cause,
            user_data,
            ..
        }) if of == reference => {
            let cause = cause.effective(Attempt::MobileTerminated);
            Some(if is_full(cause, user_data.as_deref()) {
                Outcome::Failed("the memory of the UE is full".to_string())
            } else {
                log::info!("A UE refuses a message with RP-ERROR {}", cause.0);
                Outcome::Refused
            })
        }
        Ok(_) => None,
        Err(fault) => {
            log::info!("An RP message of a UE cannot be read: {}", fault.error);
            None
        }
    }
}

/// Whether the UE has no room, by the RP cause or that of the SMS-DELIVER-REPORT.
fn is_full(cause: RpCause, report: Option<&[u8]>) -> bool {
    let carrier = Carrier::RpError;
    let report = report.and_then(|r| Tpdu::decode(Direction::MsToNetwork, carrier, r).ok());
    let failure = match report {
        Some(Tpdu::DeliverReport(DeliverReport { failure_cause, .. })) => failure_cause,
        _ => None,
    };
    cause == RpCause::MEMORY_CAPACITY_EXCEEDED
        || matches!(
            failure,
            Some(FailureCause::SIM_STORAGE_FULL | FailureCause::MEMORY_CAPACITY_EXCEEDED)
        )
}

fn submit_of(message: &Message) -> Option<Submit> {
    let decoded = Tpdu::decode(Direction::MsToNetwork, Carrier::RpData, &message.tpdu);
    match decoded {
        Ok(Tpdu::Submit(submit)) if message.kind == Kind::Submit => Some(submit),
        _ => None,
    }
}

/// The sender wants one attempt only (TS 23.040 §9.2.3.12.3).
fn is_single_shot(message: &Message) -> bool {
    let period = submit_of(message).and_then(|submit| submit.validity_period);
    matches!(
        period,
        Some(ValidityPeriod::Enhanced {
            single_shot: true,
            ..
        })
    )
}

/// The TPDU for the receiver. `more`: other messages wait for it.
fn tpdu_of(message: &Message, more: bool) -> Option<Vec<u8>> {
    let tpdu = match message.kind {
        Kind::Submit => {
            let submit = submit_of(message)?;
            let (_, number) = message.from.as_ref()?;
            Tpdu::Deliver(Deliver {
                more_messages: more,
                loop_prevention: false,
                status_report_indication: submit.status_report_request,
                reply_path: false,
                // An MSISDN has its country code.
                originator: address(&format!("+{number}")).ok()?,
                protocol_identifier: submit.protocol_identifier,
                data_coding_scheme: submit.data_coding_scheme,
                time_stamp: time_stamp(message.stored_at)?,
                user_data: submit.user_data,
            })
        }
        Kind::StatusReport => {
            let (direction, carrier) = (Direction::NetworkToMs, Carrier::RpData);
            match Tpdu::decode(direction, carrier, &message.tpdu).ok()? {
                Tpdu::StatusReport(report) => Tpdu::StatusReport(StatusReport {
                    more_messages: more,
                    ..report
                }),
                _ => return None,
            }
        }
    };
    tpdu.encode().ok()
}

/// The status report for the sender of `message`, if it wants one. A report has none.
fn report(
    message: &Message,
    status: Status,
    now: i64,
    limits: crate::messages::Limits,
) -> Option<Message> {
    let submit = submit_of(message).filter(|submit| submit.status_report_request)?;
    let (sender, _) = message.from.as_ref()?;
    let report = Tpdu::StatusReport(StatusReport {
        more_messages: false,
        loop_prevention: false,
        of_command: false,
        message_reference: submit.message_reference,
        recipient: submit.destination,
        time_stamp: time_stamp(message.stored_at)?,
        discharge_time: time_stamp(now)?,
        status,
        optional: Optional::default(),
    });
    Some(Message {
        kind: Kind::StatusReport,
        to: sender.clone(),
        from: None,
        tpdu: report.encode().ok()?,
        stored_at: now,
        ends_at: now + limits.default_validity,
        attempts: 0,
        next_at: now,
    })
}

#[cfg(test)]
#[path = "delivery_tests.rs"]
mod tests;
