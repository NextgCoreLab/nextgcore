//! Deferred location for area and motion events (#3098; TS 23.273 §6.3.1 steps 16 to 31,
//! §6.3.2).
//!
//! The UE watches for the event. The LMF tells it what to watch for with an LCS
//! Periodic-Triggered Invoke, which goes to the UE through its serving AMF, and the
//! activation succeeds only when the UE accepts it. The UE then sends an event report
//! for each event. The LMF acknowledges it, positions the UE when a location is needed,
//! and notifies the H-GMLC. The messages are those of [`crate::lcs_ss`].

use std::time::Duration;

use nextgcore_sbi::callback::CallbackUri;
use nextgcore_sbi::message::SbiResponse;

use crate::context::{lmf_self, LdrContext, NotifyOwner};
use crate::lcs_ss::{
    self, error_code, operation, Area, AreaType, Component, EventType, Message, MessageType,
    Problem, TerminationCause, Transaction, Trigger, TriggeredInvoke,
};
use crate::namf_client::{self, N1Class, TransferOutcome};
use crate::nlmf::{self, cause, ldr_type, reported_event_type, termination_cause, InputData};
use crate::problem;

/// How long the UE has to answer the invoke: the low end of T(LCSN), 10 s to 20 s
/// (TS 24.080 §4.2), because the consumer waits as well.
const INVOKE_WAIT: Duration = Duration::from_secs(10);

/// The invoke ID of the one component in each message to the UE.
const INVOKE_ID: i64 = 1;

/// How long after the reporting duration the UE's last report is still taken.
const DURATION_GRACE: Duration = Duration::from_secs(60);

/// What the LMF keeps to handle the UE's reports of a deferred location.
#[derive(Debug, Clone)]
pub struct EventSession {
    pub ue_context_id: String,
    /// The LDR reference as the UE sends it (`referenceNumberExt`).
    pub reference: Vec<u8>,
    /// The event asked for.
    pub event: EventType,
    pub one_time: bool,
    pub duration: Option<Duration>,
    /// Whether each report needs a location.
    pub location: bool,
    /// What each positioning is made for ([`crate::report_request`]).
    pub request: InputData,
}

/// An area or motion event request that has been checked.
pub struct Plan {
    pub session: EventSession,
    /// The argument for the UE, without the routing identifier.
    invoke: TriggeredInvoke,
    extended_facility: bool,
}

/// Whether the UE has to watch for the events of `ldr_type`.
pub fn is_ue_event(ldr_type: &str) -> bool {
    event_type_of(ldr_type).is_some()
}

fn event_type_of(ldr_type: &str) -> Option<EventType> {
    match ldr_type {
        ldr_type::ENTERING_INTO_AREA => Some(EventType::EnteringArea),
        ldr_type::LEAVING_FROM_AREA => Some(EventType::LeavingArea),
        ldr_type::BEING_INSIDE_AREA => Some(EventType::InsideArea),
        ldr_type::MOTION => Some(EventType::Motion),
        _ => None,
    }
}

/// The octets of an `LdrReference`, which is written in hexadecimal digits (TS 29.572
/// §6.1.6.3.2). Another text is taken as it is, up to the 255 octets that fit.
fn reference_octets(reference: &str) -> Option<Vec<u8>> {
    let octets = hex_octets(reference).unwrap_or_else(|| reference.as_bytes().to_vec());
    (1..=255).contains(&octets.len()).then_some(octets)
}

fn hex_octets(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// Check the area or motion event request `input`, which asks for `event`.
pub fn plan(input: &InputData, ldr_type: &str) -> Result<Plan, Box<SbiResponse>> {
    let missing = |what: &str| {
        let detail = format!("ldrType {ldr_type} requires {what}");
        Box::new(problem(400, cause::MANDATORY_IE_MISSING, &detail))
    };
    let incorrect = |detail: &str| Box::new(problem(400, cause::MANDATORY_IE_INCORRECT, detail));

    let event = event_type_of(ldr_type).ok_or_else(|| incorrect("not an area or motion event"))?;
    let reference = input
        .ldr_reference
        .as_deref()
        .ok_or_else(|| missing("ldrReference"))?;
    let reference = reference_octets(reference)
        .ok_or_else(|| incorrect("ldrReference has not 1 to 255 octets"))?;
    let hgmlc_uri = input
        .hgmlc_call_back_uri
        .clone()
        .ok_or_else(|| missing("hgmlcCallBackURI"))?;
    CallbackUri::new(&hgmlc_uri)
        .map_err(|why| incorrect(&format!("hgmlcCallBackURI is {}", why.reason())))?;
    let ue_context_id = input
        .supi
        .clone()
        .or_else(|| input.gpsi.clone())
        .or_else(|| input.pei.clone())
        .ok_or_else(|| missing("supi, gpsi or pei"))?;
    if input.ue_unaware() {
        return Err(Box::new(problem(
            403,
            cause::PAGING_NOT_ALLOWED,
            "the UE itself watches for area and motion events (ueUnawareInd)",
        )));
    }

    let (trigger, info) = if event == EventType::Motion {
        let motion = input
            .motion_event_info
            .as_ref()
            .ok_or_else(|| missing("motionEventInfo"))?;
        if !(1..=10_000).contains(&motion.linear_distance) {
            return Err(incorrect("linearDistance is not 1 to 10000"));
        }
        (Trigger::Motion(motion.linear_distance), &motion.reporting)
    } else {
        let area = input
            .area_event_info
            .as_ref()
            .ok_or_else(|| missing("areaEventInfo"))?;
        let areas = areas(&area.area_definition)
            .ok_or_else(|| incorrect("areaEventInfo.areaDefinition is not valid"))?;
        let trigger = match event {
            EventType::EnteringArea => Trigger::EnteringArea(areas),
            EventType::LeavingArea => Trigger::LeavingArea(areas),
            _ => Trigger::InsideArea(areas),
        };
        (trigger, &area.reporting)
    };
    for (name, value, max) in [
        ("minimumInterval", info.minimum_interval, 32_767),
        ("maximumInterval", info.maximum_interval, 86_400),
        ("samplingInterval", info.sampling_interval, 3_600),
        ("reportingDuration", info.reporting_duration, 8_640_000),
    ] {
        if value.is_some_and(|v| !(1..=max).contains(&v)) {
            return Err(incorrect(&format!("{name} is not 1 to {max}")));
        }
    }
    let one_time = match info.occurrence_info.as_deref() {
        Some("ONE_TIME_EVENT") => true,
        Some("MULTIPLE_TIME_EVENT") | None => false,
        Some(_) => return Err(incorrect("an unknown occurrenceInfo")),
    };
    let location = info.reporting_location_req.unwrap_or(true);

    let allowed_area = match input.evt_rpt_allowed_areas.as_deref() {
        None => Vec::new(),
        Some(list) => areas(list).ok_or_else(|| incorrect("evtRptAllowedAreas is not valid"))?,
    };
    let report_outside = match input.reporting_ind.as_deref() {
        // Without areas there is nothing to be inside or outside of.
        _ if allowed_area.is_empty() => None,
        None => None,
        Some("INSIDE_REPORTING") => Some(false),
        Some("OUTSIDE_REPORTING") => Some(true),
        Some(_) => return Err(incorrect("an unknown reportingInd")),
    };
    let access_types = input.reporting_access_types.as_deref().unwrap_or_default();
    let access_types = access_types
        .iter()
        .map(|t| access_type_bit(t))
        .collect::<Option<Vec<u8>>>()
        .ok_or_else(|| incorrect("an unknown value in reportingAccessTypes"))?;

    // The response time of the request is not that of the reports ("responseTime [is]
    // not applicable in LCS-QoS", TS 24.080 §4.4.2).
    let mut request = crate::report_request(input);
    request.max_resp_time = None;
    if let Some(qos) = request.location_qos.as_mut() {
        qos.response_time = None;
    }
    let duration = info
        .reporting_duration
        .map(|s| Duration::from_secs(u64::from(s)));
    Ok(Plan {
        session: EventSession {
            ue_context_id,
            reference: reference.clone(),
            event,
            one_time,
            duration,
            location,
            request,
        },
        invoke: TriggeredInvoke {
            trigger,
            reporting: lcs_ss::Reporting {
                one_time,
                minimum_interval: info.minimum_interval,
                maximum_interval: info.maximum_interval,
                sampling_interval: info.sampling_interval,
                duration: info.reporting_duration,
                location,
            },
            reference,
            hgmlc_uri,
            routing_identifier: Vec::new(),
            access_types,
            allowed_area,
            report_outside,
        },
        extended_facility: input.extended_facility_ind == Some(true),
    })
}

/// The bit of a `ReportingAccessType` in `ReportingAccessTypes`.
fn access_type_bit(access_type: &str) -> Option<u8> {
    [
        "NR",
        "EUTRA_CONNECTED_TO_5GC",
        "NON_3GPP_CONNECTED_TO_5GC",
        "EUTRA_CONNECTED_TO_EPC",
        "NR_LEO",
        "NR_MEO",
        "NR_GEO",
        "NR_OTHER_SAT",
    ]
    .iter()
    .position(|t| *t == access_type)
    .map(|bit| bit as u8)
}

/// The `AreaList` of 1 to 250 `ReportingArea`s. `None` when one of them is not valid.
fn areas(list: &[nlmf::ReportingArea]) -> Option<Vec<Area>> {
    if !(1..=250).contains(&list.len()) {
        return None;
    }
    list.iter().map(area).collect()
}

fn area(area: &nlmf::ReportingArea) -> Option<Area> {
    let tracking_area = |area_type, octets| {
        let tai = area.tai.as_ref()?;
        let tac = hex_octets(&tai.tac).filter(|t| t.len() == octets)?;
        Some(Area {
            area_type,
            identification: [&plmn_octets(&tai.plmn_id)?[..], &tac].concat(),
            extension: None,
        })
    };
    match area.area_type.as_str() {
        "EPS_TRACKING_AREA_IDENTITY" => tracking_area(AreaType::TrackingArea, 2),
        "5GS_TRACKING_AREA_IDENTITY" => tracking_area(AreaType::TrackingArea5gs, 3),
        "E-UTRAN_CELL_GLOBAL_IDENTIFICATION" => {
            // 28 bits, the last in bit 5 of the last octet.
            let ecgi = area.ecgi.as_ref()?;
            let cell = Some(&ecgi.eutra_cell_id).filter(|c| c.len() == 7)?;
            let cell = hex_octets(&format!("{cell}0"))?;
            Some(Area {
                area_type: AreaType::Ecgi,
                identification: [&plmn_octets(&ecgi.plmn_id)?[..], &cell].concat(),
                extension: None,
            })
        }
        "NR_CELL_GLOBAL_IDENTITY" => {
            // 36 bits, the 4 last ones in the extension.
            let ncgi = area.ncgi.as_ref()?;
            let cell = Some(&ncgi.nr_cell_id).filter(|c| c.len() == 9)?;
            let cell = hex_octets(&format!("{cell}0"))?;
            Some(Area {
                area_type: AreaType::Ncgi,
                identification: [&plmn_octets(&ncgi.plmn_id)?[..], &cell[..4]].concat(),
                extension: Some(cell[4]),
            })
        }
        _ => None,
    }
}

/// The PLMN in the first 3 octets of an `AreaIdentification`.
fn plmn_octets(plmn: &nlmf::PlmnId) -> Option<[u8; 3]> {
    let digits = |text: &str| -> Option<Vec<u8>> {
        text.chars()
            .map(|c| c.to_digit(10).map(|d| d as u8))
            .collect()
    };
    let (mcc, mnc) = (digits(&plmn.mcc)?, digits(&plmn.mnc)?);
    if mcc.len() != 3 || !(2..=3).contains(&mnc.len()) {
        return None;
    }
    let mnc3 = mnc.get(2).copied().unwrap_or(0xf);
    Some([
        mcc[1] << 4 | mcc[0],
        mnc3 << 4 | mcc[2],
        mnc[1] << 4 | mnc[0],
    ])
}

/// The UE's answer to an invoke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvokeAnswer {
    Accepted,
    /// The UE does not support the operation.
    NotSupported,
    Refused,
}

/// Ends the wait for the UE's answer when it is dropped.
struct PendingInvoke(String);

impl Drop for PendingInvoke {
    fn drop(&mut self) {
        if let Ok(c) = lmf_self().read() {
            c.lcs_invoke_end(&self.0);
        }
    }
}

/// Send the invoke of `plan` to the UE and wait until it accepts it (TS 23.273 §6.3.1
/// steps 16 and 17). `Err` is the answer to the consumer.
pub async fn activate(input: &InputData, plan: &Plan) -> Result<(), Box<SbiResponse>> {
    let unreachable = |detail: &str| Box::new(problem(504, cause::UNREACHABLE_USER, detail));
    let ue = plan.session.ue_context_id.as_str();
    let amf = namf_client::discover_amf(input.amf_id.as_deref())
        .await
        .ok_or_else(|| unreachable("No serving AMF with namf-comm discoverable via the NRF"))?;
    if !namf_client::ensure_lcs_subscription(&amf, ue).await {
        // Neither the UE's answer nor its reports would arrive.
        return Err(unreachable(
            "The serving AMF did not accept the subscription to the UE's location services \
             messages",
        ));
    }

    // One routing identifier for the session (TS 24.571 §4.4): the AMF puts it in the
    // message as the immediate one, and the UE gets it as the deferred one.
    let corr = uuid::Uuid::new_v4().to_string();
    let begun = lmf_self()
        .read()
        .ok()
        .and_then(|c| c.lcs_invoke_begin(&corr, ue));
    let Some((ti, answer)) = begun else {
        return Err(Box::new(problem(
            403,
            cause::UNSPECIFIED,
            "too many activations are in progress for this UE",
        )));
    };
    let _pending = PendingInvoke(corr.clone());
    let transaction = Transaction {
        value: ti,
        to_originator: false,
    };
    let invoke = TriggeredInvoke {
        routing_identifier: corr.clone().into_bytes(),
        ..plan.invoke.clone()
    };
    let message = Message {
        kind: MessageType::Register,
        transaction,
        component: Some(Component::Invoke {
            id: INVOKE_ID,
            operation: operation::PERIODIC_TRIGGERED_INVOKE,
            parameter: invoke.encode(),
        }),
    };
    let Some(octets) = message.encode(plan.extended_facility) else {
        return Err(Box::new(problem(
            403,
            cause::UNSUPPORTED_BY_UE,
            "the event parameters need the ExtendedFacility IE, which the UE does not support",
        )));
    };

    let wait = input.max_resp_time.map_or(INVOKE_WAIT, |s| {
        INVOKE_WAIT.min(Duration::from_secs(u64::from(s)))
    });
    let deadline = tokio::time::Instant::now() + wait;
    let lmf_id = crate::own_lmf_id();
    match namf_client::send_n1_transfer(&amf, ue, &corr, &lmf_id, N1Class::Lcs, octets).await {
        TransferOutcome::Initiated => {}
        TransferOutcome::UeNotReachable => {
            return Err(unreachable(
                "The serving AMF reports the target UE is not reachable (UE_NOT_REACHABLE)",
            ))
        }
        TransferOutcome::Failed(e) => {
            return Err(unreachable(&format!(
                "N1N2MessageTransfer to the serving AMF failed: {e}"
            )))
        }
    }
    match tokio::time::timeout_at(deadline, answer).await {
        Ok(Ok(InvokeAnswer::Accepted)) => Ok(()),
        Ok(Ok(InvokeAnswer::NotSupported)) => Err(Box::new(problem(
            403,
            cause::UNSUPPORTED_BY_UE,
            "the UE does not support periodic or triggered location",
        ))),
        Ok(Ok(InvokeAnswer::Refused) | Err(_)) => Err(Box::new(problem(
            403,
            cause::UNSPECIFIED,
            "the UE refused the event",
        ))),
        Err(_) => {
            // "it may terminate the dialogue" (TS 24.571 §5.2.1.3.2).
            let release = Message {
                kind: MessageType::ReleaseComplete,
                transaction,
                component: None,
            };
            spawn_to_ue(ue, Some(&corr), &release);
            Err(unreachable("The UE did not answer the invoke in time"))
        }
    }
}

/// Send `message` to the UE in the background.
fn spawn_to_ue(ue: &str, corr: Option<&str>, message: &Message) {
    if let Some(octets) = message.encode(false) {
        let (ue, corr) = (ue.to_string(), corr.map(str::to_string));
        tokio::spawn(crate::send_n1_answers(ue, corr, N1Class::Lcs, vec![octets]));
    }
}

/// End the state of an LDR some time after its reporting duration, when the UE has
/// stopped to report by itself.
pub fn spawn_expiry(ldr: &LdrContext, activation: u64) -> Option<tokio::task::AbortHandle> {
    let duration = ldr.event.as_ref()?.duration?;
    let reference = ldr.ldr_reference.clone();
    let task = tokio::spawn(async move {
        tokio::time::sleep(duration + DURATION_GRACE).await;
        if let Ok(c) = lmf_self().read() {
            c.ldr_finish(&reference, activation);
        }
        log::info!("LDR [{reference}]: the reporting duration is over");
    });
    Some(task.abort_handle())
}

/// Act on a location services message of the UE that `owner`'s subscription is for.
pub fn handle_uplink(owner: &NotifyOwner, corr: Option<&str>, octets: &[u8]) -> SbiResponse {
    let Some(ue) = owner.ue_context_id.as_deref() else {
        return SbiResponse::no_content();
    };
    let message = match Message::decode(octets) {
        Ok(message) => message,
        Err(why) => {
            log::warn!("LCS message of a UE discarded: {why}");
            // A UE that waits for an answer gets one: "Badly Structured Component".
            if let Some(transaction) = Message::register_transaction(octets) {
                let reject = Component::Reject {
                    id: None,
                    problem: Problem::General(2),
                };
                spawn_to_ue(ue, corr, &release(transaction, Some(reject)));
            }
            return SbiResponse::no_content();
        }
    };
    match (message.kind, message.component) {
        (MessageType::ReleaseComplete, component) if message.transaction.to_originator => {
            let answer = match component {
                Some(Component::ReturnResult { .. }) => InvokeAnswer::Accepted,
                Some(
                    Component::ReturnError {
                        error: error_code::FACILITY_NOT_SUPPORTED,
                        ..
                    }
                    | Component::Reject {
                        problem: lcs_ss::UNRECOGNIZED_OPERATION,
                        ..
                    },
                ) => InvokeAnswer::NotSupported,
                other => {
                    log::info!("the UE refused the LCS Periodic-Triggered Invoke: {other:?}");
                    InvokeAnswer::Refused
                }
            };
            let taken = corr.is_some_and(|corr| {
                lmf_self()
                    .read()
                    .is_ok_and(|c| c.lcs_invoke_answer(corr, ue, message.transaction.value, answer))
            });
            if !taken {
                log::info!("LCS answer of a UE for no pending invoke: ignored");
            }
        }
        (
            MessageType::Register,
            Some(Component::Invoke {
                id,
                operation,
                parameter,
            }),
        ) if !message.transaction.to_originator => {
            let session = Dialogue {
                ue: ue.to_string(),
                corr: corr.map(str::to_string),
                transaction: message.transaction,
                id,
            };
            match operation {
                operation::EVENT_REPORT => session.event_report(&parameter),
                operation::MS_CANCEL_DEFERRED_LOCATION => session.cancel(&parameter),
                _ => session.refuse(lcs_ss::UNRECOGNIZED_OPERATION),
            }
        }
        (kind, _) => log::info!("LCS {kind:?} of a UE without a dialogue: ignored"),
    }
    SbiResponse::no_content()
}

/// The RELEASE COMPLETE that answers a REGISTER of the UE.
fn release(transaction: Transaction, component: Option<Component>) -> Message {
    Message {
        kind: MessageType::ReleaseComplete,
        transaction: transaction.answer(),
        component,
    }
}

/// An operation that a UE invoked, to be answered.
struct Dialogue {
    ue: String,
    corr: Option<String>,
    transaction: Transaction,
    id: i64,
}

impl Dialogue {
    fn answer(&self, component: Component) {
        let message = release(self.transaction, Some(component));
        spawn_to_ue(&self.ue, self.corr.as_deref(), &message);
    }

    fn refuse(&self, problem: Problem) {
        self.answer(Component::Reject {
            id: Some(self.id),
            problem,
        });
    }

    /// Answer an argument that cannot be used, or a session that is not known: "cannot
    /// identify the ongoing periodic or triggered location" (TS 24.571 §5.2.2.4.2).
    fn error(&self, error: Option<lcs_ss::ArgumentError>) {
        match error {
            Some(error) => self.answer(Component::ReturnError { id: self.id, error }),
            None => self.refuse(lcs_ss::MISTYPED_PARAMETER),
        }
    }

    fn result(&self, result: Option<(i64, Vec<u8>)>) {
        self.answer(Component::ReturnResult {
            id: self.id,
            result,
        });
    }

    /// This UE's LDR with that reference and H-GMLC, and the number of its activation.
    fn find(&self, reference: &[u8], hgmlc_uri: &str) -> Option<(u64, LdrContext, EventSession)> {
        let (activation, ldr) = lmf_self()
            .read()
            .ok()?
            .event_ldr_find(&self.ue, reference, hgmlc_uri)?;
        let session = ldr.event.clone()?;
        Some((activation, ldr, session))
    }

    /// The UE reports an event (TS 23.273 §6.3.1 steps 25 to 28).
    fn event_report(&self, parameter: &[u8]) {
        let report = match lcs_ss::decode_event_report(parameter) {
            Ok(report) => report,
            Err(error) => return self.error(error),
        };
        let unexpected = Some(error_code::UNEXPECTED_DATA_VALUE);
        let Some((activation, ldr, session)) = self.find(&report.reference, &report.hgmlc_uri)
        else {
            log::info!("LCS event report of a UE for no active LDR: refused");
            return self.error(unexpected);
        };
        let event = match report.event {
            EventType::Cancellation => {
                return if end(&ldr, activation) {
                    self.result(Some((
                        operation::EVENT_REPORT,
                        lcs_ss::event_report_result(false),
                    )));
                    notify_cancelled(ldr, session);
                } else {
                    self.error(unexpected);
                }
            }
            EventType::MaximumIntervalExpiration if !session.one_time => {
                reported_event_type::MAXIMUM_INTERVAL_EXPIRATION_EVENT
            }
            event if event == session.event => match event {
                EventType::EnteringArea => reported_event_type::ENTERING_AREA_EVENT,
                EventType::LeavingArea => reported_event_type::LEAVING_AREA_EVENT,
                EventType::InsideArea => reported_event_type::BEING_INSIDE_AREA_EVENT,
                _ => reported_event_type::MOTION_EVENT,
            },
            other => {
                log::info!(
                    "LDR [{}]: the UE reported {other:?}, which was not asked for: refused",
                    ldr.ldr_reference
                );
                return self.error(unexpected);
            }
        };
        let termination = match report.termination {
            Some(TerminationCause::Normal) => Some(termination_cause::NORMAL_TERMINATION),
            Some(TerminationCause::Network) => Some(termination_cause::TERMINATION_BY_NETWORK),
            Some(TerminationCause::Subscriber | TerminationCause::Ue) => {
                Some(termination_cause::TERMINATION_BY_UE)
            }
            None if session.one_time => Some(termination_cause::NORMAL_TERMINATION),
            None => None,
        };
        if termination.is_some() && !end(&ldr, activation) {
            // Cancelled, or ended by a repeated report, a moment ago.
            return self.error(unexpected);
        }
        // The acknowledgement comes before the positioning (steps 26 and 27).
        let tell_the_ue = termination.is_some() && report.termination.is_none();
        self.result(Some((
            operation::EVENT_REPORT,
            lcs_ss::event_report_result(tell_the_ue),
        )));
        log::info!("LDR [{}]: {event}", ldr.ldr_reference);
        tokio::spawn(notify(ldr, session, event, termination));
    }

    /// The UE cancels the reporting (TS 23.273 §6.3.2).
    fn cancel(&self, parameter: &[u8]) {
        let (reference, hgmlc_uri) = match lcs_ss::decode_cancel(parameter) {
            Ok(found) => found,
            Err(error) => return self.error(error),
        };
        match self.find(&reference, &hgmlc_uri) {
            Some((activation, ldr, session)) if end(&ldr, activation) => {
                self.result(None);
                notify_cancelled(ldr, session);
            }
            _ => self.error(Some(error_code::UNEXPECTED_DATA_VALUE)),
        }
    }
}

/// End the LDR. `false` when that activation of it has ended already.
fn end(ldr: &LdrContext, activation: u64) -> bool {
    lmf_self()
        .read()
        .is_ok_and(|c| c.ldr_end(&ldr.ldr_reference, activation))
}

fn notify_cancelled(ldr: LdrContext, mut session: EventSession) {
    log::info!("LDR [{}]: cancelled by the UE", ldr.ldr_reference);
    session.location = false;
    tokio::spawn(notify(
        ldr,
        session,
        reported_event_type::LOCATION_CANCELLATION_EVENT,
        Some(termination_cause::TERMINATION_BY_UE),
    ));
}

/// Position the UE when a location is needed, and notify the H-GMLC (steps 27 and 28).
/// The notification says what happened even when there is no location.
async fn notify(
    ldr: LdrContext,
    session: EventSession,
    event: &'static str,
    termination: Option<&'static str>,
) {
    let request = &session.request;
    let fix = if session.location {
        crate::run_periodic_positioning(request, Duration::MAX).await
    } else {
        None
    };
    let Some(uri) = ldr.hgmlc_callback_uri.as_deref() else {
        return;
    };
    let reference = &ldr.ldr_reference;
    let body = crate::build_event_notify(reference, event, request, fix.as_ref(), termination);
    if !crate::deliver_event_notify(uri, &body).await {
        log::warn!("LDR [{reference}]: the H-GMLC did not take the notification of {event}");
    }
}

#[cfg(test)]
#[path = "event_ldr_tests.rs"]
mod tests;
