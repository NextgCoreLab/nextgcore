//! Transfer layer: the TPDUs of TS 23.040 clause 9.2.2
//!
//! SMS-COMMAND is not supported: [`Tpdu::decode`] refuses it, and [`failure_cause`] gives the
//! TP-Failure-Cause for the answer.

use crate::address::Address;
use crate::reader::Reader;
use crate::time::{Timestamp, ValidityPeriod};
use crate::user_data::{UserData, MAX_USER_DATA};
use crate::{Direction, SmsError, SmsResult};

// TP-Message-Type-Indicator
const DELIVER: u8 = 0b00;
const SUBMIT: u8 = 0b01;
const STATUS_REPORT: u8 = 0b10;

// First octet
const BIT2: u8 = 1 << 2;
const BIT3: u8 = 1 << 3;
const BIT5: u8 = 1 << 5;
const HEADER: u8 = 1 << 6;
const REPLY_PATH: u8 = 1 << 7;
/// Bits that a report leaves unused
const REPORT_UNUSED: u8 = 0b1011_1100;

// TP-Parameter-Indicator
const HAS_PID: u8 = 1;
const HAS_DCS: u8 = 1 << 1;
const HAS_USER_DATA: u8 = 1 << 2;
const PI_RESERVED: u8 = 0b0111_1000;
const PI_EXTENSION: u8 = 1 << 7;

/// The RP message that carries a TPDU. A report has one octet more in an RP-ERROR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    /// RP-DATA
    RpData,
    /// RP-ACK
    RpAck,
    /// RP-ERROR
    RpError,
}

/// TP-Failure-Cause (TS 23.040 clause 9.2.3.22)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FailureCause(pub u8);

impl FailureCause {
    /// Telematic interworking not supported
    pub const TELEMATIC_INTERWORKING_NOT_SUPPORTED: Self = Self(0x80);
    /// Short message type 0 not supported
    pub const TYPE_0_NOT_SUPPORTED: Self = Self(0x81);
    /// Cannot replace short message
    pub const CANNOT_REPLACE: Self = Self(0x82);
    /// Unspecified TP-PID error
    pub const PID_ERROR: Self = Self(0x8f);
    /// Data coding scheme (alphabet) not supported
    pub const ALPHABET_NOT_SUPPORTED: Self = Self(0x90);
    /// Message class not supported
    pub const MESSAGE_CLASS_NOT_SUPPORTED: Self = Self(0x91);
    /// Unspecified TP-DCS error
    pub const DCS_ERROR: Self = Self(0x9f);
    /// Command cannot be actioned
    pub const COMMAND_CANNOT_BE_ACTIONED: Self = Self(0xa0);
    /// Command unsupported
    pub const COMMAND_UNSUPPORTED: Self = Self(0xa1);
    /// Unspecified TP-Command error
    pub const COMMAND_ERROR: Self = Self(0xaf);
    /// TPDU not supported
    pub const TPDU_NOT_SUPPORTED: Self = Self(0xb0);
    /// SC busy
    pub const SC_BUSY: Self = Self(0xc0);
    /// No SC subscription
    pub const NO_SC_SUBSCRIPTION: Self = Self(0xc1);
    /// SC system failure
    pub const SC_SYSTEM_FAILURE: Self = Self(0xc2);
    /// Invalid SME address
    pub const INVALID_SME_ADDRESS: Self = Self(0xc3);
    /// Destination SME barred
    pub const DESTINATION_BARRED: Self = Self(0xc4);
    /// SM rejected, duplicate SM
    pub const DUPLICATE: Self = Self(0xc5);
    /// TP-VPF not supported
    pub const VPF_NOT_SUPPORTED: Self = Self(0xc6);
    /// TP-VP not supported
    pub const VP_NOT_SUPPORTED: Self = Self(0xc7);
    /// (U)SIM SMS storage full
    pub const SIM_STORAGE_FULL: Self = Self(0xd0);
    /// No SMS storage capability in (U)SIM
    pub const NO_SIM_STORAGE: Self = Self(0xd1);
    /// Error in MS
    pub const ERROR_IN_MS: Self = Self(0xd2);
    /// Memory capacity exceeded
    pub const MEMORY_CAPACITY_EXCEEDED: Self = Self(0xd3);
    /// (U)SIM application toolkit busy
    pub const SIM_TOOLKIT_BUSY: Self = Self(0xd4);
    /// (U)SIM data download error
    pub const SIM_DATA_DOWNLOAD_ERROR: Self = Self(0xd5);
    /// Unspecified error cause
    pub const UNSPECIFIED: Self = Self(0xff);

    /// The cause to act on: a reserved value counts as unspecified
    pub fn effective(self) -> Self {
        match self.0 {
            0x80..=0x82
            | 0x8f..=0x91
            | 0x9f..=0xa1
            | 0xaf
            | 0xb0
            | 0xc0..=0xc7
            | 0xd0..=0xd5
            | 0xe0..=0xff => self,
            _ => Self::UNSPECIFIED,
        }
    }
}

/// The TP-Failure-Cause that a service centre answers to a TPDU with this fault
pub fn failure_cause(error: SmsError) -> FailureCause {
    match error {
        SmsError::MessageType(_) => FailureCause::TPDU_NOT_SUPPORTED,
        SmsError::ValidityPeriod => FailureCause::VP_NOT_SUPPORTED,
        _ => FailureCause::UNSPECIFIED,
    }
}

/// TP-Status (TS 23.040 clause 9.2.3.15)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Status(pub u8);

impl Status {
    /// Received by the recipient
    pub const RECEIVED: Self = Self(0x00);
    /// Forwarded, the service centre cannot confirm the delivery
    pub const FORWARDED_UNCONFIRMED: Self = Self(0x01);
    /// Replaced by the service centre
    pub const REPLACED: Self = Self(0x02);
    /// Permanent error: the validity period expired
    pub const VALIDITY_PERIOD_EXPIRED: Self = Self(0x46);
    /// Temporary error, no more attempts: no response from the recipient
    pub const NO_RESPONSE: Self = Self(0x62);
    /// Temporary error, no more attempts: service rejected
    pub const SERVICE_REJECTED: Self = Self(0x63);

    /// The status to act on: a reserved value counts as service rejected
    pub fn effective(self) -> Self {
        match self.0 {
            0x00..=0x02
            | 0x10..=0x1f
            | 0x20..=0x25
            | 0x30..=0x3f
            | 0x40..=0x49
            | 0x50..=0x5f
            | 0x60..=0x65
            | 0x70..=0x7f => self,
            _ => Self::SERVICE_REJECTED,
        }
    }

    /// Whether the service centre goes on trying
    pub fn is_still_trying(self) -> bool {
        matches!(self.effective().0, 0x20..=0x3f)
    }
}

/// SMS-SUBMIT (clause 9.2.2.2)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submit {
    /// TP-Reject-Duplicates
    pub reject_duplicates: bool,
    /// TP-Status-Report-Request
    pub status_report_request: bool,
    /// TP-Reply-Path
    pub reply_path: bool,
    /// TP-Message-Reference
    pub message_reference: u8,
    /// TP-Destination-Address
    pub destination: Address,
    /// TP-Protocol-Identifier
    pub protocol_identifier: u8,
    /// TP-Data-Coding-Scheme (TS 23.038)
    pub data_coding_scheme: u8,
    /// TP-Validity-Period
    pub validity_period: Option<ValidityPeriod>,
    /// TP-User-Data
    pub user_data: UserData,
}

impl Submit {
    /// A message without any option
    pub fn new(
        message_reference: u8,
        destination: Address,
        data_coding_scheme: u8,
        user_data: UserData,
    ) -> Self {
        Self {
            reject_duplicates: false,
            status_report_request: false,
            reply_path: false,
            message_reference,
            destination,
            protocol_identifier: 0,
            data_coding_scheme,
            validity_period: None,
            user_data,
        }
    }

    fn encode(&self) -> SmsResult<Vec<u8>> {
        let mut out = vec![
            SUBMIT
                | flag(self.reject_duplicates, BIT2)
                | self.validity_period.map_or(0, ValidityPeriod::format) << 3
                | flag(self.status_report_request, BIT5)
                | flag(self.user_data.has_header(), HEADER)
                | flag(self.reply_path, REPLY_PATH),
            self.message_reference,
        ];
        self.destination
            .encode_tp(&mut out, "TP-Destination-Address")?;
        out.extend([self.protocol_identifier, self.data_coding_scheme]);
        if let Some(period) = self.validity_period {
            period.encode(&mut out)?;
        }
        self.user_data
            .encode(self.data_coding_scheme, &mut out, MAX_USER_DATA)?;
        Ok(out)
    }

    fn decode(first: u8, r: &mut Reader<'_>) -> SmsResult<Self> {
        let message_reference = r.octet("TP-Message-Reference")?;
        let destination = Address::decode_tp(r, "TP-Destination-Address")?;
        let protocol_identifier = r.octet("TP-Protocol-Identifier")?;
        let dcs = r.octet("TP-Data-Coding-Scheme")?;
        Ok(Self {
            reject_duplicates: first & BIT2 != 0,
            status_report_request: first & BIT5 != 0,
            reply_path: first & REPLY_PATH != 0,
            message_reference,
            destination,
            protocol_identifier,
            data_coding_scheme: dcs,
            validity_period: ValidityPeriod::decode(first >> 3 & 0x03, r)?,
            user_data: UserData::decode(dcs, r, first & HEADER != 0, MAX_USER_DATA, false)?,
        })
    }
}

/// SMS-DELIVER (clause 9.2.2.1)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deliver {
    /// More messages wait in the service centre. TP-More-Messages-to-Send is 0 in this case.
    pub more_messages: bool,
    /// TP-Loop-Prevention
    pub loop_prevention: bool,
    /// TP-Status-Report-Indication
    pub status_report_indication: bool,
    /// TP-Reply-Path
    pub reply_path: bool,
    /// TP-Originating-Address
    pub originator: Address,
    /// TP-Protocol-Identifier
    pub protocol_identifier: u8,
    /// TP-Data-Coding-Scheme (TS 23.038)
    pub data_coding_scheme: u8,
    /// TP-Service-Centre-Time-Stamp
    pub time_stamp: Timestamp,
    /// TP-User-Data
    pub user_data: UserData,
}

impl Deliver {
    /// A message without any option
    pub fn new(
        originator: Address,
        data_coding_scheme: u8,
        time_stamp: Timestamp,
        user_data: UserData,
    ) -> Self {
        Self {
            more_messages: false,
            loop_prevention: false,
            status_report_indication: false,
            reply_path: false,
            originator,
            protocol_identifier: 0,
            data_coding_scheme,
            time_stamp,
            user_data,
        }
    }

    fn encode(&self) -> SmsResult<Vec<u8>> {
        let mut out = vec![
            DELIVER
                | flag(!self.more_messages, BIT2)
                | flag(self.loop_prevention, BIT3)
                | flag(self.status_report_indication, BIT5)
                | flag(self.user_data.has_header(), HEADER)
                | flag(self.reply_path, REPLY_PATH),
        ];
        self.originator
            .encode_tp(&mut out, "TP-Originating-Address")?;
        out.extend([self.protocol_identifier, self.data_coding_scheme]);
        out.extend(self.time_stamp.octets());
        self.user_data
            .encode(self.data_coding_scheme, &mut out, MAX_USER_DATA)?;
        Ok(out)
    }

    fn decode(first: u8, r: &mut Reader<'_>) -> SmsResult<Self> {
        let originator = Address::decode_tp(r, "TP-Originating-Address")?;
        let protocol_identifier = r.octet("TP-Protocol-Identifier")?;
        let dcs = r.octet("TP-Data-Coding-Scheme")?;
        Ok(Self {
            more_messages: first & BIT2 == 0,
            loop_prevention: first & BIT3 != 0,
            status_report_indication: first & BIT5 != 0,
            reply_path: first & REPLY_PATH != 0,
            originator,
            protocol_identifier,
            data_coding_scheme: dcs,
            time_stamp: Timestamp::decode(r, "TP-Service-Centre-Time-Stamp")?,
            user_data: UserData::decode(dcs, r, first & HEADER != 0, MAX_USER_DATA, false)?,
        })
    }
}

/// The fields that TP-Parameter-Indicator announces (clause 9.2.3.27)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Optional {
    /// TP-Protocol-Identifier
    pub protocol_identifier: Option<u8>,
    /// TP-Data-Coding-Scheme (TS 23.038). If it is absent the user data is 7 bit text.
    pub data_coding_scheme: Option<u8>,
    /// TP-User-Data
    pub user_data: Option<UserData>,
}

impl Optional {
    fn has_header(&self) -> bool {
        self.user_data.as_ref().is_some_and(UserData::has_header)
    }

    /// An absent TP-DCS counts as 0, 7 bit text
    fn dcs(&self) -> u8 {
        self.data_coding_scheme.unwrap_or(0)
    }

    fn indicator(&self) -> u8 {
        flag(self.protocol_identifier.is_some(), HAS_PID)
            | flag(self.data_coding_scheme.is_some(), HAS_DCS)
            | flag(self.user_data.is_some(), HAS_USER_DATA)
    }

    /// The fields behind TP-Parameter-Indicator
    fn encode(&self, out: &mut Vec<u8>, max: usize) -> SmsResult<()> {
        out.extend(self.protocol_identifier);
        out.extend(self.data_coding_scheme);
        match &self.user_data {
            Some(user_data) => user_data.encode(self.dcs(), out, max),
            None => Ok(()),
        }
    }

    fn decode(
        indicator: Indicator,
        has_header: bool,
        r: &mut Reader<'_>,
        max: usize,
    ) -> SmsResult<Self> {
        let mut field = |bit, name| {
            (indicator.first & bit != 0)
                .then(|| r.octet(name))
                .transpose()
        };
        let protocol_identifier = field(HAS_PID, "TP-Protocol-Identifier")?;
        let data_coding_scheme = field(HAS_DCS, "TP-Data-Coding-Scheme")?;
        let user_data = (indicator.first & HAS_USER_DATA != 0)
            .then(|| {
                let dcs = data_coding_scheme.unwrap_or(0);
                UserData::decode(dcs, r, has_header, max, indicator.more)
            })
            .transpose()?;
        Ok(Self {
            protocol_identifier,
            data_coding_scheme,
            user_data,
        })
    }
}

/// TP-Parameter-Indicator as received
#[derive(Clone, Copy)]
struct Indicator {
    first: u8,
    /// Fields that are not known here follow the user data
    more: bool,
}

impl Indicator {
    fn decode(r: &mut Reader<'_>) -> SmsResult<Self> {
        const FIELD: &str = "TP-Parameter-Indicator";
        let first = r.octet(FIELD)?;
        let mut last = first;
        while last & PI_EXTENSION != 0 {
            last = r.octet(FIELD)?;
        }
        Ok(Self {
            first,
            more: first & (PI_RESERVED | PI_EXTENSION) != 0,
        })
    }
}

/// SMS-DELIVER-REPORT (clause 9.2.2.1a)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeliverReport {
    /// TP-Failure-Cause: present in an RP-ERROR, absent in an RP-ACK
    pub failure_cause: Option<FailureCause>,
    /// The optional fields
    pub optional: Optional,
}

/// SMS-SUBMIT-REPORT (clause 9.2.2.2a)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubmitReport {
    /// TP-Failure-Cause: present in an RP-ERROR, absent in an RP-ACK
    pub failure_cause: Option<FailureCause>,
    /// TP-Service-Centre-Time-Stamp. Mandatory: absent only in a received report that set unused
    /// bits, of which nothing but the failure is read.
    pub time_stamp: Option<Timestamp>,
    /// The optional fields
    pub optional: Optional,
}

/// The start of both reports: the cause of an RP-ERROR. `Err` has the result of a report with
/// unused bits set, whose other fields are not examined.
fn report_cause(
    first: u8,
    carrier: Carrier,
    r: &mut Reader<'_>,
) -> SmsResult<Result<Option<FailureCause>, FailureCause>> {
    Ok(match carrier {
        Carrier::RpError if first & REPORT_UNUSED != 0 => Err(FailureCause::UNSPECIFIED),
        Carrier::RpError => Ok(Some(FailureCause(r.octet("TP-Failure-Cause")?))),
        _ => Ok(None),
    })
}

impl DeliverReport {
    fn max_user_data(&self) -> usize {
        159 - usize::from(self.failure_cause.is_some())
    }

    fn encode(&self) -> SmsResult<Vec<u8>> {
        let mut out = vec![DELIVER | flag(self.optional.has_header(), HEADER)];
        out.extend(self.failure_cause.map(|c| c.0));
        out.push(self.optional.indicator());
        self.optional.encode(&mut out, self.max_user_data())?;
        Ok(out)
    }

    fn decode(first: u8, carrier: Carrier, r: &mut Reader<'_>) -> SmsResult<Self> {
        let mut out = Self::default();
        match report_cause(first, carrier, r)? {
            Ok(cause) => out.failure_cause = cause,
            Err(cause) => {
                out.failure_cause = Some(cause);
                return Ok(out);
            }
        }
        let indicator = Indicator::decode(r)?;
        out.optional = Optional::decode(indicator, first & HEADER != 0, r, out.max_user_data())?;
        Ok(out)
    }
}

impl SubmitReport {
    fn max_user_data(&self) -> usize {
        152 - usize::from(self.failure_cause.is_some())
    }

    fn encode(&self) -> SmsResult<Vec<u8>> {
        let time_stamp = self
            .time_stamp
            .ok_or(SmsError::Value("TP-Service-Centre-Time-Stamp"))?;
        let mut out = vec![SUBMIT | flag(self.optional.has_header(), HEADER)];
        out.extend(self.failure_cause.map(|c| c.0));
        out.push(self.optional.indicator());
        out.extend(time_stamp.octets());
        self.optional.encode(&mut out, self.max_user_data())?;
        Ok(out)
    }

    fn decode(first: u8, carrier: Carrier, r: &mut Reader<'_>) -> SmsResult<Self> {
        let mut out = Self::default();
        match report_cause(first, carrier, r)? {
            Ok(cause) => out.failure_cause = cause,
            Err(cause) => {
                out.failure_cause = Some(cause);
                return Ok(out);
            }
        }
        let indicator = Indicator::decode(r)?;
        out.time_stamp = Some(Timestamp::decode(r, "TP-Service-Centre-Time-Stamp")?);
        out.optional = Optional::decode(indicator, first & HEADER != 0, r, out.max_user_data())?;
        Ok(out)
    }
}

/// SMS-STATUS-REPORT (clause 9.2.2.3)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReport {
    /// More messages wait in the service centre. TP-More-Messages-to-Send is 0 in this case.
    pub more_messages: bool,
    /// TP-Loop-Prevention
    pub loop_prevention: bool,
    /// TP-Status-Report-Qualifier: the report answers an SMS-COMMAND, not an SMS-SUBMIT
    pub of_command: bool,
    /// TP-Message-Reference of the message that the report is about
    pub message_reference: u8,
    /// TP-Recipient-Address
    pub recipient: Address,
    /// TP-Service-Centre-Time-Stamp, the one of the SMS-SUBMIT-REPORT
    pub time_stamp: Timestamp,
    /// TP-Discharge-Time
    pub discharge_time: Timestamp,
    /// TP-Status
    pub status: Status,
    /// The optional fields
    pub optional: Optional,
}

impl StatusReport {
    /// Most octets in the message: with the shortest address and only user data these are the 143
    /// of clause 9.2.2.3, with the longest address and every field the guaranteed 131
    const MAX: usize = 164;

    fn encode(&self) -> SmsResult<Vec<u8>> {
        let mut out = vec![
            STATUS_REPORT
                | flag(!self.more_messages, BIT2)
                | flag(self.loop_prevention, BIT3)
                | flag(self.of_command, BIT5)
                | flag(self.optional.has_header(), HEADER),
            self.message_reference,
        ];
        self.recipient.encode_tp(&mut out, "TP-Recipient-Address")?;
        out.extend(self.time_stamp.octets());
        out.extend(self.discharge_time.octets());
        out.push(self.status.0);
        let indicator = self.optional.indicator();
        if indicator != 0 {
            out.push(indicator);
            self.optional.encode(&mut out, Self::MAX)?;
        }
        if out.len() > Self::MAX {
            return Err(SmsError::TooLong {
                field: "SMS-STATUS-REPORT",
                max: Self::MAX,
            });
        }
        Ok(out)
    }

    fn decode(first: u8, r: &mut Reader<'_>) -> SmsResult<Self> {
        Ok(Self {
            more_messages: first & BIT2 == 0,
            loop_prevention: first & BIT3 != 0,
            of_command: first & BIT5 != 0,
            message_reference: r.octet("TP-Message-Reference")?,
            recipient: Address::decode_tp(r, "TP-Recipient-Address")?,
            time_stamp: Timestamp::decode(r, "TP-Service-Centre-Time-Stamp")?,
            discharge_time: Timestamp::decode(r, "TP-Discharge-Time")?,
            status: Status(r.octet("TP-Status")?),
            optional: if r.is_empty() {
                Optional::default()
            } else {
                let indicator = Indicator::decode(r)?;
                Optional::decode(indicator, first & HEADER != 0, r, 143)?
            },
        })
    }
}

/// A TPDU
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tpdu {
    /// SMS-DELIVER, to the mobile station
    Deliver(Deliver),
    /// SMS-DELIVER-REPORT, from the mobile station
    DeliverReport(DeliverReport),
    /// SMS-SUBMIT, from the mobile station
    Submit(Submit),
    /// SMS-SUBMIT-REPORT, to the mobile station
    SubmitReport(SubmitReport),
    /// SMS-STATUS-REPORT, to the mobile station
    StatusReport(StatusReport),
}

impl Tpdu {
    /// Encodes the TPDU
    pub fn encode(&self) -> SmsResult<Vec<u8>> {
        match self {
            Self::Deliver(t) => t.encode(),
            Self::DeliverReport(t) => t.encode(),
            Self::Submit(t) => t.encode(),
            Self::SubmitReport(t) => t.encode(),
            Self::StatusReport(t) => t.encode(),
        }
    }

    /// The direction in which this TPDU goes
    pub fn direction(&self) -> Direction {
        match self {
            Self::DeliverReport(_) | Self::Submit(_) => Direction::MsToNetwork,
            Self::Deliver(_) | Self::SubmitReport(_) | Self::StatusReport(_) => {
                Direction::NetworkToMs
            }
        }
    }

    /// The RP message that has to carry this TPDU
    pub fn carrier(&self) -> Carrier {
        match self {
            Self::DeliverReport(DeliverReport { failure_cause, .. })
            | Self::SubmitReport(SubmitReport { failure_cause, .. }) => match failure_cause {
                Some(_) => Carrier::RpError,
                None => Carrier::RpAck,
            },
            _ => Carrier::RpData,
        }
    }

    /// Decodes a TPDU. Its type follows from the direction and from the RP message it came in.
    pub fn decode(direction: Direction, carrier: Carrier, octets: &[u8]) -> SmsResult<Self> {
        let mut r = Reader::new(octets);
        let first = r.octet("TP-Message-Type-Indicator")?;
        let mti = first & 0x03;
        let r = &mut r;
        match (direction, carrier, mti) {
            (Direction::MsToNetwork, Carrier::RpData, SUBMIT) => {
                Submit::decode(first, r).map(Self::Submit)
            }
            (Direction::MsToNetwork, Carrier::RpAck | Carrier::RpError, DELIVER) => {
                DeliverReport::decode(first, carrier, r).map(Self::DeliverReport)
            }
            // a mobile station reads the reserved value as SMS-DELIVER (clause 9.2.3.1)
            (Direction::NetworkToMs, Carrier::RpData, DELIVER | 0b11) => {
                Deliver::decode(first, r).map(Self::Deliver)
            }
            (Direction::NetworkToMs, Carrier::RpData, STATUS_REPORT) => {
                StatusReport::decode(first, r).map(Self::StatusReport)
            }
            (Direction::NetworkToMs, Carrier::RpAck | Carrier::RpError, SUBMIT) => {
                SubmitReport::decode(first, carrier, r).map(Self::SubmitReport)
            }
            _ => Err(SmsError::MessageType(mti)),
        }
    }
}

fn flag(set: bool, bit: u8) -> u8 {
    if set {
        bit
    } else {
        0
    }
}
