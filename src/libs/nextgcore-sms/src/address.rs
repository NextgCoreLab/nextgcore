//! Addresses: those of the TPDUs (TS 23.040 clause 9.1.2.5) and the service centre address of the
//! relay layer (TS 24.011 clause 8.2.5.1, TS 24.008 clause 10.5.4.7)

use crate::reader::{put_lv, Reader};
use crate::user_data::{pack_septets, unpack_septets};
use crate::{SmsError, SmsResult};
use std::fmt;

/// Most octets of type-of-address and value: 12 with the length octet of a TPDU address, 11 as the
/// content of a relay layer address
const MAX_CONTENT: usize = 11;

const ALPHANUMERIC: u8 = 0b101;
const EXTENDED: u8 = 0b111;
/// Fills the last octet of an odd number of digits
const FILL: u8 = 0x0f;

/// Type of number
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeOfNumber {
    /// Unknown, and every value that is not assigned
    Unknown,
    /// International number
    International,
    /// National number
    National,
    /// Network specific number
    NetworkSpecific,
    /// Subscriber number
    Subscriber,
    /// Alphanumeric: septets, not digits
    Alphanumeric,
    /// Abbreviated number
    Abbreviated,
    /// Emergency number, one of the extended types. The digits are the number, `*` and the
    /// emergency service category in decimal.
    Emergency,
}

/// Numbering plan identification
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NumberingPlan {
    /// Unknown, and every value that is not assigned
    Unknown,
    /// ISDN/telephone numbering plan (E.164)
    Isdn,
    /// Data numbering plan (X.121)
    Data,
    /// Telex numbering plan
    Telex,
    /// Service centre specific plan, the first of two values (5)
    ServiceCentre5,
    /// Service centre specific plan, the second value (6)
    ServiceCentre6,
    /// National numbering plan
    National,
    /// Private numbering plan
    Private,
    /// ERMES numbering plan
    Ermes,
}

impl NumberingPlan {
    fn code(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Isdn => 1,
            Self::Data => 3,
            Self::Telex => 4,
            Self::ServiceCentre5 => 5,
            Self::ServiceCentre6 => 6,
            Self::National => 8,
            Self::Private => 9,
            Self::Ermes => 10,
        }
    }
}

/// An address, held exactly as it was received
#[derive(Clone, PartialEq, Eq)]
pub struct Address {
    type_of_address: u8,
    /// The second octet of an extended type of number
    extension: Option<u8>,
    /// Useful half octets in `value`
    semi_octets: usize,
    value: Vec<u8>,
}

impl Address {
    /// An address of digits: `0` to `9`, `*`, `#`, `a`, `b` and `c`
    pub fn from_digits(ton: TypeOfNumber, plan: NumberingPlan, digits: &str) -> SmsResult<Self> {
        let (code, extension) = match ton {
            TypeOfNumber::Unknown => (0, None),
            TypeOfNumber::International => (1, None),
            TypeOfNumber::National => (2, None),
            TypeOfNumber::NetworkSpecific => (3, None),
            TypeOfNumber::Subscriber => (4, None),
            TypeOfNumber::Abbreviated => (6, None),
            TypeOfNumber::Emergency => (EXTENDED, Some(0x90)),
            TypeOfNumber::Alphanumeric => return Err(SmsError::Value("type of number")),
        };
        let nibbles = digits
            .chars()
            .map(digit_code)
            .collect::<Option<Vec<u8>>>()
            .ok_or(SmsError::Value("address digit"))?;
        let value = nibbles
            .chunks(2)
            .map(|pair| pair.get(1).unwrap_or(&FILL) << 4 | pair[0])
            .collect();
        Self {
            type_of_address: 0x80 | code << 4 | plan.code(),
            extension,
            semi_octets: nibbles.len(),
            value,
        }
        .checked()
    }

    /// An alphanumeric address, at most 11 septets of the GSM 7 bit default alphabet
    pub fn from_septets(septets: &[u8]) -> SmsResult<Self> {
        Self {
            type_of_address: 0x80 | ALPHANUMERIC << 4,
            extension: None,
            semi_octets: (septets.len() * 7).div_ceil(4),
            value: pack_septets(septets, 0)?,
        }
        .checked()
    }

    fn checked(self) -> SmsResult<Self> {
        if 1 + usize::from(self.extension.is_some()) + self.value.len() > MAX_CONTENT {
            return Err(SmsError::TooLong {
                field: "address",
                max: MAX_CONTENT,
            });
        }
        Ok(self)
    }

    /// The type of number. A value that is not assigned reads as unknown.
    pub fn type_of_number(&self) -> TypeOfNumber {
        match (self.type_of_address >> 4 & 0x07, self.extension) {
            (1, _) => TypeOfNumber::International,
            (2, _) => TypeOfNumber::National,
            (3, _) => TypeOfNumber::NetworkSpecific,
            (4, _) => TypeOfNumber::Subscriber,
            (ALPHANUMERIC, _) => TypeOfNumber::Alphanumeric,
            (6, _) => TypeOfNumber::Abbreviated,
            (EXTENDED, Some(ext)) if ext >> 4 & 0x07 == 1 => TypeOfNumber::Emergency,
            _ => TypeOfNumber::Unknown,
        }
    }

    /// The numbering plan. A value that is not assigned reads as unknown.
    pub fn numbering_plan(&self) -> NumberingPlan {
        match self.type_of_address & 0x0f {
            1 => NumberingPlan::Isdn,
            3 => NumberingPlan::Data,
            4 => NumberingPlan::Telex,
            5 => NumberingPlan::ServiceCentre5,
            6 => NumberingPlan::ServiceCentre6,
            8 => NumberingPlan::National,
            9 => NumberingPlan::Private,
            10 => NumberingPlan::Ermes,
            _ => NumberingPlan::Unknown,
        }
    }

    /// The digits, `None` for an alphanumeric address. A fill value between the digits is skipped
    /// (TS 23.040 clause 9.1.2.3).
    pub fn digits(&self) -> Option<String> {
        if self.type_of_number() == TypeOfNumber::Alphanumeric {
            return None;
        }
        let nibbles = self.value.iter().flat_map(|o| [o & 0x0f, o >> 4]);
        Some(nibbles.take(self.semi_octets).filter_map(digit).collect())
    }

    /// The septets of an alphanumeric address, `None` for an address of digits
    pub fn septets(&self) -> Option<Vec<u8>> {
        (self.type_of_number() == TypeOfNumber::Alphanumeric)
            .then(|| unpack_septets(&self.value, 0, self.semi_octets * 4 / 7))
    }

    fn content(&self) -> Vec<u8> {
        let mut out = vec![self.type_of_address];
        out.extend(self.extension);
        out.extend(&self.value);
        out
    }

    /// An address of a TPDU. Its length counts the useful half octets of the value.
    pub(crate) fn encode_tp(&self, out: &mut Vec<u8>, field: &'static str) -> SmsResult<()> {
        let content = self.content();
        let too_long = SmsError::TooLong {
            field,
            max: MAX_CONTENT,
        };
        if content.len() > MAX_CONTENT {
            return Err(too_long);
        }
        out.push(u8::try_from(self.semi_octets).map_err(|_| too_long)?);
        out.extend(content);
        Ok(())
    }

    pub(crate) fn decode_tp(r: &mut Reader<'_>, field: &'static str) -> SmsResult<Self> {
        let semi_octets = usize::from(r.octet(field)?);
        let type_of_address = r.octet(field)?;
        let extension = match type_of_address >> 4 & 0x07 {
            EXTENDED => Some(r.octet(field)?),
            _ => None,
        };
        let octets = semi_octets.div_ceil(2);
        if 1 + usize::from(extension.is_some()) + octets > MAX_CONTENT {
            return Err(SmsError::TooLong {
                field,
                max: MAX_CONTENT,
            });
        }
        Ok(Self {
            type_of_address,
            extension,
            semi_octets,
            value: r.take(octets, field)?.to_vec(),
        })
    }

    /// An address of the relay layer: length octet, type and digits
    pub(crate) fn encode_rp(&self, out: &mut Vec<u8>) -> SmsResult<()> {
        if self.extension.is_some() || self.type_of_number() == TypeOfNumber::Alphanumeric {
            return Err(SmsError::Value("type of number of the service centre"));
        }
        if self.value.is_empty() {
            return Err(SmsError::Length("service centre address"));
        }
        put_lv(out, &self.content(), MAX_CONTENT, "service centre address")
    }

    /// The content of a relay layer address, at least a type and one octet of digits (TS 24.011
    /// clauses 8.2.5.1 and 8.2.5.2)
    pub(crate) fn decode_rp(content: &[u8]) -> SmsResult<Self> {
        match content {
            [type_of_address, value @ .., last] => {
                let odd = last >> 4 == FILL;
                Ok(Self {
                    type_of_address: *type_of_address,
                    extension: None,
                    semi_octets: 2 * (value.len() + 1) - usize::from(odd),
                    value: content[1..].to_vec(),
                })
            }
            _ => Err(SmsError::Length("service centre address")),
        }
    }
}

fn digit_code(c: char) -> Option<u8> {
    Some(match c {
        '0'..='9' => c as u8 - b'0',
        '*' => 10,
        '#' => 11,
        'a' => 12,
        'b' => 13,
        'c' => 14,
        _ => return None,
    })
}

fn digit(code: u8) -> Option<char> {
    char::from_digit(u32::from(code), 10).or(match code {
        10 => Some('*'),
        11 => Some('#'),
        12 => Some('a'),
        13 => Some('b'),
        14 => Some('c'),
        _ => None,
    })
}

/// The number is personal: only its kind and length are shown.
impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Address")
            .field("type_of_number", &self.type_of_number())
            .field("numbering_plan", &self.numbering_plan())
            .field("semi_octets", &self.semi_octets)
            .finish()
    }
}
