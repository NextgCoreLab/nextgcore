//! Time stamps (TS 23.040 clause 9.2.3.11) and the validity period (clause 9.2.3.12)

use crate::reader::Reader;
use crate::{SmsError, SmsResult};
use std::time::Duration;

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// A time with its time zone, held exactly as it was received
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timestamp([u8; 7]);

impl Timestamp {
    /// The time `utc_seconds` after 1970-01-01T00:00:00Z as local time of a zone that is
    /// `quarters` of an hour ahead of GMT. Fails outside of the years 2000 to 2099, as only two
    /// digits are sent, and for a zone beyond 79 quarters.
    pub fn from_utc_seconds(utc_seconds: i64, quarters: i8) -> SmsResult<Self> {
        let out_of_range = SmsError::Value("time");
        if quarters.unsigned_abs() > 79 {
            return Err(SmsError::Value("time zone"));
        }
        let local = utc_seconds
            .checked_add(i64::from(quarters) * 900)
            .ok_or(out_of_range)?;
        let (year, month, day) = civil_from_days(local.div_euclid(86_400));
        let year = year
            .checked_sub(2000)
            .filter(|y| (0..100).contains(y))
            .ok_or(out_of_range)?;
        let second = local.rem_euclid(86_400);
        let parts = [
            year,
            month,
            day,
            second / 3600,
            second / 60 % 60,
            second % 60,
        ];
        let mut out = [0; 7];
        for (octet, part) in out.iter_mut().zip(parts) {
            // every part is below 100 here
            *octet = swapped_bcd(part as u8);
        }
        out[6] = swapped_bcd(quarters.unsigned_abs()) | u8::from(quarters < 0) << 3;
        Ok(Self(out))
    }

    /// Seconds after 1970-01-01T00:00:00Z, the two digits of the year read as 20xx. `None` if the
    /// octets are not a time.
    pub fn to_utc_seconds(self) -> Option<i64> {
        let [year, month, day, hour, minute, second, zone] = self.0;
        let part = |octet, range: std::ops::RangeInclusive<i64>| {
            from_swapped_bcd(octet)
                .map(i64::from)
                .filter(|v| range.contains(v))
        };
        let (year, month, day) = (
            part(year, 0..=99)? + 2000,
            part(month, 1..=12)?,
            part(day, 1..=31)?,
        );
        let days = days_from_civil(year, month, day);
        if civil_from_days(days) != (year, month, day) {
            return None; // such as 31 April
        }
        let seconds =
            part(hour, 0..=23)? * 3600 + part(minute, 0..=59)? * 60 + part(second, 0..=59)?;
        Some(days * 86_400 + seconds - i64::from(quarters(zone)?) * 900)
    }

    /// The time zone in quarters of an hour ahead of GMT, `None` if the octet is not a zone
    pub fn zone_quarters(self) -> Option<i8> {
        quarters(self.0[6])
    }

    /// The seven octets
    pub fn octets(self) -> [u8; 7] {
        self.0
    }

    /// A time from its seven octets, which are not checked: a receiver keeps them as they are
    pub fn from_octets(octets: [u8; 7]) -> Self {
        Self(octets)
    }

    pub(crate) fn decode(r: &mut Reader<'_>, field: &'static str) -> SmsResult<Self> {
        r.array(field).map(Self)
    }
}

/// Two digits, the first one in the low half of the octet
fn swapped_bcd(value: u8) -> u8 {
    ((value % 10) << 4) | (value / 10 % 10)
}

fn from_swapped_bcd(octet: u8) -> Option<u8> {
    let (first, second) = (octet & 0x0f, octet >> 4);
    (first < 10 && second < 10).then_some(first * 10 + second)
}

/// Bit 3 is the sign, the rest two digits
fn quarters(zone: u8) -> Option<i8> {
    let value = i8::try_from(from_swapped_bcd(zone & !0x08)?).ok()?;
    Some(if zone & 0x08 == 0 { value } else { -value })
}

/// Days from 1970-01-01 to a date of the Gregorian calendar
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // years that begin in March, so that the leap day is the last one
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let day_of_year = (153 * month + 2) / 5 + day - 1;
    365 * year + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400) + day_of_year
        - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    let year = year_of_era + era * 400;
    if month < 10 {
        (year, month + 3, day)
    } else {
        (year + 1, month - 9, day)
    }
}

/// TP-Validity-Period in its three formats
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValidityPeriod {
    /// Relative format, the octet as sent: see [`relative_period`]
    Relative(u8),
    /// Absolute format
    Absolute(Timestamp),
    /// Enhanced format
    Enhanced {
        /// The service centre makes at most one delivery attempt
        single_shot: bool,
        /// The period itself
        period: EnhancedPeriod,
    },
}

/// The period of the enhanced format
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnhancedPeriod {
    /// No validity period specified
    None,
    /// As in the relative format
    Relative(u8),
    /// Seconds, 1 to 255
    Seconds(u8),
    /// Hours, minutes and seconds
    Time {
        /// 0 to 99
        hours: u8,
        /// 0 to 59
        minutes: u8,
        /// 0 to 59
        seconds: u8,
    },
}

/// The time that a TP-VP octet of the relative format stands for (TS 23.040 clause 9.2.3.12.1)
pub fn relative_period(octet: u8) -> Duration {
    let n = u64::from(octet);
    Duration::from_secs(match octet {
        0..=143 => (n + 1) * 5 * MINUTE,
        144..=167 => 12 * HOUR + (n - 143) * 30 * MINUTE,
        168..=196 => (n - 166) * DAY,
        197..=255 => (n - 192) * 7 * DAY,
    })
}

impl ValidityPeriod {
    /// The period counted from the time the service centre receives the message. `None` if there is
    /// none, or if the format is absolute.
    pub fn duration(self) -> Option<Duration> {
        match self {
            Self::Relative(octet)
            | Self::Enhanced {
                period: EnhancedPeriod::Relative(octet),
                ..
            } => Some(relative_period(octet)),
            Self::Enhanced {
                period: EnhancedPeriod::Seconds(seconds),
                ..
            } => Some(Duration::from_secs(u64::from(seconds))),
            Self::Enhanced {
                period:
                    EnhancedPeriod::Time {
                        hours,
                        minutes,
                        seconds,
                    },
                ..
            } => Some(Duration::from_secs(
                u64::from(hours) * HOUR + u64::from(minutes) * MINUTE + u64::from(seconds),
            )),
            Self::Absolute(_)
            | Self::Enhanced {
                period: EnhancedPeriod::None,
                ..
            } => None,
        }
    }

    /// TP-Validity-Period-Format, the value of bits 4 and 3
    pub(crate) fn format(self) -> u8 {
        match self {
            Self::Enhanced { .. } => 0b01,
            Self::Relative(_) => 0b10,
            Self::Absolute(_) => 0b11,
        }
    }

    pub(crate) fn encode(self, out: &mut Vec<u8>) -> SmsResult<()> {
        match self {
            Self::Relative(octet) => out.push(octet),
            Self::Absolute(time) => out.extend(time.octets()),
            Self::Enhanced {
                single_shot,
                period,
            } => {
                let (format, used) = match period {
                    EnhancedPeriod::None => (0, [0; 3]),
                    EnhancedPeriod::Relative(octet) => (1, [octet, 0, 0]),
                    EnhancedPeriod::Seconds(0) => return Err(SmsError::ValidityPeriod),
                    EnhancedPeriod::Seconds(seconds) => (2, [seconds, 0, 0]),
                    EnhancedPeriod::Time {
                        hours,
                        minutes,
                        seconds,
                    } => {
                        if hours > 99 || minutes > 59 || seconds > 59 {
                            return Err(SmsError::ValidityPeriod);
                        }
                        (3, [hours, minutes, seconds].map(swapped_bcd))
                    }
                };
                out.push(u8::from(single_shot) << 6 | format);
                out.extend(used);
                out.extend([0; 3]);
            }
        }
        Ok(())
    }

    /// Reads the field. `format` is TP-VPF.
    pub(crate) fn decode(format: u8, r: &mut Reader<'_>) -> SmsResult<Option<Self>> {
        const FIELD: &str = "TP-Validity-Period";
        Ok(match format {
            0b10 => Some(Self::Relative(r.octet(FIELD)?)),
            0b11 => Some(Self::Absolute(Timestamp::decode(r, FIELD)?)),
            0b01 => Some(Self::decode_enhanced(r.array(FIELD)?)?),
            _ => None,
        })
    }

    fn decode_enhanced([indicator, first, second, third, ..]: [u8; 7]) -> SmsResult<Self> {
        let unsupported = SmsError::ValidityPeriod;
        // the extension bit and the reserved ones
        if indicator & 0b1011_1000 != 0 {
            return Err(unsupported);
        }
        let digits = |octet, max| {
            from_swapped_bcd(octet)
                .filter(|v| *v <= max)
                .ok_or(unsupported)
        };
        let period = match indicator & 0x07 {
            0 => EnhancedPeriod::None,
            1 => EnhancedPeriod::Relative(first),
            2 if first != 0 => EnhancedPeriod::Seconds(first),
            3 => EnhancedPeriod::Time {
                hours: digits(first, 99)?,
                minutes: digits(second, 59)?,
                seconds: digits(third, 59)?,
            },
            _ => return Err(unsupported),
        };
        Ok(Self::Enhanced {
            single_shot: indicator & 0x40 != 0,
            period,
        })
    }
}
