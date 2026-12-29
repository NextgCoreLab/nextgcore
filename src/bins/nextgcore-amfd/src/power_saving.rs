//! MICO mode (#3632, TS 24.501 §5.3.6, TS 23.501 §5.4.1.3 and §5.31.7.4): a UE that asks for it
//! can be reached only while it is connected, and for the active time after that.
//!
//! It is negotiated in every registration procedure. The "all PLMN" registration area and the
//! strictly periodic registration timer are not used, which the answer says.

use nextgcore_nas::common::types::GprsTimer3;
use serde::{Deserialize, Serialize};
use std::num::NonZeroU8;
use std::time::Duration;

use crate::context::AmfUe;

/// `micoAllowed` of the subscription (TS 29.503 §6.1.6.2.4).
pub const MEMBER: &str = "micoAllowed";
/// The subscribed T3512 and active time in seconds. An AF sets them, by the longest time that
/// it can wait for the UE (TS 23.502 §4.15.6.3a).
pub const SUBSCRIBED_T3512: &str = "subsRegTimer";
pub const SUBSCRIBED_ACTIVE_TIME: &str = "activeTime";

/// `amf.mico`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Give MICO mode to a UE that asks for it and whose subscription does not forbid it.
    pub enabled: bool,
    /// The longest T3512 that a UE in MICO mode gets when it asks for one, in seconds. A UE
    /// that is gone is known, with its sessions, for this time and four minutes.
    pub max_t3512: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: true,
            max_t3512: 24 * 3600,
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), &'static str> {
        match Timer::of(self.max_t3512).secs() == self.max_t3512 && self.max_t3512 != 0 {
            true => Ok(()),
            false => Err("max_t3512 is not a value that the timer can have (TS 24.008 §10.5.7.4a)"),
        }
    }
}

/// A timer that runs, as the octet of a GPRS timer 3 (TS 24.008 §10.5.7.4a). Every UE has some,
/// so they are small; zero is 0 times 2 s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timer(NonZeroU8);

/// The units of GPRS timer 3 (TS 24.008 Table 10.5.163a), finest first.
const UNITS: [(u8, u64); 7] = [
    (GprsTimer3::UNIT_2_SECONDS, 2),
    (GprsTimer3::UNIT_30_SECONDS, 30),
    (GprsTimer3::UNIT_1_MINUTE, 60),
    (GprsTimer3::UNIT_10_MINUTES, 600),
    (GprsTimer3::UNIT_1_HOUR, 3600),
    (GprsTimer3::UNIT_10_HOURS, 36_000),
    (GprsTimer3::UNIT_320_HOURS, 1_152_000),
];

impl Timer {
    /// Read the value of the information element; none if the timer is deactivated.
    fn read(value: &[u8]) -> Option<Self> {
        let &[octet] = value else { return None };
        let (_, tick) = UNITS.iter().find(|(unit, _)| *unit == octet >> 5)?;
        Some(Self::of(tick * u64::from(octet & 0x1F)))
    }

    /// The timer that is `secs` long, or the next shorter one there is.
    pub fn of(secs: u64) -> Self {
        let fits = |(_, tick): &&(u8, u64)| secs / tick <= 31;
        let octet = match UNITS.iter().find(fits) {
            Some((unit, tick)) => unit << 5 | (secs / tick) as u8,
            None => GprsTimer3::UNIT_320_HOURS << 5 | 31,
        };
        // No octet is 0: a timer of 10 minutes or more has a value above 0.
        Self(NonZeroU8::new(octet).unwrap_or(NonZeroU8::MIN))
    }

    /// The timer that is `secs` long, or the next longer one there is.
    fn at_least(secs: u64) -> Self {
        let fits = |tick: &u64| secs.div_ceil(*tick) <= 31;
        let tick = UNITS.iter().map(|(_, tick)| *tick).find(fits);
        Self::of(tick.map_or(secs, |tick| secs.div_ceil(tick) * tick))
    }

    pub fn secs(self) -> u64 {
        let ie = self.ie();
        let tick = UNITS.iter().find(|(unit, _)| *unit == ie.unit);
        tick.map_or(0, |(_, tick)| tick * u64::from(ie.value))
    }

    pub fn ie(self) -> GprsTimer3 {
        GprsTimer3::new(self.0.get() >> 5, self.0.get() & 0x1F)
    }
}

/// What a Registration Request asks for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Asked {
    /// It has the MICO indication.
    pub mico: bool,
    /// T3324.
    pub active_time: Option<Timer>,
    pub t3512: Option<Timer>,
    /// The coded cycle of extended DRX.
    pub extended_drx: Option<u8>,
}

impl Asked {
    /// Read the information element `iei` with `value`, if it is one of these.
    pub fn read(&mut self, iei: u8, value: &[u8]) {
        match iei {
            0x6A => self.active_time = Timer::read(value),
            0x3B => self.t3512 = Timer::read(value).filter(|timer| timer.secs() != 0),
            crate::extended_drx::IEI => self.extended_drx = crate::extended_drx::read(value),
            _ => {}
        }
    }
}

/// What the last Registration Accept gave the UE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mico {
    /// T3324. Without one the UE sleeps as soon as it is idle.
    pub active_time: Option<Timer>,
    /// The UE keeps it when MICO mode ends before the next registration.
    pub t3512: Timer,
    /// An emergency session ended MICO mode until the next registration.
    #[serde(default)]
    pub is_over: bool,
}

/// What a UE that asked for `ue.power_saving_asked` gets. `t3512` is the one of other UEs.
pub fn negotiate(
    ue: &AmfUe,
    uses_emergency: bool,
    settings: &Settings,
    t3512: u64,
) -> Option<Mico> {
    let asked = &ue.power_saving_asked;
    let subscribed = ue.am_data.as_ref().and_then(|data| data.get(MEMBER));
    if !asked.mico || !settings.enabled || uses_emergency || subscribed == Some(&false.into()) {
        return None;
    }
    let secs = |member| ue.am_data.as_ref()?.get(member)?.as_u64();
    let of_subscription = |member| secs(member).filter(|secs| *secs != 0);
    let t3512 = of_subscription(SUBSCRIBED_T3512).unwrap_or_else(|| {
        // Not more often than the other UEs register.
        asked.t3512.map_or(t3512, Timer::secs).max(t3512)
    });
    let t3512 = Timer::of(t3512.min(settings.max_t3512));
    if t3512.secs() == 0 {
        // The UE would never have to come back.
        return None;
    }
    let subscribed = of_subscription(SUBSCRIBED_ACTIVE_TIME);
    if subscribed.is_some() && asked.active_time.is_none() {
        // A UE that does not ask for an active time gets none, and somebody relies on it.
        return None;
    }
    // Somebody needs to reach the UE for the whole subscribed time.
    let subscribed = subscribed.map_or(0, |secs| Timer::at_least(secs).secs());
    let active_time = asked.active_time.map(|timer| timer.secs().max(subscribed));
    Some(Mico {
        active_time: active_time.map(|secs| Timer::of(secs.min(t3512.secs()))),
        t3512,
        is_over: false,
    })
}

/// The MICO indication for the Registration Accept.
pub fn indication(ue: &AmfUe) -> Option<nextgcore_nas::fiveg::ie::MicoIndication> {
    ue.mico.map(|_| Default::default())
}

/// The T3324 value for the Registration Accept, with its IEI.
pub fn active_time_ie(ue: &AmfUe) -> Option<[u8; 3]> {
    Some([0x6A, 1, ue.mico?.active_time?.0.get()])
}

/// MICO mode of `ue`, unless it is over.
pub fn in_use(ue: &AmfUe) -> Option<Mico> {
    ue.mico.filter(|mico| !mico.is_over)
}

/// The seconds of `maxWaitingTime` for a UE that can sleep for `left`: at least one.
pub fn longest_wait(left: Duration) -> u64 {
    left.as_millis().div_ceil(1000).max(1) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn asking(active_time: Option<u64>, t3512: Option<u64>) -> AmfUe {
        let mut ue = AmfUe::new(1, 1);
        ue.power_saving_asked = Asked {
            mico: true,
            active_time: active_time.map(Timer::of),
            t3512: t3512.map(Timer::of),
            extended_drx: None,
        };
        ue
    }

    fn get(ue: &AmfUe) -> Option<(Option<u64>, u64)> {
        negotiate(ue, false, &Settings::default(), 540)
            .map(|m| (m.active_time.map(Timer::secs), m.t3512.secs()))
    }

    /// TS 24.008 Table 10.5.163a: 5 bits of value, 3 bits of unit.
    #[test]
    fn the_octets_of_the_timers_3632() {
        for (secs, octet, is) in [
            (0, 0x60, 0),
            (10, 0x65, 10),
            (62, 0x7F, 62),
            (63, 0x7F, 62),
            (540, 0x92, 540),
            (960, 0xB0, 960),
            (3600, 0x06, 3600),
            (24 * 3600, 0x38, 24 * 3600),
            (30 * 24 * 3600, 0xC2, 2_304_000),
            (u64::MAX, 0xDF, 35_712_000),
        ] {
            let timer = Timer::of(secs);
            assert_eq!((timer.0.get(), timer.secs()), (octet, is), "{secs}");
            assert_eq!(Timer::read(&[octet]), Some(timer), "{secs}");
            let ie = timer.ie();
            assert_eq!(ie.unit << 5 | ie.value, octet, "{secs}");
        }
        assert_eq!(Timer::read(&[0x00]), Some(Timer::of(0)), "0 times 10 min");
        assert_eq!(Timer::read(&[0xE5]), None, "deactivated");
        assert_eq!(Timer::read(&[]), None);
        assert_eq!(Timer::read(&[0x65, 0x65]), None);
    }

    #[test]
    fn what_a_ue_gets_3632() {
        assert_eq!(get(&asking(None, None)), Some((None, 540)));
        assert_eq!(get(&asking(Some(0), None)), Some((Some(0), 540)));
        assert_eq!(get(&asking(Some(10), Some(3600))), Some((Some(10), 3600)));
        // Not more often than the others, nor for longer than is allowed.
        assert_eq!(get(&asking(None, Some(60))), Some((None, 540)));
        assert_eq!(get(&asking(None, Some(1_152_000))), Some((None, 86_400)));
        // It is awake for as long as that at most.
        assert_eq!(get(&asking(Some(1000), None)), Some((Some(540), 540)));

        let mut ue = asking(None, None);
        ue.power_saving_asked.mico = false;
        assert_eq!(get(&ue), None, "not asked for");
        let mut ue = asking(None, None);
        ue.am_data = Some(json!({ "micoAllowed": false }));
        assert_eq!(get(&ue), None, "not subscribed");
        for data in [json!({}), json!({ "micoAllowed": true })] {
            ue.am_data = Some(data);
            assert!(get(&ue).is_some());
        }
        let settings = Settings::default();
        assert_eq!(negotiate(&ue, true, &settings, 540), None, "emergency");
        assert_eq!(negotiate(&ue, false, &settings, 0), None, "no periodic one");
        let off = Settings {
            enabled: false,
            ..settings
        };
        assert_eq!(negotiate(&ue, false, &off, 540), None, "switched off");
    }

    /// What an AF needs comes before what the UE asks for.
    #[test]
    fn the_subscribed_timers_3632() {
        let with = |mut ue: AmfUe, data| {
            ue.am_data = Some(data);
            get(&ue)
        };
        let day = asking(Some(10), Some(24 * 3600));
        let t3512 = |secs: u64| json!({ "subsRegTimer": secs });
        assert_eq!(with(day.clone(), t3512(3600)), Some((Some(10), 3600)));
        assert_eq!(with(day.clone(), t3512(60)), Some((Some(10), 60)));
        assert_eq!(with(day.clone(), t3512(200_000)), Some((Some(10), 86_400)));
        for none in [json!(0), Value::Null] {
            let data = json!({ "subsRegTimer": none, "activeTime": none });
            assert_eq!(with(day.clone(), data), Some((Some(10), 86_400)));
        }
        let active = |secs: u64| json!({ "activeTime": secs });
        assert_eq!(with(day.clone(), active(60)), Some((Some(60), 86_400)));
        assert_eq!(with(day.clone(), active(4)), Some((Some(10), 86_400)));
        // The next longer timer that there is, but not longer than T3512.
        for (secs, timer) in [(100, 120), (1_900, 2_400), (61, 62), (86_399, 86_400)] {
            let what = with(day.clone(), active(secs));
            assert_eq!(what, Some((Some(timer), 86_400)), "{secs}");
        }
        for (secs, t3512) in [(100, 110), (u64::MAX, 100)] {
            let data = json!({ "subsRegTimer": t3512, "activeTime": secs });
            assert_eq!(with(day.clone(), data), Some((Some(90), 90)), "{secs}");
        }
        assert_eq!(with(asking(None, None), active(60)), None);
    }

    #[test]
    fn a_deactivated_timer_is_not_asked_for_3632() {
        let mut asked = Asked::default();
        asked.read(0x6A, &[0xE0]);
        asked.read(0x3B, &[0xE0]);
        asked.read(0x3B, &[0x60]);
        assert_eq!(asked, Asked::default());
        asked.read(0x6A, &[0x60]);
        asked.read(0x3B, &[0x06]);
        let secs = (asked.active_time, asked.t3512);
        assert_eq!(secs, (Some(Timer::of(0)), Some(Timer::of(3600))));
    }

    #[test]
    fn the_longest_wait_3632() {
        for (millis, secs) in [(0, 1), (1, 1), (50_000, 50), (50_001, 51)] {
            assert_eq!(longest_wait(Duration::from_millis(millis)), secs);
        }
    }

    /// Every UE has them (see `the_default_limit_is_worth_the_memory_it_says`).
    #[test]
    fn it_takes_eleven_octets_of_a_ue_3632() {
        let drx = size_of::<Option<crate::extended_drx::ExtendedDrx>>();
        let of_ue = (size_of::<Asked>(), size_of::<Option<Mico>>(), drx);
        assert_eq!(of_ue, (5, 3, 3));
    }
}
