//! Extended DRX in CM-IDLE for NR (#3632, TS 24.501 §5.3.16, TS 23.501 §5.31.7.2): a UE that asks
//! for it listens for a page only once in each cycle. With a cycle above 10.24 s it does so for
//! the Paging Time Window, and cannot be paged between two windows.
//!
//! It is negotiated in every registration procedure. The AMF and the gNBs find the windows from
//! the time of day (TS 23.501 §5.31.7.2.2.2), so their clocks and Hyper-SFNs have to agree.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::task::AbortHandle;

use crate::context::AmfUe;

/// The members of the subscription (TS 29.503 §6.1.6.2.57 and §6.1.6.2.58).
pub const SUBSCRIBED_CYCLES: &str = "edrxParametersList";
pub const SUBSCRIBED_WINDOWS: &str = "ptwParametersList";

/// The IEI of the requested and of the negotiated extended DRX parameters.
pub const IEI: u8 = 0x6E;

/// The coded cycles (TS 24.008 Table 10.5.5.32, NR): 2.56 s, doubled up to 10485.76 s. NR Paging
/// eDRX Cycle of NGAP has the same numbers.
const LAST_CYCLE: u8 = 12;
/// 10.24 s, one Hyper-SFN: the longest cycle without a window.
const ONE_HYPERFRAME: u8 = 2;
/// The coded windows: 1.28 s, and 1.28 s more each up to 40.96 s, as in NGAP.
const LAST_WINDOW: u8 = 31;

const HYPERFRAME_MS: u64 = 10_240;
const WINDOW_STEP_MS: u64 = 1_280;

const fn cycle_ms(coded: u8) -> u64 {
    2_560 << coded
}

const fn window_ms(coded: u8) -> u64 {
    WINDOW_STEP_MS * (coded as u64 + 1)
}

/// `amf.extended_drx`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Give extended DRX to a UE that asks for it.
    pub enabled: bool,
    /// The longest cycle that a UE gets, in milliseconds. One above 10240 needs gNBs whose
    /// Hyper-SFN is that of the GPS time.
    pub max_cycle_ms: u64,
    /// The Paging Time Window, in milliseconds, but half of the cycle at most.
    pub paging_time_window_ms: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: true,
            max_cycle_ms: cycle_ms(ONE_HYPERFRAME),
            // T3513 and its retransmissions fit into it.
            paging_time_window_ms: window_ms(15),
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), &'static str> {
        if !(0..=LAST_CYCLE).any(|coded| cycle_ms(coded) == self.max_cycle_ms) {
            return Err("max_cycle_ms is not 2560 doubled up to twelve times");
        }
        if !(0..=LAST_WINDOW).any(|coded| window_ms(coded) == self.paging_time_window_ms) {
            return Err("paging_time_window_ms is not a multiple of 1280 up to 40960");
        }
        Ok(())
    }
}

impl Settings {
    /// What the operator has to know at the start: whether the gNBs keep to it cannot be seen.
    pub fn warning(&self) -> Option<String> {
        (self.enabled && self.max_cycle_ms > cycle_ms(ONE_HYPERFRAME)).then(|| {
            format!(
                "amf.extended_drx.max_cycle_ms is {}: above 10240 the Hyper-SFN of all gNBs has \
                 to follow the GPS time, and the clock of this AMF has to be right. Otherwise \
                 pages are lost",
                self.max_cycle_ms
            )
        })
    }
}

/// The cycle in the value of the requested extended DRX parameters.
pub fn read(value: &[u8]) -> Option<u8> {
    let cycle = value.first()? & 0x0F;
    // "All other values shall be interpreted as 0000".
    Some(if cycle > LAST_CYCLE { 0 } else { cycle })
}

/// What the last Registration Accept gave the UE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtendedDrx {
    /// As it is coded.
    cycle: u8,
    /// As it is coded, for a cycle above 10.24 s.
    window: Option<std::num::NonZeroU8>,
    /// The UE went idle with an emergency session, and does not use it (TS 24.501 §5.3.16).
    #[serde(default)]
    pub is_paused: bool,
}

/// What a UE on NR that asked for `ue.power_saving_asked` gets, after `ue.mico` is set.
pub fn negotiate(ue: &AmfUe, settings: &Settings) -> Option<ExtendedDrx> {
    let asked = ue
        .power_saving_asked
        .extended_drx
        .filter(|_| settings.enabled)?;
    let coded = |list: &str, key: &str, kinds: [&str; 2], member: &str, bits: usize| {
        let list = ue.am_data.as_ref()?.get(list)?.as_array()?;
        let of = |kind: &str| {
            let entry = list.iter().find(|entry| entry[key] == kind)?;
            let digits = entry[member].as_str().filter(|d| d.len() == bits)?;
            u8::from_str_radix(digits, 2).ok()
        };
        let [reduced, any] = kinds;
        ue.redcap_indication
            .then(|| of(reduced))
            .flatten()
            .or_else(|| of(any))
    };
    let kinds = ["NR_REDCAP", "NR"];
    let subscribed = coded(SUBSCRIBED_CYCLES, "ratType", kinds, "edrxValue", 4);
    // Never longer than the UE asks for: its applications count on that (TS 23.501 §5.31.7.2.1).
    let longest = (0..=LAST_CYCLE).rfind(|coded| cycle_ms(*coded) <= settings.max_cycle_ms)?;
    let cycle = asked.min(subscribed.unwrap_or(LAST_CYCLE)).min(longest);
    if let Some(mico) = crate::power_saving::in_use(ue) {
        // "Multiple paging occasions before the active timer expires" (TS 24.501 §5.3.22).
        // Without an active time there is none.
        let active = mico.active_time.map_or(0, |timer| timer.secs() * 1000);
        if active < 2 * cycle_ms(cycle) {
            return None;
        }
    }
    let window = (cycle > ONE_HYPERFRAME).then(|| {
        let kinds = ["NR_N1_REDCAP", "NR_N1"];
        let member = "extendedPtwValue";
        let window = coded(SUBSCRIBED_WINDOWS, "operationMode", kinds, member, 8)
            .map(|coded| window_ms(coded.min(LAST_WINDOW)))
            .unwrap_or(settings.paging_time_window_ms.min(cycle_ms(cycle) / 2))
            .min(cycle_ms(cycle));
        std::num::NonZeroU8::new((window / WINDOW_STEP_MS) as u8)
    });
    Some(ExtendedDrx {
        cycle,
        window: window.flatten(),
        is_paused: false,
    })
}

/// Extended DRX of `ue`, if the UE uses it when it hears a page for `AmfUe::paging_guti`.
pub fn in_use(ue: &AmfUe) -> Option<ExtendedDrx> {
    // "Use the stored UE specific DRX parameter with the old 5G-GUTI and the eDRX with the new
    // 5G-GUTI" (TS 24.501 §5.3.16).
    let is_new = ue.next_guti.tmsi == 0 || ue.paging_guti() == &ue.next_guti;
    ue.extended_drx.filter(|drx| !drx.is_paused && is_new)
}

/// UE_ID_H (TS 38.304 §7.4): the 13 most significant bits of the hashed ID, a CRC of the 5G-TMSI.
fn ue_id_h(tmsi: u32) -> u64 {
    let mut crc = !tmsi;
    for _ in 0..32 {
        let carry = crc >> 31 != 0;
        crc = crc << 1 ^ if carry { 0x04C1_1DB7 } else { 0 };
    }
    u64::from(!crc >> 19)
}

/// How early the AMF pages before a window: H-SFNs agree within 1 to 2 s.
const EARLY_MS: u64 = 2_000;

impl ExtendedDrx {
    pub fn cycle(self) -> Duration {
        Duration::from_millis(cycle_ms(self.cycle))
    }

    pub fn window(self) -> Option<Duration> {
        let steps = u64::from(self.window?.get());
        Some(Duration::from_millis(steps * WINDOW_STEP_MS))
    }

    /// The shortest T3513 with which `attempts` to page last for two cycles. Without a window the
    /// UE can listen a whole cycle after the PAGING.
    pub fn least_t3513(self, attempts: u32) -> Duration {
        match self.window {
            Some(_) => Duration::ZERO,
            None => 2 * self.cycle() / attempts,
        }
    }

    /// The negotiated extended DRX parameters, with their IEI (TS 24.008 §10.5.5.32). NR has the
    /// window in the second octet only.
    pub fn ie(self) -> Vec<u8> {
        match self.window {
            Some(steps) => vec![IEI, 2, self.cycle, steps.get() - 1],
            None => vec![IEI, 1, self.cycle],
        }
    }

    /// The cycle and the window as NR Paging eDRX Information of NGAP counts them.
    pub fn for_ngap(self) -> (u8, Option<u8>) {
        (self.cycle, self.window.map(|steps| steps.get() - 1))
    }

    /// How long after `now`, a time of day, the UE with `tmsi` can be paged. `None`: it can be now.
    pub fn next_window(self, tmsi: u32, now: Duration) -> Option<Duration> {
        let window = self.window()?.as_millis() as u64;
        // The GPS time began on 6 January 1980, and has no leap seconds: 18 since then.
        const GPS_EPOCH_MS: u64 = 315_964_800_000 - 18_000;
        let gps = (now.as_millis() as u64).saturating_sub(GPS_EPOCH_MS);
        let cycle = cycle_ms(self.cycle);
        let hyperframes = cycle / HYPERFRAME_MS;
        let id = ue_id_h(tmsi);
        // The Paging Hyperframe, and PTW_start in it: a multiple of 128 frames.
        let start = id % hyperframes * HYPERFRAME_MS + id / hyperframes % 8 * WINDOW_STEP_MS;
        let since_start = (gps % cycle + cycle - start) % cycle;
        if since_start < window || since_start + EARLY_MS >= cycle {
            return None;
        }
        Some(Duration::from_millis(cycle - EARLY_MS - since_start))
    }

    /// [`Self::next_window`] from now.
    pub fn wait(self, tmsi: u32) -> Option<Duration> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        self.next_window(tmsi, now.unwrap_or_default())
    }
}

/// The tasks of [`report_next_window`], by UE.
static WAITING: Mutex<BTreeMap<u64, AbortHandle>> = Mutex::new(BTreeMap::new());

/// An NF waits for `ue`, which cannot be paged now. When it can be, tell the subscribers to "UE
/// Reachable for DL Traffic": the event is detected "when the UE will become reachable for
/// paging" (TS 29.518 §5.3.1). A later call replaces an earlier one, whose window can be another.
pub(crate) fn report_next_window(ue: &AmfUe) {
    let id = ue.id;
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let Some(wait) = crate::namf_server::window_wait(id) else {
        return;
    };
    let lock = || WAITING.lock().unwrap_or_else(|e| e.into_inner());
    let mut waiting = lock();
    let task = runtime.spawn(async move {
        tokio::time::sleep(wait).await;
        // The clock of the timer and the time of day can differ a little.
        while let Some(more) = crate::namf_server::window_wait(id) {
            tokio::time::sleep(more).await;
        }
        crate::namf_server::fire_reachable_for_paging(id);
        let mut waiting = lock();
        if waiting.get(&id).map(AbortHandle::id) == tokio::task::try_id() {
            waiting.remove(&id);
        }
    });
    if let Some(earlier) = waiting.insert(id, task.abort_handle()) {
        earlier.abort();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{json, Value};

    /// A 5G-TMSI whose UE hears a page after a time in `wanted` from now, with `drx`.
    pub(crate) fn tmsi_with(drx: ExtendedDrx, wanted: impl Fn(Option<Duration>) -> bool) -> u32 {
        (0x3632_0000..0x3642_0000)
            .find(|tmsi| wanted(drx.wait(*tmsi)))
            .expect("one of 2^20")
    }

    pub(crate) fn drx(cycle: u8, window: Option<u8>) -> ExtendedDrx {
        ExtendedDrx {
            cycle,
            window: window.and_then(std::num::NonZeroU8::new),
            is_paused: false,
        }
    }

    fn asking(cycle: u8, data: Value) -> AmfUe {
        let mut ue = AmfUe::new(1, 1);
        ue.power_saving_asked.extended_drx = Some(cycle);
        ue.am_data = Some(data);
        ue
    }

    fn all() -> Settings {
        Settings {
            max_cycle_ms: 10_485_760,
            ..Default::default()
        }
    }

    /// The cycle and the window in milliseconds.
    fn get(ue: &AmfUe, settings: &Settings) -> Option<(u128, Option<u128>)> {
        let drx = negotiate(ue, settings)?;
        Some((drx.cycle().as_millis(), drx.window().map(|w| w.as_millis())))
    }

    /// The example of TS 38.304 Annex A: the hashed ID 0x259DD322.
    #[test]
    fn the_hashed_id_of_the_specification_3632() {
        assert_eq!(ue_id_h(0x1234_1234), 0x259D_D322 >> 19);
    }

    #[test]
    fn the_octets_of_the_request_and_the_answer_3632() {
        for (value, cycle) in [
            (&[0x05][..], Some(5)),
            (&[0xF3, 0x07], Some(3)),
            (&[0x0C], Some(12)),
            (&[0x0D], Some(0)),
            (&[0x0F], Some(0)),
            (&[], None),
        ] {
            assert_eq!(read(value), cycle, "{value:02x?}");
        }
        assert_eq!(drx(2, None).ie(), [0x6E, 1, 0x02]);
        assert_eq!(drx(5, Some(16)).ie(), [0x6E, 2, 0x05, 0x0F]);
        assert_eq!(drx(5, Some(16)).for_ngap(), (5, Some(15)));
    }

    #[test]
    fn what_a_ue_gets_3632() {
        let none = || json!({});
        // The default needs no agreement about the H-SFN.
        let default = Settings::default();
        assert_eq!(get(&asking(0, none()), &default), Some((2_560, None)));
        assert_eq!(get(&asking(9, none()), &default), Some((10_240, None)));
        let mut ue = asking(9, none());
        ue.power_saving_asked.extended_drx = None;
        assert_eq!(get(&ue, &default), None);
        let off = Settings {
            enabled: false,
            ..all()
        };
        assert_eq!(get(&asking(9, none()), &off), None);

        let window = |cycle| get(&asking(cycle, none()), &all());
        assert_eq!(window(2), Some((10_240, None)));
        assert_eq!(window(3), Some((20_480, Some(10_240))));
        assert_eq!(window(4), Some((40_960, Some(20_480))));
        assert_eq!(window(12), Some((10_485_760, Some(20_480))));
    }

    #[test]
    fn the_subscription_shortens_the_cycle_3632() {
        let data = json!({
            "edrxParametersList": [
                { "ratType": "EUTRA", "edrxValue": "0001" },
                { "ratType": "NR", "edrxValue": "0110" },
                { "ratType": "NR_REDCAP", "edrxValue": "0100" },
            ],
            "ptwParametersList": [
                { "operationMode": "WB_N1", "ptwValue": "0001" },
                { "operationMode": "NR_N1", "ptwValue": "0000", "extendedPtwValue": "00000111" },
                { "operationMode": "NR_N1_REDCAP", "extendedPtwValue": "11111111" },
            ],
        });
        let mut ue = asking(9, data.clone());
        assert_eq!(get(&ue, &all()), Some((163_840, Some(10_240))));
        ue.redcap_indication = true;
        assert_eq!(get(&ue, &all()), Some((40_960, Some(40_960))));
        // The UE asks for less.
        assert_eq!(get(&asking(3, data), &all()), Some((20_480, Some(10_240))));
        // A window is not longer than the cycle.
        ue.power_saving_asked.extended_drx = Some(3);
        assert_eq!(get(&ue, &all()), Some((20_480, Some(20_480))));
        for wrong in ["", "01", "00110", "abcd"] {
            let data = json!({ "edrxParametersList": [{ "ratType": "NR", "edrxValue": wrong }] });
            assert_eq!(
                get(&asking(5, data), &all()),
                Some((81_920, Some(20_480))),
                "{wrong}"
            );
        }
    }

    /// With MICO mode there have to be two cycles in the active time.
    #[test]
    fn with_mico_mode_3632() {
        use crate::power_saving::{Mico, Timer};
        let with = |active: Option<u64>, is_over| {
            let mut ue = asking(1, json!({}));
            ue.mico = Some(Mico {
                active_time: active.map(Timer::of),
                t3512: Timer::of(3600),
                is_over,
            });
            get(&ue, &all()).is_some()
        };
        assert!(!with(None, false));
        assert!(!with(Some(10), false));
        assert!(with(Some(12), false));
        assert!(with(None, true));
    }

    #[test]
    fn the_settings_3632() {
        assert_eq!(Settings::default().check(), Ok(()));
        assert_eq!(all().check(), Ok(()));
        assert_eq!(Settings::default().warning(), None);
        let text = all().warning().expect("a warning");
        assert!(text.contains("10485760") && text.contains("Hyper-SFN"));
        let off = Settings {
            enabled: false,
            ..all()
        };
        assert_eq!(off.warning(), None);
        for (max_cycle_ms, paging_time_window_ms, is_right) in [
            (2_560, 1_280, true),
            (10_485_760, 40_960, true),
            (1_280, 1_280, false),
            (10_000, 1_280, false),
            (20_971_520, 1_280, false),
            (2_560, 0, false),
            (2_560, 1_000, false),
            (2_560, 42_240, false),
        ] {
            let settings = Settings {
                enabled: true,
                max_cycle_ms,
                paging_time_window_ms,
            };
            assert_eq!(settings.check().is_ok(), is_right, "{settings:?}");
        }
    }

    /// The UE of the example has UE_ID_H 1203. With a cycle of 4 hyperframes its window starts
    /// in hyperframe 3, 300 mod 8 = 4 steps after the start: 35.84 s into each cycle.
    #[test]
    fn the_windows_of_a_ue_3632() {
        let tmsi = 0x1234_1234;
        assert_eq!(ue_id_h(tmsi), 1203);
        let is = drx(4, Some(8));
        let ms = Duration::from_millis;
        // The GPS time 0, and one that is in use now, after a whole number of cycles.
        let epoch = ms(315_964_800_000 - 18_000);
        for origin in [epoch, epoch + ms(40_960 * 36_000_000)] {
            for (at, wait) in [
                (0, None), // The window of 10.24 s goes on into the next cycle.
                (5_119, None),
                (5_120, Some(28_720)),
                (20_000, Some(13_840)),
                (33_839, Some(1)),
                (33_840, None),
                (35_840, None),
                (40_959, None),
            ] {
                let got = is.next_window(tmsi, origin + ms(at));
                assert_eq!(got, wait.map(ms), "{at}");
            }
        }
        for short in 0..=2 {
            for at in [0, 3_000, 9_000] {
                assert_eq!(drx(short, None).next_window(tmsi, ms(at)), None);
            }
        }
    }

    /// A page goes on until the UE has listened.
    #[test]
    fn a_page_lasts_for_two_cycles_3632() {
        assert_eq!(drx(2, None).least_t3513(5), Duration::from_millis(4_096));
        assert_eq!(drx(0, None).least_t3513(1), Duration::from_millis(5_120));
        assert_eq!(drx(4, Some(8)).least_t3513(5), Duration::ZERO);
    }

    /// The old 5G-GUTI is used without it, until the UE has the new one.
    #[test]
    fn it_belongs_to_the_new_guti_3632() {
        let mut ue = AmfUe::new(1, 1);
        assert_eq!(in_use(&ue), None);
        ue.extended_drx = Some(drx(4, Some(8)));
        ue.next_guti.tmsi = 2;
        assert!(in_use(&ue).is_some(), "the first one");
        ue.current_guti.tmsi = 1;
        assert!(in_use(&ue).is_none(), "the page has the old one");
        ue.current_guti = ue.next_guti.clone();
        assert!(in_use(&ue).is_some());
        ue.next_guti.tmsi = 0;
        assert!(in_use(&ue).is_some());
        ue.extended_drx = ue.extended_drx.map(|drx| ExtendedDrx {
            is_paused: true,
            ..drx
        });
        assert!(in_use(&ue).is_none());
    }
}
