//! Which location reports the AMF needs from the gNB of a connected UE (TS 23.502 §4.10):
//! those the event subscriptions ask for (TS 29.518 §5.3), and single ones.
//!
//! The NGAP task sends the requests (`ngap_path/location_reporting.rs`).

use crate::context::{AmfUe, EventArea, EventSubscription, PlmnId};
use crate::event_targets::EventUe;
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};
use tokio::sync::oneshot;

/// maxnoofTAIinAoI and maxnoofCellinAoI (TS 38.413 §9.3.1.66).
const MAX_TAIS: usize = 16;
const MAX_CELLS: usize = 256;

/// An area a gNB can track the UE's presence in. The elements are sorted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Area {
    Tais(Vec<([u8; 3], u32)>),
    Cells(Vec<AreaCell>),
}

/// An NR or E-UTRA cell of an [`Area`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct AreaCell {
    pub(crate) plmn: [u8; 3],
    pub(crate) eutra: bool,
    pub(crate) cell: u64,
}

fn plmn_octets(p: &PlmnId) -> [u8; 3] {
    [
        p.mcc2 << 4 | p.mcc1 & 0x0F,
        p.mnc3 << 4 | p.mcc3 & 0x0F,
        p.mnc2 << 4 | p.mnc1 & 0x0F,
    ]
}

impl Area {
    /// The area of a subscription as the AMF itself evaluates it: by its tracking areas,
    /// else by its cells. `None` when the AMF does not know what it consists of.
    pub(crate) fn of(area: &EventArea) -> Option<Self> {
        if !area.is_evaluable() {
            return None;
        }
        Some(if area.tracking_area_list.is_empty() {
            let cells: BTreeSet<_> = area
                .cells
                .iter()
                .map(|c| AreaCell {
                    plmn: plmn_octets(&c.plmn_id),
                    eutra: c.eutra,
                    cell: c.cell_id & 0xF_FFFF_FFFF,
                })
                .collect();
            Self::Cells(cells.into_iter().collect())
        } else {
            let tais: BTreeSet<_> = area
                .tracking_area_list
                .iter()
                .map(|t| (plmn_octets(&t.plmn_id), t.tac & 0xFF_FFFF))
                .collect();
            Self::Tais(tais.into_iter().collect())
        })
    }

    fn fits(&self) -> bool {
        match self {
            Self::Tais(tais) => tais.len() <= MAX_TAIS,
            Self::Cells(cells) => cells.len() <= MAX_CELLS,
        }
    }
}

/// What the gNB of one UE has to report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LocationNeed {
    /// Each change of the serving cell.
    pub(crate) serving_cell: bool,
    /// The presence in these areas.
    pub(crate) areas: BTreeSet<Area>,
}

impl LocationNeed {
    fn add(&mut self, sub: &EventSubscription) {
        let has = |event: &str| sub.event_types.iter().any(|t| t == event);
        // Not for a subscription to any UE: reports of each cell change are "only applied for
        // a limited number of subscribers" (TS 23.502 §4.10 NOTE 1). It gets the changes that
        // the AMF learns otherwise. A change of the RAN node is a handover, which the AMF
        // sees itself.
        let by_cell = sub.location_filters.is_empty()
            || sub
                .location_filters
                .iter()
                .any(|f| f == "TAI" || f == "CELL_ID");
        self.serving_cell |= has("LOCATION_REPORT") && !sub.any_ue && by_cell;
        if has("PRESENCE_IN_AOI_REPORT") {
            for area in sub.areas.iter().filter_map(Area::of) {
                if area.fits() {
                    self.areas.insert(area);
                } else {
                    // The AMF evaluates it itself, from the serving cell.
                    self.serving_cell = true;
                }
            }
        }
    }

    fn join(&mut self, other: &Self) {
        self.serving_cell |= other.serving_cell;
        self.areas.extend(other.areas.iter().cloned());
    }
}

/// The needs of all event subscriptions at one time.
#[derive(Debug, Default)]
pub(crate) struct LocationNeeds {
    /// By SUPI, GPSI or PEI, which have different forms.
    by_identity: HashMap<String, LocationNeed>,
    /// By group, in lower case.
    by_group: HashMap<String, LocationNeed>,
    any_ue: LocationNeed,
    /// The first expiry of the subscriptions it was made from.
    ends: Option<SystemTime>,
}

impl LocationNeeds {
    pub(crate) fn from_subscriptions<'a>(
        subscriptions: impl Iterator<Item = &'a EventSubscription>,
        now: SystemTime,
    ) -> Self {
        let mut needs = Self::default();
        for sub in subscriptions.filter(|s| s.expiry.is_none_or(|e| e > now)) {
            let mut need = LocationNeed::default();
            need.add(sub);
            if need == LocationNeed::default() {
                continue;
            }
            needs.ends = [needs.ends, sub.expiry].into_iter().flatten().min();
            if sub.any_ue {
                needs.any_ue.join(&need);
                continue;
            }
            if let Some(group) = sub.group() {
                let group = group.to_ascii_lowercase();
                needs.by_group.entry(group).or_default().join(&need);
            }
            for id in [&sub.supi, &sub.gpsi, &sub.pei].into_iter().flatten() {
                needs.by_identity.entry(id.clone()).or_default().join(&need);
            }
        }
        needs
    }

    /// Whether a subscription it was made from has expired.
    pub(crate) fn ended(&self, now: SystemTime) -> bool {
        self.ends.is_some_and(|end| end <= now)
    }

    pub(crate) fn of(&self, ue: &AmfUe) -> LocationNeed {
        let mut need = self.any_ue.clone();
        for id in [&ue.supi, &ue.gpsi, &ue.pei].into_iter().flatten() {
            if let Some(own) = self.by_identity.get(id) {
                need.join(own);
            }
        }
        for group in EventUe::from(ue).groups() {
            if let Some(of_group) = self.by_group.get(&group.to_ascii_lowercase()) {
                need.join(of_group);
            }
        }
        need
    }
}

/// A wait for one report about a UE.
pub(crate) struct DirectRequest {
    pub(crate) amf_ue_ngap_id: u64,
    /// The UE after the report, and whether that location is the current one rather than the
    /// last known. `None` when the gNB gave none.
    pub(crate) reply: oneshot::Sender<Option<(AmfUe, bool)>>,
}

static DIRECT_REQUESTS: Mutex<Vec<DirectRequest>> = Mutex::new(Vec::new());

/// The longest wait for the report. The gNB "should send the Location Report promptly"; for a
/// UE in RRC_INACTIVE it pages first.
const DIRECT_REPORT_WAIT: Duration = Duration::from_secs(5);

/// The requests for the UEs that `mine` names, taken by the NGAP task that serves them.
pub(crate) fn take_direct_requests(mine: impl Fn(u64) -> bool) -> Vec<DirectRequest> {
    let mut requests = DIRECT_REQUESTS.lock().unwrap_or_else(|e| e.into_inner());
    requests.retain(|r| !r.reply.is_closed());
    let (taken, left) = std::mem::take(&mut *requests)
        .into_iter()
        .partition(|r| mine(r.amf_ue_ngap_id));
    *requests = left;
    taken
}

/// Ask the gNB of connected `ue` where the UE is. The UE as it is after the report, and
/// whether the location is the current one; `None` without a report in time.
pub(crate) async fn current_location(ue: &AmfUe) -> Option<(AmfUe, bool)> {
    let served = {
        let ctx = crate::context::amf_self();
        let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
        ctx.ue_store().contains(ue.id)
    };
    if !served {
        return None;
    }
    let (reply, answer) = oneshot::channel();
    DIRECT_REQUESTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(DirectRequest {
            amf_ue_ngap_id: ue.id,
            reply,
        });
    tokio::time::timeout(DIRECT_REPORT_WAIT, answer)
        .await
        .ok()?
        .ok()?
}
