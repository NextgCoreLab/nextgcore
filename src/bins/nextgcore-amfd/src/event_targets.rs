//! Which UEs a Namf_EventExposure subscription is about (TS 29.518 Table 6.2.6.2.2-1 NOTE 2):
//! one UE, a group of UEs or any UE. A UE is in the groups that the `internalGroupIds` of its
//! subscription name (TS 29.503 §6.1.6.2.4, TS 23.501 §5.9.7).

use crate::context::{amf_self, AmfUe, EventSubscription};
use serde_json::Value;

/// The am-data member with the groups.
pub(crate) const GROUPS: &str = "internalGroupIds";

/// What a subscription can name a UE by.
#[derive(Debug, Clone, Copy, Default)]
pub struct EventUe<'a> {
    pub supi: Option<&'a str>,
    pub gpsi: Option<&'a str>,
    pub pei: Option<&'a str>,
    pub(crate) am_data: Option<&'a Value>,
}

impl<'a> EventUe<'a> {
    /// A UE of which only the SUPI is known, so none of its groups.
    pub fn by_supi(supi: Option<&'a str>) -> Self {
        Self {
            supi,
            ..Self::default()
        }
    }

    /// The groups the UE is in.
    pub(crate) fn groups(self) -> impl Iterator<Item = &'a str> {
        let list = self.am_data.and_then(|d| d.get(GROUPS)?.as_array());
        list.into_iter().flatten().filter_map(Value::as_str)
    }
}

impl<'a> From<&'a AmfUe> for EventUe<'a> {
    fn from(ue: &'a AmfUe) -> Self {
        Self {
            supi: ue.supi.as_deref(),
            gpsi: ue.gpsi.as_deref(),
            pei: ue.pei.as_deref(),
            am_data: ue.am_data.as_ref(),
        }
    }
}

/// A `GroupId` (TS 29.571 Table 5.3.2-1): Group Service Identifier, MCC, MNC and Local Group
/// ID (TS 23.003 §19.9).
pub(crate) fn is_group_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split('-').collect();
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    matches!(parts[..], [service, mcc, mnc, local]
        if service.len() == 8 && hex(service)
            && mcc.len() == 3 && digits(mcc)
            && matches!(mnc.len(), 2 | 3) && digits(mnc)
            && matches!(local.len(), 2..=20) && local.len() % 2 == 0 && hex(local))
}

/// Whether the groups of `am_data` are a list of `GroupId`, or absent.
pub(crate) fn groups_are_readable(am_data: &Value) -> bool {
    am_data.get(GROUPS).is_none_or(|groups| {
        let list = groups.as_array();
        list.is_some_and(|l| l.iter().all(|g| g.as_str().is_some_and(is_group_id)))
    })
}

impl EventSubscription {
    /// The group that it is about, if it is about one.
    pub(crate) fn group(&self) -> Option<&str> {
        let of_one = self.supi.is_some() || self.gpsi.is_some() || self.pei.is_some();
        self.group_id.as_deref().filter(|_| !of_one && !self.any_ue)
    }

    /// Whether it names `ue`, or a group that `ue` is in.
    pub(crate) fn names(&self, ue: EventUe) -> bool {
        let same =
            |own: &Option<String>, of_ue: Option<&str>| own.is_some() && own.as_deref() == of_ue;
        same(&self.supi, ue.supi)
            || same(&self.gpsi, ue.gpsi)
            || same(&self.pei, ue.pei)
            || self
                .group()
                .is_some_and(|own| ue.groups().any(|g| g.eq_ignore_ascii_case(own)))
    }

    /// The reports of one event about one UE after which there are no more. A ONE_TIME
    /// subscription for a group has one for each member.
    pub(crate) fn max_reports_per_ue(&self) -> Option<u32> {
        match self.one_time && self.group().is_some() {
            true => Some(1),
            false => self.max_reports,
        }
    }

    /// `ue`, a member of the group, came from another AMF, where these reports were `left` for
    /// it. They are what it has left here (TS 29.518 §5.2.2.2.1.1: "individual UE specific
    /// event details ... shall be taken into account").
    pub(crate) fn member_came(&mut self, ue: &str, left: &[(String, u32)]) {
        let Some(max) = self.max_reports_per_ue() else {
            return;
        };
        for (event, left) in left {
            if self.event_types.contains(event) {
                let key = (event.clone(), ue.to_string());
                let made = self.reports_made.entry(key).or_default();
                *made = (*made).max(max.saturating_sub(*left));
            }
        }
    }

    /// The whole subscription ends with the first report.
    pub(crate) fn ends_with_a_report(&self) -> bool {
        self.one_time && self.group().is_none()
    }
}

/// The registered UEs that `sub` is about: the UE it names, the members of its group, or
/// every UE.
pub(crate) fn registered_targets(sub: &EventSubscription) -> Vec<AmfUe> {
    let ctx = amf_self();
    let Ok(guard) = ctx.read() else {
        return Vec::new();
    };
    // R27: every UE the live store holds (a UE published by the NGAP path is in
    // the store, not necessarily in `amf_ue_list`).
    let ues: Vec<AmfUe> = if sub.any_ue || sub.group().is_some() {
        let held = guard.ue_store().snapshot().into_iter();
        held.filter(|(_, record)| !record.is_provisional())
            .map(|(_, record)| record.amf_ue)
            .filter(|ue| sub.any_ue || sub.names(ue.into()))
            .collect()
    } else {
        let supi = sub.supi.as_deref();
        supi.and_then(|s| guard.amf_ue_find_by_supi(s))
            .or_else(|| guard.amf_ue_find_by_gpsi(sub.gpsi.as_deref()?))
            .or_else(|| guard.amf_ue_find_by_pei(sub.pei.as_deref()?))
            .into_iter()
            .collect()
    };
    let store = guard.ue_store();
    ues.into_iter()
        .filter(|ue| store.get(ue.id).is_some_and(|r| r.is_registered()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_group_id_is_as_ts_23_003_has_it_2833() {
        for id in [
            "0000000a-001-01-0A",
            "FFFFFFFF-310-410-00112233445566778899",
        ] {
            assert!(is_group_id(id), "{id}");
        }
        for id in [
            "",
            "group-1",
            "0000000-001-01-0A",
            "0000000g-001-01-0A",
            "0000000a-01-01-0A",
            "0000000a-001-1-0A",
            "0000000a-001-0a-0A",
            "0000000a-001-01-",
            "0000000a-001-01-0",
            "0000000a-001-01-0A1",
            "0000000a-001-01-0g",
            "0000000a-001-01-0011223344556677889900",
            "0000000a-001-01-0A-0A",
        ] {
            assert!(!is_group_id(id), "{id}");
        }
        for (data, readable) in [
            (json!({}), true),
            (json!({ GROUPS: [] }), true),
            (json!({ GROUPS: ["0000000a-001-01-0A"] }), true),
            (json!({ GROUPS: ["0000000a-001-01-0A", "x"] }), false),
            (json!({ GROUPS: [1] }), false),
            (json!({ GROUPS: "0000000a-001-01-0A" }), false),
        ] {
            assert_eq!(groups_are_readable(&data), readable, "{data}");
        }
    }
}
