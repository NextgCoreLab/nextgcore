//! The slices that this AMF serves in its tracking areas, reported to the NSSF (TS 29.531
//! §5.3.2.2, TS 23.502 §5.2.16.3.2), with the slice groups of its gNBs (TS 23.501 §5.15.14,
//! #3716). Only with `amf.report_slices`: an NSSF that has the report of one AMF can take the
//! areas that no AMF reports as areas without slices.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use nextgcore_sbi::delegated::Producer;
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::types::{NfType, SbiServiceType};
use serde_json::{json, Value};

use crate::context::{PlmnId, SNssai, ServedArea, Tai5gs};
use crate::nssf_subscription::{refused, send, Attempts, Failure, SUPPORTED_FEATURES};
use crate::sbi_path::{SbiError, SbiResult};
use crate::slice_selection::snssai_to_json;

const PATH: &str = "/nnssf-nssaiavailability/v1/nssai-availability";

/// What the gNBs serve no more stays in the report for this long: a gNB that loses its
/// connection comes back in most cases, and without the report its UEs are refused their slices.
const GRACE: Duration = Duration::from_secs(60);

/// The report is sent again after this time. An NSSF can lose it when it is started again, and
/// the NRF does not tell of each start.
const AGAIN_AFTER: Duration = Duration::from_secs(300);

/// The `NssaiAvailabilityInfo` of `served` (TS 29.531 Table 6.2.6.2.2-1). `None` when there is
/// no slice in any area: the list has at least one entry, and an entry at least one slice.
fn document(served: &[ServedArea]) -> Option<Value> {
    let list = |slices: &[SNssai]| slices.iter().map(snssai_to_json).collect::<Vec<_>>();
    let entry = |one: &ServedArea| {
        let mut entry = json!({
            "tai": crate::namf_server::tai_json(&one.area),
            "supportedSnssaiList": list(&one.slices),
        });
        let groups = one.groups.iter();
        let groups: Vec<Value> = groups
            .map(|(id, slices)| json!({ "nsagIds": [id], "snssaiList": list(slices) }))
            .collect();
        if !groups.is_empty() {
            entry["nsagInfos"] = groups.into();
        }
        entry
    };
    let entries = served.iter().filter(|one| !one.slices.is_empty());
    let entries: Vec<Value> = entries.map(entry).collect();
    (!entries.is_empty()).then(|| {
        json!({
            "supportedNssaiAvailabilityData": entries,
            "supportedFeatures": SUPPORTED_FEATURES,
        })
    })
}

/// What the NSSF was told.
#[derive(Debug)]
struct Sent {
    document: Value,
    path: String,
    /// The NSSF that has it. `None` when the SCP chose one and did not name it.
    at: Option<Producer>,
    again_at: Instant,
}

type Seen = ((String, String, u32), Option<u8>, (u8, Option<u32>));

#[derive(Debug, Default)]
pub(crate) struct Report {
    /// When each slice was served last: PLMN, TAC, slice group if any, and slice.
    seen: BTreeMap<Seen, Instant>,
    sent: Option<Sent>,
    attempts: Attempts,
}

impl Report {
    /// `served`, and what was served less than [`GRACE`] ago.
    fn with_recent(&mut self, served: &[ServedArea], now: Instant) -> Vec<ServedArea> {
        for one in served {
            let plmn = &one.area.plmn_id;
            let area = (plmn.mcc(), plmn.mnc(), one.area.tac);
            let of_groups = one.groups.iter().map(|(id, slices)| (Some(*id), slices));
            for (group, slices) in of_groups.chain([(None, &one.slices)]) {
                for s in slices {
                    self.seen.insert((area.clone(), group, (s.sst, s.sd)), now);
                }
            }
        }
        self.seen
            .retain(|_, at| now.saturating_duration_since(*at) < GRACE);
        let mut areas: Vec<ServedArea> = Vec::new();
        for ((mcc, mnc, tac), group, (sst, sd)) in self.seen.keys() {
            let area = Tai5gs {
                plmn_id: PlmnId::new(mcc, mnc),
                tac: *tac,
            };
            if areas.last().is_none_or(|last| last.area != area) {
                areas.push(ServedArea {
                    area,
                    ..Default::default()
                });
            }
            if let Some(last) = areas.last_mut() {
                let slices = match group {
                    Some(id) => last.groups.entry(*id).or_default(),
                    None => &mut last.slices,
                };
                slices.push(SNssai { sst: *sst, sd: *sd });
            }
        }
        areas
    }

    /// The NSSF can have lost the report.
    pub(crate) fn make_again(&mut self, now: Instant) {
        if let Some(sent) = &mut self.sent {
            sent.again_at = now;
        }
    }

    /// Tell the NSSF that `find` gives of `served`, if it does not know it. Whether that
    /// changed what it knows.
    pub(crate) async fn maintain<F: Future<Output = SbiResult<Producer>>>(
        &mut self,
        served: &[ServedArea],
        nf_id: &str,
        now: Instant,
        find: impl FnOnce() -> F,
    ) -> bool {
        let document = document(&self.with_recent(served, now));
        let is_known = match (&self.sent, &document) {
            (Some(sent), Some(document)) => sent.document == *document && now < sent.again_at,
            (None, None) => true,
            _ => false,
        };
        if is_known || !self.attempts.are_due(now) {
            return false;
        }
        let result = match document {
            Some(document) => self.put(document, nf_id, now, find).await,
            None => self.delete().await.map(|()| true),
        };
        match result {
            Ok(is_changed) => {
                self.attempts = Attempts::default();
                is_changed
            }
            Err(failure) => {
                let what = "The NSSF does not know which slices are served in which tracking area";
                self.attempts.failed(what, &failure, now);
                false
            }
        }
    }

    async fn put<F: Future<Output = SbiResult<Producer>>>(
        &mut self,
        document: Value,
        nf_id: &str,
        now: Instant,
        find: impl FnOnce() -> F,
    ) -> Result<bool, Failure> {
        let nssf = find().await.map_err(|e| match e {
            SbiError::NfInstanceNotFound => Failure::NoNssf,
            e => Failure::Other(e.to_string()),
        })?;
        let path = format!("{PATH}/{nf_id}");
        let request = SbiRequest::put(&path)
            .with_json_body(&document)
            .map_err(|e| Failure::Other(e.to_string()))?;
        let response = send(&nssf, request).await?;
        if !response.is_success() {
            return Err(refused(response.status));
        }
        let service = SbiServiceType::NnssfNssaiavailability;
        let at = crate::sbi_path::made_at(&nssf, &response, NfType::Nssf, service).await;
        let is_changed = self.sent.as_ref().is_none_or(|s| s.document != document);
        self.sent = Some(Sent {
            document,
            path,
            at: at.ok().map(|(host, port)| Producer::At(host, port)),
            again_at: now + AGAIN_AFTER,
        });
        Ok(is_changed)
    }

    /// Take back what the NSSF was told.
    async fn delete(&mut self) -> Result<(), Failure> {
        let to = self.sent.as_ref();
        if let Some((sent, at)) = to.and_then(|sent| Some((sent, sent.at.as_ref()?))) {
            let response = send(at, SbiRequest::delete(&sent.path)).await?;
            // 404: it has nothing of this AMF.
            if !response.is_success() && response.status != 404 {
                return Err(refused(response.status));
            }
        }
        self.sent = None;
        Ok(())
    }

    /// The AMF ends.
    pub(crate) async fn end(&mut self) {
        if let Err(failure) = self.delete().await {
            log::warn!("The NSSF keeps the slices of this AMF: {failure:?}");
        }
    }
}

pub(crate) fn of_this_amf() -> &'static tokio::sync::Mutex<Report> {
    static OURS: OnceLock<tokio::sync::Mutex<Report>> = OnceLock::new();
    OURS.get_or_init(Default::default)
}

#[cfg(test)]
#[path = "nssf_availability_tests.rs"]
mod tests;
