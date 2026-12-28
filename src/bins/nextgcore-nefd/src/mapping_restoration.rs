//! The NEF stores its UE ID mappings at the UDR again after a data loss there (TS 23.527
//! §6.7.2, #3675).
//!
//! The UDR says so with a `DataRestorationNotification` (TS 29.504 §6.1.5a.2.2), at the callback
//! URI of [`crate::udm_restoration`]. All mappings are at one UDR ([`crate::producer`]), and
//! [`ueid_mapping::store_again`] writes one at a time, so this run has neither lanes nor parallel
//! requests. It goes on until the UDR has taken or refused each mapping.
//!
//! The UDR refuses a mapping when another one has its Application Layer ID or its GPSI. That one
//! may be an older state of a mapping that is still to be stored, from a backup of the UDR. So a
//! refused mapping has another turn after others were stored, and is given up when that does not
//! help.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use nextgcore_sbi::data_loss::{Affected, DataLoss};
use nextgcore_sbi::types::NfType;
use serde_json::Value;

use crate::context::{nef_self, NefUeIdProvisioning};
use crate::ueid_mapping::{self, Again};
use crate::{producer, udm_restoration};

/// The pause when the UDR does not take a mapping, doubled up to the longest one.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);

/// What a notification of the UDR says of the mappings.
pub(crate) struct Loss {
    lost: DataLoss,
    /// The subscribers have to be served by another UDR group.
    moves_udr: bool,
    is_to_restore: bool,
}

impl Loss {
    /// The error names the member that is not valid.
    pub(crate) fn of(mut body: Value) -> Result<Self, String> {
        DataLoss::of(body.clone())?;
        let moves_udr = body["udrRediscoveryInd"] == true;
        // It "shall only be present when udrRediscoveryInd is present and set to true".
        let is_to_restore = !(moves_udr && body["noResynchronizationRequired"] == true);
        if let Some(members) = body.as_object_mut() {
            // The NEF does not know the SUPI.
            members.remove("supiRanges");
            // The UDR with the data of any UE has all mappings, whoever its subscribers are.
            if members.get("anyUeInd").is_some_and(|any| *any == true) {
                members.remove("gpsiRanges");
            }
            // "not applicable when udrRediscoveryInd is present with value true"
            if moves_udr {
                members.remove("recoveryTime");
            }
        }
        Ok(Self {
            lost: DataLoss::of(body)?,
            moves_udr,
            is_to_restore,
        })
    }

    fn affects(&self, mapping: &NefUeIdProvisioning) -> bool {
        let gpsi = mapping.info["rsUeIdMappingInfo"]["gpsi"].as_str();
        self.lost.affects(&Affected {
            gpsis: gpsi.into_iter().collect(),
            synchronized: mapping.synchronized_at,
            ..Default::default()
        })
    }
}

/// The mappings to store again, by the ID of their provisioning.
struct Run {
    waiting: VecDeque<String>,
    /// Those that the UDR refused since it took another one.
    refused: Vec<String>,
    /// One is sent now. It is in neither list, so another loss adds it again.
    sending: bool,
    running: bool,
    /// The last one, when the UDR did not take a mapping.
    pause: Option<Duration>,
    restored: u64,
    given_up: u64,
}

static RUN: Mutex<Run> = Mutex::new(Run::new());

fn run() -> MutexGuard<'static, Run> {
    RUN.lock().unwrap_or_else(|e| e.into_inner())
}

impl Run {
    const fn new() -> Self {
        Self {
            waiting: VecDeque::new(),
            refused: Vec::new(),
            sending: false,
            running: false,
            pause: None,
            restored: 0,
            given_up: 0,
        }
    }

    fn add(&mut self, id: String) {
        self.refused.retain(|other| *other != id);
        if !self.waiting.contains(&id) {
            self.waiting.push_back(id);
        }
    }

    /// The next one to send. `None` ends the run.
    fn next(&mut self) -> Option<String> {
        let next = self.waiting.pop_front();
        self.sending = next.is_some();
        if next.is_none() {
            let left = std::mem::take(&mut self.refused).len();
            self.given_up += left as u64;
            self.running = false;
            if left > 0 {
                log::warn!(
                    "{left} UE ID mappings are not at the UDR any more: other mappings have their \
                     Application Layer ID or GPSI"
                );
            }
            log::info!("The restoration of the UE ID mappings at the UDR has ended");
        }
        next
    }

    /// What came of `id`. How long to wait before the next one, `usual` when the UDR answered.
    fn note(&mut self, id: String, again: Again, usual: Duration) -> Duration {
        self.sending = false;
        let last = self.pause.take();
        match again {
            Again::Stored => {
                self.restored += 1;
                self.waiting.extend(self.refused.drain(..));
            }
            Again::Gone => {}
            // Another loss was told meanwhile.
            Again::Refused if self.waiting.contains(&id) => {}
            Again::Refused => self.refused.push(id),
            Again::Failed(why) => {
                self.add(id);
                if last.is_none() {
                    log::warn!("The UDR does not take the UE ID mappings now, they wait: {why}");
                }
                let next = last.map_or(FIRST_PAUSE, |last| (last * 2).min(LONGEST_PAUSE));
                self.pause = Some(next);
                return next;
            }
        }
        usual
    }

    fn count(&self) -> usize {
        self.waiting.len() + self.refused.len() + usize::from(self.sending)
    }
}

/// Store the affected mappings again.
pub(crate) async fn begin(loss: Loss) {
    if loss.moves_udr {
        log::info!("The UDR group of UEs changed: the UDRs are discovered again");
        producer::search(NfType::Udr).await;
    }
    if !loss.is_to_restore {
        return;
    }
    let affected = match nef_self().read() {
        Ok(c) => c.ueid_provisionings_where(|mapping| loss.affects(mapping)),
        Err(_) => return,
    };
    if affected.is_empty() {
        return;
    }
    log::warn!(
        "A data loss at the UDR: {} UE ID mappings are to be stored there again",
        affected.len()
    );
    let several = affected.len() > 1;
    {
        let mut run = run();
        for mapping in affected {
            run.add(mapping.id);
        }
        if std::mem::replace(&mut run.running, true) {
            return;
        }
    }
    work_off(several).await;
}

async fn work_off(several: bool) {
    let pace = udm_restoration::pace();
    if several {
        // Not all NFs start together.
        tokio::time::sleep(pace.starts_within.mul_f64(rand::random())).await;
    }
    let usual = Duration::from_secs_f64(1.0 / pace.per_second);
    loop {
        // The guard is not held over the request.
        let next = run().next();
        let Some(id) = next else { return };
        let again = ueid_mapping::store_again(&id).await;
        let wait = run().note(id, again, usual);
        tokio::time::sleep(wait).await;
    }
}

pub(crate) fn render(out: &mut String) {
    let (waiting, restored, given_up) = {
        let run = run();
        (run.count(), run.restored, run.given_up)
    };
    nextgcore_metrics::nf::write_metric(
        out,
        "nef_udr_restoration_waiting_mappings",
        "gauge",
        "UE ID mappings that are not yet stored at the UDR again after a data loss (TS 23.527 §6.7)",
        waiting,
    );
    let total = "nef_udr_restoration_mappings_total";
    let help = "UE ID mappings that left the restoration at the UDR, by result";
    nextgcore_metrics::nf::write_header(out, total, "counter", help);
    for (result, n) in [("restored", restored), ("given_up", given_up)] {
        let _ = writeln!(out, "{total}{{result=\"{result}\"}} {n}");
    }
}

#[cfg(test)]
#[path = "mapping_restoration_tests.rs"]
mod tests;
