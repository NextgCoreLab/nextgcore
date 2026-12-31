//! #3921: a change of the policy data of a UE while the AMF or the SMF waits for the answer to
//! its policy create (TS 29.507 §4.2.2, TS 29.512 §4.2.2).
//!
//! The consumer does not know the association yet, so it refuses an UpdateNotify with 404. And
//! the create may store and answer what it read before the change. So until the create is
//! answered,
//! - no UpdateNotify of the SM policy goes out: the create has the turn
//!   (`PcfSess::sm_notify_order`), and
//! - a change of the policy data is remembered, and looked up when the create ends.
//!
//! The first UpdateNotify can still overtake the answer on its way. So a 404 within
//! `ANSWER_ON_ITS_WAY` of the answer is tried again, with growing pauses. Later, and after an
//! update that the consumer took, it means that the consumer does not have the association.
//!
//! The UE policy is not here: its data is read when the association exists, and the AMF gets it
//! by an N1N2 transfer, which needs no association.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::context::PcfSess;

/// How long after its answer the consumer may not know the association yet.
const ANSWER_ON_ITS_WAY: Duration = Duration::from_secs(5);

/// The wait after the first such 404. It doubles with each further one.
pub(crate) const FIRST_EARLY_WAIT: Duration = Duration::from_millis(100);

#[derive(Debug, Default, Clone, Copy)]
enum State {
    /// Not since this PCF runs.
    #[default]
    Known,
    Open {
        data_changed: bool,
    },
    Answered(Instant),
}

/// The create of an association. Every copy of the association shares it.
#[derive(Debug, Default)]
pub struct PolicyCreate(Mutex<State>);

impl PolicyCreate {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn open(&self) {
        *self.state() = State::Open {
            data_changed: false,
        };
    }

    /// The create has its answer. Whether the policy data changed meanwhile.
    fn end(&self) -> bool {
        let was = std::mem::replace(&mut *self.state(), State::Answered(Instant::now()));
        matches!(was, State::Open { data_changed: true })
    }

    /// The consumer took an update, or the association is gone: a 404 is right from now on.
    pub(crate) fn settle(&self) {
        let mut state = self.state();
        if matches!(*state, State::Answered(_)) {
            *state = State::Known;
        }
    }

    /// The policy data changed. True when the create is open: it is looked up when that ends.
    pub(crate) fn defer(&self) -> bool {
        match &mut *self.state() {
            State::Open { data_changed } => {
                *data_changed = true;
                true
            }
            _ => false,
        }
    }

    /// Whether a 404 can mean that the answer to the create is still on its way.
    pub(crate) fn answer_on_its_way(&self) -> bool {
        matches!(*self.state(), State::Answered(at) if at.elapsed() < ANSWER_ON_ITS_WAY)
    }
}

/// Held by the create of an SM policy until it has its answer.
pub(crate) struct OpenSm {
    create: Arc<PolicyCreate>,
    sess_id: u64,
    supi: String,
    _turn: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl OpenSm {
    /// Before the association can be notified of, or its policy data is read.
    pub(crate) fn begin(sess: &PcfSess, supi: &str) -> Self {
        let create = sess.create.clone();
        create.open();
        Self {
            create,
            sess_id: sess.id,
            supi: supi.to_string(),
            // Nobody else has the turn of a new association.
            _turn: sess.sm_notify_order.clone().try_lock_owned().ok(),
        }
    }
}

impl Drop for OpenSm {
    fn drop(&mut self) {
        if self.create.end() {
            let supi = std::mem::take(&mut self.supi);
            spawn(crate::app::sm_policy_data_changed_in_create(
                supi,
                self.sess_id,
            ));
        }
    }
}

/// The open creates of AM policies by SUPI. The data is read before there is an association.
static OPEN_AM: LazyLock<Mutex<HashMap<String, Vec<Arc<PolicyCreate>>>>> =
    LazyLock::new(Default::default);

fn open_am() -> MutexGuard<'static, HashMap<String, Vec<Arc<PolicyCreate>>>> {
    OPEN_AM.lock().unwrap_or_else(|e| e.into_inner())
}

/// [`PolicyCreate::defer`] for the AM policy creates of `supi`.
pub(crate) fn defer_am(supi: &str) -> bool {
    let open = open_am();
    let creates = open.get(supi).into_iter().flatten();
    // Each of them, so no `any`.
    creates.filter(|create| create.defer()).count() > 0
}

/// The SUPIs of the AM policy creates that are open.
pub(crate) fn am_policies_in_create() -> std::collections::BTreeSet<String> {
    open_am().keys().cloned().collect()
}

/// Held by the create of an AM policy until it has its answer.
pub(crate) struct OpenAm {
    pub(crate) create: Arc<PolicyCreate>,
    supi: String,
}

impl OpenAm {
    /// Before the policy data is read.
    pub(crate) fn begin(supi: &str) -> Self {
        let create = Arc::new(PolicyCreate::default());
        create.open();
        let mut open = open_am();
        open.entry(supi.to_string())
            .or_default()
            .push(create.clone());
        Self {
            create,
            supi: supi.to_string(),
        }
    }
}

impl Drop for OpenAm {
    fn drop(&mut self) {
        let supi = std::mem::take(&mut self.supi);
        let changed = self.create.end();
        {
            let mut open = open_am();
            if let Some(creates) = open.get_mut(&supi) {
                creates.retain(|c| !Arc::ptr_eq(c, &self.create));
                if creates.is_empty() {
                    open.remove(&supi);
                }
            }
        }
        if changed {
            spawn(crate::app::am_policy_data_changed_in_create(supi));
        }
    }
}

fn spawn(look_up: impl std::future::Future<Output = ()> + Send + 'static) {
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(look_up);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_404_is_early_only_right_after_the_answer_3921() {
        let create = PolicyCreate::default();
        assert!(!create.answer_on_its_way(), "one from before this PCF ran");
        create.open();
        assert!(!create.answer_on_its_way(), "not answered");
        assert!(create.defer());
        assert!(create.end(), "the data changed");
        assert!(create.answer_on_its_way());
        assert!(!create.defer(), "the create has ended");
        create.settle();
        assert!(!create.answer_on_its_way(), "it took an update");
        let before = Instant::now().checked_sub(ANSWER_ON_ITS_WAY * 2).unwrap();
        *create.state() = State::Answered(before);
        assert!(!create.answer_on_its_way());
    }

    #[test]
    fn an_am_policy_create_is_open_for_its_ue_only_3921() {
        let (supi, other) = ("imsi-001010000039218", "imsi-001010000039219");
        let first = OpenAm::begin(supi);
        let second = OpenAm::begin(supi);
        assert!(!defer_am(other));
        drop(first);
        assert!(defer_am(supi), "the second is open");
        drop(second);
        assert!(!defer_am(supi));
        assert!(!open_am().contains_key(supi));
    }
}
