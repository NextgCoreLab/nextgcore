//! QoS flows from an earlier time in EPS that end when their session goes to EPS again (#3807).
//!
//! A QoS flow without an EPS bearer does not go to EPS with the UE (TS 24.501 §6.1.4.1). The rules
//! of these flows have the bearer identity in their IDs, and in EPS the MME can give it to a new
//! bearer. So they go with the request that sends the downlink to the SGW: when that fails, the
//! session is in 5GS as before, with these flows.

use super::{dedicated_dl_pdr_id, session_bearers, DEDICATED_RULE_BASE};
use crate::context::{smf_self, SmfBearer, SmfSess};
use crate::n4_build::SessionModificationParams;

pub(crate) struct EndedFlows {
    sess_id: u64,
    bearers: Vec<SmfBearer>,
}

impl EndedFlows {
    /// Those that `is_over` names, but the default one: `params` get the removal of their rules.
    pub(crate) fn new(
        sess: &SmfSess,
        is_over: impl Fn(&SmfBearer) -> bool,
        params: &mut SessionModificationParams,
    ) -> Self {
        let others = session_bearers(sess).into_iter().skip(1);
        let bearers: Vec<_> = others.filter(is_over).collect();
        for ebi in bearers.iter().map(|b| b.ebi) {
            let id = DEDICATED_RULE_BASE + ebi;
            params.remove_pdr_ids.push(id.into());
            params.remove_qer_ids.push(id.into());
            if sess.dedicated_dl_ebis.contains(&ebi) {
                params.remove_pdr_ids.push(dedicated_dl_pdr_id(ebi));
            }
        }
        let sess_id = sess.id;
        Self { sess_id, bearers }
    }

    /// The UPF has made the change.
    pub(crate) fn done(self) {
        let ctx = smf_self();
        let Ok(ctx) = ctx.read() else { return };
        for bearer in &self.bearers {
            ctx.bearer_remove(bearer.id);
        }
        ctx.sess_modify(self.sess_id, |s| {
            (s.dedicated_dl_ebis).retain(|e| !self.bearers.iter().any(|b| b.ebi == *e));
        });
    }
}
