//! DNS contexts of an SMF that is gone (#3049).
//!
//! A DNS context is removed by its SMF's DELETE. An SMF that died sends none, and its
//! contexts would stay until the EASDF is full. So the EASDF asks the NRF for the profile
//! of each SMF that owns a context (NFProfileRetrieval, TS 29.510 §5.2.2). An SMF that is
//! deregistered, or that the NRF dropped after missed heartbeats, is answered 404; when
//! that lasts for the whole delay, its contexts are removed.
//!
//! Asked, not subscribed to: a notification that is missed while the NRF or this EASDF
//! restarts would never come again. An NRF that does not answer changes nothing. A
//! context without a verified owner (the `dev` profile) is not covered.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use nextgcore_sbi::client::SbiClient;
use nextgcore_sbi::message::SbiRequest;
use nextgcore_sbi::sweep::{sweep, SweepLimits, Verdict};

use crate::context::easdf_self;

/// Default of `easdf.dns.smf_lost_grace_s`. Long enough for an SMF, or an NRF that lost
/// its registrations, to come back.
pub const DEFAULT_GRACE: Duration = Duration::from_secs(300);

/// The time between two passes.
const INTERVAL: Duration = Duration::from_secs(30);

/// The limit of one NRF request.
const NRF_TIMEOUT: Duration = Duration::from_secs(5);

const LIMITS: SweepLimits = SweepLimits {
    per_peer: 4,
    global: 4,
    budget: Duration::from_secs(20),
};

/// Since when the NRF does not know an SMF.
#[derive(Debug, Default)]
pub struct Watch {
    gone_since: HashMap<String, Instant>,
}

impl Watch {
    /// Take in what the NRF said: `(SMF, registered)`, only for the SMFs it answered for.
    /// `owners` are all SMFs with a context. Returns those gone for `grace`.
    fn observe(
        &mut self,
        owners: &[String],
        answers: &[(String, bool)],
        now: Instant,
        grace: Duration,
    ) -> Vec<String> {
        self.gone_since.retain(|smf, _| owners.contains(smf));
        let mut lost = Vec::new();
        for (smf, registered) in answers {
            if *registered {
                self.gone_since.remove(smf);
                continue;
            }
            let since = *self.gone_since.entry(smf.clone()).or_insert(now);
            if now.saturating_duration_since(since) >= grace {
                self.gone_since.remove(smf);
                lost.push(smf.clone());
            }
        }
        lost
    }
}

/// Whether the NRF knows `smf`, or `None` when it gives no usable answer.
async fn registered(nrf_uri: &str, smf: &str) -> Option<bool> {
    // The ID comes from a verified certificate or token; still, only an ID goes in a path.
    if smf.is_empty() || !smf.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    let client = SbiClient::for_nrf_uri(nrf_uri)?;
    let request = SbiRequest::get(format!("/nnrf-nfm/v1/nf-instances/{smf}"));
    match tokio::time::timeout(NRF_TIMEOUT, client.send_request(request)).await {
        Ok(Ok(resp)) if resp.status == 200 => Some(true),
        Ok(Ok(resp)) if resp.status == 404 => Some(false),
        _ => None,
    }
}

/// One pass: ask the NRF, and remove the contexts of the SMFs gone for `grace`.
async fn pass(watch: &mut Watch, nrf_uri: &str, grace: Duration) {
    let owners = easdf_self()
        .read()
        .map(|c| c.dns_context_owners())
        .unwrap_or_default();
    let nrf = nrf_uri.to_string();
    let report = sweep(
        LIMITS,
        owners.iter().map(|smf| ((), smf.clone())),
        || (),
        move |(), smf: String, ()| {
            let nrf = nrf.clone();
            async move {
                let answer = registered(&nrf, &smf).await;
                let verdict = match answer {
                    Some(_) => Verdict::Answered,
                    None => Verdict::PeerDown,
                };
                (verdict, answer.map(|a| (smf, a)))
            }
        },
    )
    .await;
    let answers: Vec<_> = report.done.into_iter().filter_map(|(_, a)| a).collect();
    for smf in watch.observe(&owners, &answers, Instant::now(), grace) {
        let removed = easdf_self()
            .read()
            .map(|c| c.dns_contexts_remove_owned_by(&smf))
            .unwrap_or(0);
        log::warn!(
            "{removed} DNS context(s) removed: their SMF {smf} is not registered with the NRF \
             for {grace:?}"
        );
    }
}

/// Watch the SMFs until the task is dropped.
pub async fn run(nrf_uri: String, grace: Duration) {
    let mut watch = Watch::default();
    loop {
        tokio::time::sleep(INTERVAL).await;
        pass(&mut watch, &nrf_uri, grace).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{easdf_context_final, easdf_context_init, lock_globals, EasdfDnsContext};
    use nextgcore_sbi::message::SbiResponse;
    use nextgcore_sbi::security::{set_sbi_profile_override, SbiProfile};
    use nextgcore_sbi::server::{SbiServer, SbiServerConfig};
    use std::sync::{Arc, Mutex};

    /// An SMF that comes back starts the delay again, silence of the NRF does not end it,
    /// and an SMF without contexts is forgotten.
    #[test]
    fn an_smf_is_lost_only_after_the_whole_delay_3049() {
        let grace = Duration::from_secs(300);
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let owners = vec!["smf-a".to_string()];
        let said = |registered| vec![("smf-a".to_string(), registered)];
        let mut watch = Watch::default();
        assert!(watch
            .observe(&owners, &said(false), at(0), grace)
            .is_empty());
        assert!(watch
            .observe(&owners, &said(false), at(299), grace)
            .is_empty());
        assert!(watch
            .observe(&owners, &said(true), at(299), grace)
            .is_empty());
        assert!(watch
            .observe(&owners, &said(false), at(300), grace)
            .is_empty());
        assert!(
            watch.observe(&owners, &[], at(900), grace).is_empty(),
            "no answer"
        );
        assert_eq!(watch.observe(&owners, &said(false), at(901), grace), owners);
        watch.observe(&owners, &said(false), at(902), grace);
        watch.observe(&[], &[], at(903), grace);
        assert!(watch.gone_since.is_empty());
    }

    /// The contexts of an SMF the NRF answers 404 for are removed, those of a registered
    /// one and those without an owner stay. Nothing is removed while the NRF is silent.
    ///
    /// REVERT-VERIFIED: with the pass not removing anything the count stays at 4.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn the_contexts_of_a_lost_smf_are_removed_3049() {
        const LOST: &str = "5mf00000-3049-4000-8000-00000000000a";
        const ALIVE: &str = "5mf00000-3049-4000-8000-00000000000b";
        set_sbi_profile_override(SbiProfile::Dev);
        let _g = lock_globals();
        easdf_context_final();
        easdf_context_init(16);
        for owner in [Some(LOST), Some(LOST), Some(ALIVE), None] {
            let ctx = EasdfDnsContext::new("imsi-001010000000001", 5, "{}")
                .with_owner(owner.map(str::to_string));
            easdf_self()
                .read()
                .unwrap()
                .dns_context_insert(ctx)
                .unwrap();
        }
        let count = || easdf_self().read().unwrap().dns_context_count();

        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let seen = asked.clone();
        let (listener, addr) = nextgcore_sbi::test_support::bound_listener().into_parts();
        let nrf = SbiServer::on_listener(SbiServerConfig::new(addr), listener);
        nrf.start(move |req: SbiRequest| {
            let seen = seen.clone();
            async move {
                seen.lock().unwrap().push(req.header.uri.clone());
                SbiResponse::with_status(if req.header.uri.ends_with(ALIVE) {
                    200
                } else {
                    404
                })
            }
        })
        .await
        .expect("nrf start");
        let uri = format!("http://{addr}");

        let mut watch = Watch::default();
        pass(&mut watch, &uri, Duration::from_secs(300)).await;
        assert_eq!(count(), 4, "not before the delay");
        assert_eq!(asked.lock().unwrap().len(), 2, "one request for each SMF");
        pass(&mut watch, "http://127.0.0.1:1", Duration::ZERO).await;
        assert_eq!(count(), 4, "an NRF that does not answer changes nothing");
        pass(&mut watch, &uri, Duration::ZERO).await;
        assert_eq!(count(), 2, "the lost SMF's two are removed");

        nrf.stop().await.expect("stop");
        easdf_context_final();
    }
}
