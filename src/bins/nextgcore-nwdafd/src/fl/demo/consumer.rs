//! The consumer of the federated model (nextgsim#482 PR 5): an NWDAF with role
//! `anlf` that asks the FL server for an NF_LOAD model (TS 23.288 §6.2C.2.2 step
//! 0, §6.2A) and scores what it gets, independently of the server.
//!
//! Active only with the `d445e-nwdaf-hfl` demo on and `nwdaf.hfl_consumer`
//! (`analytics: NF_LOAD`) present.
//!
//! 1. **Discover** the NWDAF with `flCapabilityType` FL_SERVER for NF_LOAD.
//! 2. **Subscribe** (Nnwdaf_MLModelProvision) with `eventReq.notifMethod`
//!    ONE_TIME, `modelMetric` ACCURACY, FederatedLearning and ModelProvisionExt.
//!    Steps 1 and 2 are tried at most [`Limits::tries`] times, then it gives up.
//! 3. **Take the Notify** on `/nnwdaf-callback/v1/hfl-prov/{token}`. The token is
//!    held from start-up until a model is verified: one Notify is asked for, so a
//!    later one is refused as unknown.
//! 4. **Download and verify** the artefact ([`crate::model_artefact`]), only from
//!    the NWDAF subscribed to, one download at a time. A failure keeps the token.
//! 5. **Score** it on the hold-out regenerated from the seed.
//!
//! The model is scored, not used: this NWDAF's own predictor stays as it is. No
//! part of the token, and no transport error text of the Subscribe that carries
//! it, is logged.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use nextgcore_demo::demo_log;
use nextgcore_sbi::owner_binding;
use nextgcore_sbi::server::{send_bad_request, send_not_found};
use nextgcore_sbi::types::NfType;
use nextgcore_sbi::{SbiRequest, SbiResponse};
use serde_json::{json, Value};

use super::data::{self, Sample};
use super::{DataConfig, DEMO_KEY, EVENT};
use crate::fl::{discovery_query, peers_in, Capability};
use crate::ml_service::{InferenceModel, MLMODELPROVISION_FL_FEATURES};
use crate::model_artefact::{
    client, fetch, model_urls, same_origin, token_matches, verify, Manifest, Refusal,
};
use crate::notification_dispatcher::parse_notify_uri;
use crate::role::Role;

/// The path segment before the callback token.
pub const CALLBACK_SEGMENT: &str = "hfl-prov";
const SERVICE: &str = "nnwdaf-mlmodelprovision";

/// Time and retry limits.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Tries of discovery and Subscribe together.
    pub tries: u32,
    /// The pause after the first try; doubles up to `backoff_max`.
    pub backoff: Duration,
    pub backoff_max: Duration,
    /// One Subscribe, or one GET of the download.
    pub call: Duration,
    /// Tries of a download that does not get through, and the pause between.
    pub fetches: u32,
    pub fetch_pause: Duration,
    /// How long after the Subscribe a missing model is reported.
    pub no_model_after: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            tries: 10,
            backoff: Duration::from_secs(5),
            backoff_max: Duration::from_secs(30),
            call: Duration::from_secs(10),
            fetches: 3,
            fetch_pause: Duration::from_secs(2),
            no_model_after: Duration::from_secs(300),
        }
    }
}

/// `nwdaf.hfl_consumer`, validated, with the seed of the hold-out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub seed: u64,
}

/// Parse `nwdaf.hfl_consumer`; `None` when absent.
pub fn config(
    root: &serde_yaml::Value,
    role: Role,
    data: Option<&DataConfig>,
) -> Result<Option<Config>, String> {
    let Some(block) = root.get("nwdaf").and_then(|n| n.get("hfl_consumer")) else {
        return Ok(None);
    };
    super::known_keys(block, "nwdaf.hfl_consumer", &["analytics"])?;
    if block.get("analytics").and_then(|a| a.as_str()) != Some(EVENT.as_str()) {
        return Err(format!(
            "nwdaf.hfl_consumer: analytics must be {}",
            EVENT.as_str()
        ));
    }
    if role != Role::Anlf {
        return Err("nwdaf.hfl_consumer needs nwdaf.role anlf".into());
    }
    let seed = data
        .ok_or("nwdaf.hfl_consumer needs nwdaf.hfl_data.seed")?
        .seed;
    Ok(Some(Config { seed }))
}

/// A verified and scored model.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    pub sha256: String,
    pub mse: f64,
}

#[derive(Default)]
struct State {
    /// The FL server subscribed to: the only origin models are fetched from.
    server: Option<(String, u16)>,
    /// The newest model URL not yet downloaded.
    pending: Option<String>,
    downloading: bool,
    verified: Option<Verified>,
    /// The token is no longer held.
    closed: bool,
}

pub struct Consumer {
    token: String,
    holdout: Vec<Sample>,
    nrf_uri: String,
    sbi_base: String,
    own_id: String,
    limits: Limits,
    state: Mutex<State>,
}

impl fmt::Debug for Consumer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.lock();
        f.debug_struct("Consumer")
            .field("server", &st.server)
            .field("downloading", &st.downloading)
            .field("verified", &st.verified)
            .field("closed", &st.closed)
            .finish_non_exhaustive()
    }
}

impl Consumer {
    pub fn new(
        config: Config,
        nrf_uri: &str,
        sbi_base: &str,
        own_id: &str,
        limits: Limits,
    ) -> Arc<Consumer> {
        Arc::new(Consumer {
            token: owner_binding::unguessable_id(),
            holdout: data::holdout(config.seed),
            nrf_uri: nrf_uri.to_string(),
            sbi_base: sbi_base.trim_end_matches('/').to_string(),
            own_id: own_id.to_string(),
            limits,
            state: Mutex::new(State::default()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[cfg(test)]
    pub fn verified(&self) -> Option<Verified> {
        self.lock().verified.clone()
    }

    #[cfg(test)]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The `NwdafMLModelProvSubsc` it sends.
    fn subscription_body(&self) -> Value {
        json!({
            "mLEventSubscs": [{
                "mLEvent": EVENT.as_str(),
                "mLEventFilter": {},
                "mlEvRepCon": { "modelMetric": "ACCURACY" },
            }],
            "notifUri": format!(
                "{}/nnwdaf-callback/v1/{CALLBACK_SEGMENT}/{}",
                self.sbi_base, self.token
            ),
            "eventReq": { "notifMethod": "ONE_TIME" },
            "suppFeats": MLMODELPROVISION_FL_FEATURES,
        })
    }

    /// Discover and subscribe, then report a model that never comes.
    pub async fn run(self: Arc<Self>) {
        let mut backoff = self.limits.backoff;
        for attempt in 1..=self.limits.tries {
            match self.subscribe_once().await {
                Ok(()) => {
                    tokio::time::sleep(self.limits.no_model_after).await;
                    if self.lock().verified.is_none() {
                        demo_log!(
                            warn,
                            DEMO_KEY,
                            "hfl consumer no model after {:?}",
                            self.limits.no_model_after
                        );
                    }
                    return;
                }
                Err(why) if attempt < self.limits.tries => {
                    demo_log!(info, DEMO_KEY, "hfl consumer {why}; retry in {backoff:?}");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(self.limits.backoff_max);
                }
                Err(why) => {
                    self.lock().closed = true;
                    demo_log!(
                        warn,
                        DEMO_KEY,
                        "hfl consumer gave up after {attempt} tries: {why}"
                    );
                }
            }
        }
    }

    async fn subscribe_once(&self) -> Result<(), String> {
        let query = discovery_query(SERVICE, EVENT, Capability::Server);
        let result =
            crate::nrf_discovery::search_nwdafs(&self.nrf_uri, &query, "FL server").await?;
        let (id, host, port) = peers_in(&result, SERVICE, EVENT, Capability::Server, &self.own_id)
            .into_iter()
            .next()
            .ok_or("found no FL_SERVER at the NRF")?;
        demo_log!(
            info,
            DEMO_KEY,
            "hfl consumer discovery FL_SERVER found={id}"
        );
        // Before the Subscribe: the Notify may overtake its 201.
        self.lock().server = Some((host.clone(), port));
        demo_log!(
            info,
            DEMO_KEY,
            "hfl consumer subscribe event={} notifMethod=ONE_TIME metric=ACCURACY",
            EVENT.as_str()
        );
        let client = client(&host, port).with_client_identity(NfType::Nwdaf, &self.own_id);
        let body = self.subscription_body();
        let post = client.post_json("/nnwdaf-mlmodelprovision/v1/subscriptions", &body);
        match tokio::time::timeout(self.limits.call, post).await {
            Ok(Ok(r)) if r.status == 201 => {
                demo_log!(info, DEMO_KEY, "hfl consumer subscribed status=201");
                Ok(())
            }
            Ok(Ok(r)) => Err(format!("subscribe status={}", r.status)),
            // The error text may quote what was sent, the token included.
            Ok(Err(_)) => Err("subscribe failed: transport error".into()),
            Err(_) => Err("subscribe failed: no answer".into()),
        }
    }

    fn notified(self: &Arc<Self>, token: &str, request: &SbiRequest) -> SbiResponse {
        if !self.holds(token) {
            return send_not_found("no such callback", None);
        }
        let body = request.http.content.as_deref().unwrap_or_default();
        let Ok(body) = serde_json::from_str::<Value>(body) else {
            return send_bad_request("body is not JSON", None);
        };
        let url = match model_urls(&body) {
            Ok(mut urls) => urls.pop(),
            Err(e) => return send_bad_request(&e, None),
        };
        let Some(url) = url else {
            demo_log!(
                warn,
                DEMO_KEY,
                "hfl consumer notify received without a model"
            );
            return SbiResponse::with_status(204);
        };
        demo_log!(
            info,
            DEMO_KEY,
            "hfl consumer notify received sha256={}",
            named_sha256(&url).unwrap_or("unknown")
        );
        let mut st = self.lock();
        st.pending = Some(url);
        if !st.downloading {
            st.downloading = true;
            tokio::spawn(self.clone().download());
        }
        SbiResponse::with_status(204)
    }

    fn holds(&self, token: &str) -> bool {
        !self.lock().closed && token_matches(&self.token, token)
    }

    /// Download, verify and score the pending model, until none is pending or
    /// one is verified.
    async fn download(self: Arc<Self>) {
        loop {
            let (url, server) = {
                let mut st = self.lock();
                match (st.pending.take(), st.server.clone(), &st.verified) {
                    (Some(url), Some(server), None) => (url, server),
                    _ => {
                        st.downloading = false;
                        return;
                    }
                }
            };
            match self.verify(&url, &server).await {
                Ok(v) => {
                    demo_log!(info, DEMO_KEY, "{}", verified_line(&v));
                    let mut st = self.lock();
                    st.verified = Some(v);
                    st.closed = true;
                }
                Err(refusal) => demo_log!(
                    warn,
                    DEMO_KEY,
                    "hfl consumer model refused ({}): {refusal}",
                    refusal.kind()
                ),
            }
        }
    }

    async fn verify(&self, url: &str, server: &(String, u16)) -> Result<Verified, Refusal> {
        let origin = parse_notify_uri(url)
            .map(|(host, port, _)| (host, port))
            .ok_or_else(|| Refusal::Unreachable("mLModelUrl is not an http(s) URL".into()))?;
        if !same_origin(server, &origin).await {
            return Err(Refusal::ForeignHost(format!(
                "{}:{} is not the FL server",
                origin.0, origin.1
            )));
        }
        let mut attempt = 1;
        let (bytes, manifest) = loop {
            match fetch(url, self.limits.call).await {
                Err(Refusal::Unreachable(_)) if attempt < self.limits.fetches => {
                    attempt += 1;
                    tokio::time::sleep(self.limits.fetch_pause).await;
                }
                other => break other?,
            }
        };
        let manifest = Manifest::from_json(&manifest)?;
        // The Notify named the model: the bytes must be that one.
        if let Some(named) = named_sha256(url).filter(|n| *n != manifest.sha256) {
            return Err(Refusal::Sha256Mismatch {
                expected: named.to_string(),
                actual: manifest.sha256,
            });
        }
        let model = verify(&bytes, &manifest)?;
        let (coefficients, intercept) = model
            .linear_form()
            .filter(|(c, _)| c.len() == data::LAGS)
            .ok_or_else(|| {
                Refusal::SignatureMismatch(format!("the model does not take {} inputs", data::LAGS))
            })?;
        Ok(Verified {
            sha256: manifest.sha256,
            mse: data::served_mse(&coefficients, intercept, &self.holdout),
        })
    }
}

/// The sha256 a content-addressed model URL ends with.
fn named_sha256(url: &str) -> Option<&str> {
    url.rsplit('/')
        .next()
        .filter(|s| crate::model_store::is_sha256_hex(s))
}

fn verified_line(v: &Verified) -> String {
    format!(
        "hfl consumer verified sha256={} mse={:.6} mse_bits=0x{:016x}",
        v.sha256,
        v.mse,
        v.mse.to_bits()
    )
}

static CONSUMER: OnceLock<Arc<Consumer>> = OnceLock::new();

/// Start-up: install the consumer. Before the SBI server, which registers its
/// callback.
pub fn install(config: Config, nrf_uri: &str, sbi_base: &str, own_id: &str) -> Arc<Consumer> {
    let c = Consumer::new(config, nrf_uri, sbi_base, own_id, Limits::default());
    CONSUMER.get_or_init(|| c).clone()
}

/// The process's consumer, if one is installed.
pub fn consumer() -> Option<Arc<Consumer>> {
    CONSUMER.get().cloned()
}

/// Whether `token` is held now: the check the handler and the server's OAuth2
/// callback exemption (#1421) both apply.
pub fn holds_callback_token(consumer: Option<&Arc<Consumer>>, token: &str) -> bool {
    consumer.is_some_and(|c| c.holds(token))
}

/// `POST /nnwdaf-callback/v1/hfl-prov/{token}` (TS 29.520 §4.5.2.4).
pub fn handle_notify(
    consumer: Option<&Arc<Consumer>>,
    token: &str,
    request: &SbiRequest,
) -> SbiResponse {
    match consumer {
        Some(c) => c.notified(token, request),
        None => send_not_found("no such callback", None),
    }
}

#[cfg(test)]
mod tests;
