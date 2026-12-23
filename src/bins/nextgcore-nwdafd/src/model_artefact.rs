//! What an NWDAF that consumes `Nnwdaf_MLModelProvision` does with the ML model
//! it is notified of: read the Notify, download the artefact and its manifest,
//! verify them (nextgsim#463's checks). Shared by the consumers of two demos,
//! `d441e-model-retrain` (nextgsim#468) and `d445e-nwdaf-hfl` (nextgsim#482);
//! it reads no demo state of its own.

use std::time::Duration;

use serde_json::Value;

use crate::context::AnalyticsId;
use crate::ml_service::InferenceModel;

/// The event a consumer asks a model for: the one nwdafd's predictor serves.
pub const MODEL_EVENT: AnalyticsId = AnalyticsId::NfLoad;

/// The largest model or manifest body a consumer reads. A real artefact is a few
/// hundred bytes (the reader caps the window at `MAX_SAMPLES`).
pub const MAX_MODEL_BYTES: usize = 1024 * 1024;

/// How long one GET (head and body) may take before the model is refused.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// How long resolving a host for the origin check may take.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);

/// The addresses `host` resolves to, within [`RESOLVE_TIMEOUT`]; none on a
/// failure or a timeout.
pub async fn resolve_host(host: &str, port: u16) -> Vec<std::net::IpAddr> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(addrs)) => {
            let mut v: Vec<std::net::IpAddr> = addrs.map(|a| a.ip()).collect();
            v.sort();
            v.dedup();
            v
        }
        _ => Vec::new(),
    }
}

/// Whether `origin` (from an `mLModelUrl`) is the NWDAF at `peer`: the same port,
/// and the same host or a resolved address in common. A producer builds its URLs
/// from its own advertise address, which need not be spelled as its NRF profile
/// spells it.
#[cfg(feature = "demo-d445e-nwdaf-hfl")]
pub async fn same_origin(peer: &(String, u16), origin: &(String, u16)) -> bool {
    if peer.1 != origin.1 {
        return false;
    }
    if peer.0.eq_ignore_ascii_case(&origin.0) {
        return true;
    }
    let ours = resolve_host(&peer.0, peer.1).await;
    let theirs = resolve_host(&origin.0, origin.1).await;
    ours.iter().any(|a| theirs.contains(a))
}

/// A client of the NWDAF at `host:port`, with this NWDAF's OAuth2 client if it
/// has one.
pub fn client(host: &str, port: u16) -> nextgcore_sbi::SbiClient {
    let c = crate::notification_dispatcher::notify_client(host, port);
    match crate::oauth2_client() {
        Some(oauth2) => c.with_oauth2(oauth2, nextgcore_sbi::types::NfType::Nwdaf),
        None => c,
    }
}

/// Constant-time token comparison.
pub fn token_matches(expected: &str, got: &str) -> bool {
    let (e, g) = (expected.as_bytes(), got.as_bytes());
    e.len() == g.len() && e.iter().zip(g).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The model URLs a `Nnwdaf_MLModelProvision_Notify` body names for
/// [`MODEL_EVENT`], or why the body is not one.
pub fn model_urls(body: &Value) -> Result<Vec<String>, String> {
    let notifs = body
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or("the body is not a non-empty array of NwdafMLModelProvNotif")?;
    let mut urls = Vec::new();
    for n in notifs {
        if n.get("subscriptionId").and_then(Value::as_str).is_none() {
            return Err("NwdafMLModelProvNotif without subscriptionId".into());
        }
        let events = n
            .get("eventNotifs")
            .and_then(Value::as_array)
            .ok_or("NwdafMLModelProvNotif without eventNotifs")?;
        for e in events {
            if e.get("event").and_then(Value::as_str) != Some(MODEL_EVENT.as_str()) {
                continue;
            }
            if let Some(url) = e
                .get("mLFileAddr")
                .and_then(|a| a.get("mLModelUrl"))
                .and_then(Value::as_str)
            {
                if !urls.iter().any(|u| u == url) {
                    urls.push(url.to_string());
                }
            }
        }
    }
    Ok(urls)
}

/// Why a model was refused (nextgsim#463's `RefusalReason`, the subset that
/// applies to a `LinearRegressor` read without ONNX Runtime).
#[derive(Debug, Clone, PartialEq)]
pub enum Refusal {
    /// The URL names another origin than the MTLF subscribed to.
    ForeignHost(String),
    Unreachable(String),
    ManifestInvalid(String),
    Sha256Mismatch {
        expected: String,
        actual: String,
    },
    NotOnnx(String),
    OpsetMismatch {
        expected: i64,
        actual: Option<i64>,
    },
    SignatureMismatch(String),
    GoldenMismatch {
        index: usize,
        expected: f32,
        actual: f32,
    },
}

impl Refusal {
    /// The short form logged in `model refused (<kind>)`.
    pub fn kind(&self) -> &'static str {
        match self {
            Refusal::ForeignHost(_) => "foreign host",
            Refusal::Unreachable(_) => "unreachable",
            Refusal::ManifestInvalid(_) => "manifest invalid",
            Refusal::Sha256Mismatch { .. } => "sha256 mismatch",
            Refusal::NotOnnx(_) => "not onnx",
            Refusal::OpsetMismatch { .. } => "opset mismatch",
            Refusal::SignatureMismatch(_) => "signature mismatch",
            Refusal::GoldenMismatch { .. } => "golden mismatch",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::ForeignHost(e)
            | Refusal::Unreachable(e)
            | Refusal::ManifestInvalid(e)
            | Refusal::NotOnnx(e) => {
                write!(f, "{}: {e}", self.kind())
            }
            Refusal::SignatureMismatch(e) => write!(f, "{}: {e}", self.kind()),
            Refusal::Sha256Mismatch { expected, actual } => {
                write!(f, "sha256 mismatch: manifest {expected}, bytes {actual}")
            }
            Refusal::OpsetMismatch { expected, actual } => {
                write!(f, "opset mismatch: manifest {expected}, model {actual:?}")
            }
            Refusal::GoldenMismatch {
                index,
                expected,
                actual,
            } => write!(
                f,
                "golden mismatch: golden[{index}] expected {expected}, model {actual}"
            ),
        }
    }
}

/// nextgsim#463's `ModelManifest`, field for field.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub id: String,
    pub version: String,
    pub sha256: String,
    pub opset: i64,
    pub inputs: Vec<TensorSpec>,
    pub outputs: Vec<TensorSpec>,
    pub golden: Vec<Golden>,
    pub tolerance: f32,
    #[serde(default)]
    pub inference_name: Option<String>,
    #[serde(default)]
    pub training_type: Option<String>,
    #[serde(default)]
    pub producer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct TensorSpec {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
pub struct Golden {
    pub input_shape: Vec<i64>,
    pub input: Vec<f32>,
    pub output_shape: Vec<i64>,
    pub output: Vec<f32>,
}

impl Manifest {
    /// Parse and sanity-check (nextgsim#463 `ModelManifest::validate`).
    pub fn from_json(text: &str) -> Result<Self, Refusal> {
        let m: Self = serde_json::from_str(text)
            .map_err(|e| Refusal::ManifestInvalid(format!("not a model manifest: {e}")))?;
        let bad = |s: String| Err(Refusal::ManifestInvalid(s));
        if m.id.is_empty() || m.version.is_empty() {
            return bad("id and version must be non-empty".into());
        }
        if !crate::model_store::is_sha256_hex(&m.sha256) {
            return bad(format!(
                "sha256 {:?} is not 64 lowercase hex digits",
                m.sha256
            ));
        }
        if m.inputs.is_empty() || m.outputs.is_empty() {
            return bad("inputs and outputs must be non-empty".into());
        }
        if !(m.tolerance.is_finite() && m.tolerance >= 0.0) {
            return bad(format!("tolerance {} must be finite and >= 0", m.tolerance));
        }
        if m.golden.is_empty() {
            return bad("golden must hold at least one vector".into());
        }
        for (i, g) in m.golden.iter().enumerate() {
            // One row of `width` inputs per output, at least one row: a
            // zero-row golden would make the golden check vacuous.
            let shaped = matches!(
                (g.input_shape.as_slice(), g.output_shape.as_slice()),
                ([r, w], [ro, 1]) if *r >= 1 && *w >= 1 && ro == r
            );
            if !shaped {
                return bad(format!(
                    "golden[{i}] shapes {:?} -> {:?} are not [rows>=1, n] -> [rows, 1]",
                    g.input_shape, g.output_shape
                ));
            }
            for (what, shape, len) in [
                ("input", &g.input_shape, g.input.len()),
                ("output", &g.output_shape, g.output.len()),
            ] {
                let elems = shape.iter().try_fold(1usize, |acc, &d| {
                    usize::try_from(d).ok().and_then(|d| acc.checked_mul(d))
                });
                if elems != Some(len) {
                    return bad(format!(
                        "golden[{i}].{what} has {len} values for shape {shape:?}"
                    ));
                }
            }
        }
        Ok(m)
    }
}

/// Verify `bytes` against `manifest`; the loadable model on a pass.
pub fn verify(
    bytes: &[u8],
    manifest: &Manifest,
) -> Result<crate::onnx_model::OnnxLinearRegressor, Refusal> {
    let actual = crate::model_store::sha256_hex(bytes);
    if actual != manifest.sha256 {
        return Err(Refusal::Sha256Mismatch {
            expected: manifest.sha256.clone(),
            actual,
        });
    }
    let sig = crate::onnx_model::signature(bytes).map_err(Refusal::NotOnnx)?;
    if sig.default_opset != Some(manifest.opset) {
        return Err(Refusal::OpsetMismatch {
            expected: manifest.opset,
            actual: sig.default_opset,
        });
    }
    let same = |a: &[crate::onnx_model::TensorSig], b: &[TensorSpec]| {
        a.len() == b.len()
            && a.iter()
                .zip(b)
                .all(|(x, y)| x.name == y.name && x.dtype == y.dtype && x.shape == y.shape)
    };
    if !same(&sig.inputs, &manifest.inputs) || !same(&sig.outputs, &manifest.outputs) {
        return Err(Refusal::SignatureMismatch(format!(
            "model {:?} -> {:?}, manifest {:?} -> {:?}",
            sig.inputs, sig.outputs, manifest.inputs, manifest.outputs
        )));
    }
    let model_id = format!("mtlf:{}:v{}", manifest.id, manifest.version);
    let model = crate::onnx_model::OnnxLinearRegressor::from_bytes(bytes, &model_id)
        .map_err(Refusal::NotOnnx)?;
    let (coef, intercept) = model
        .linear_form()
        .ok_or_else(|| Refusal::NotOnnx("the LinearRegressor has no linear form".to_string()))?;
    for (index, g) in manifest.golden.iter().enumerate() {
        let width = coef.len();
        if g.input_shape.len() != 2 || g.input_shape[1] != width as i64 {
            return Err(Refusal::ManifestInvalid(format!(
                "golden[{index}] input shape {:?} does not fit {width} coefficients",
                g.input_shape
            )));
        }
        for (row, x) in g.input.chunks(width).enumerate() {
            // ONNX LinearRegressor: Y = X·coefᵀ + intercept, in float32.
            let y = coef
                .iter()
                .zip(x)
                .fold(intercept as f32, |acc, (c, x)| acc + (*c as f32) * x);
            let expected = g.output.get(row).copied().unwrap_or(f32::NAN);
            if (y - expected).abs() > manifest.tolerance || !y.is_finite() {
                return Err(Refusal::GoldenMismatch {
                    index,
                    expected,
                    actual: y,
                });
            }
        }
    }
    Ok(model)
}

/// Fetch `url` and `<url>.manifest.json` from the MTLF: each GET, body
/// included, within `timeout`, and each body within [`MAX_MODEL_BYTES`].
pub async fn fetch(url: &str, timeout: Duration) -> Result<(Vec<u8>, String), Refusal> {
    let (host, port, path) = crate::notification_dispatcher::parse_notify_uri(url)
        .ok_or_else(|| Refusal::Unreachable(format!("{url:?} is not an http(s) URL")))?;
    let mut c = nextgcore_sbi::SbiClient::new(
        nextgcore_sbi::security::sbi_peer_client_config(&host, port)
            .with_connect_timeout(timeout)
            .with_request_timeout(timeout)
            .with_max_response_body(MAX_MODEL_BYTES),
    );
    if let Some(oauth2) = crate::oauth2_client() {
        c = c.with_oauth2(oauth2, nextgcore_sbi::types::NfType::Nwdaf);
    }
    let get = |what: &'static str, path: String| {
        let c = &c;
        async move {
            match tokio::time::timeout(timeout, c.get(&path)).await {
                Err(_) => Err(Refusal::Unreachable(format!(
                    "GET {what} did not complete within {timeout:?}"
                ))),
                Ok(Err(e)) => Err(Refusal::Unreachable(format!("GET {what}: {e}"))),
                Ok(Ok(r)) if r.status != 200 => Err(Refusal::Unreachable(format!(
                    "GET {what} answered {}",
                    r.status
                ))),
                Ok(Ok(r)) => Ok(r),
            }
        }
    };
    let model = get("model", path.clone()).await?;
    let bytes = model
        .http
        .binary_content
        .map(|b| b.to_vec())
        .ok_or_else(|| Refusal::Unreachable("the model is not application/octet-stream".into()))?;
    let manifest = get(
        "manifest",
        format!("{path}{}", crate::model_store::MANIFEST_SUFFIX),
    )
    .await?;
    Ok((bytes, manifest.http.content.unwrap_or_default()))
}
