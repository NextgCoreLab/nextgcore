//! NextGCore SenF: the Sensing Function of TS 23.137 (Rel-20 ISAC, vendored as
//! `6g_docs/specs/23137-k00.txt`), #2438.
//!
//! The SenF takes sensing requests from an AF (`Nsenf_SensingService`, §7.3),
//! selects gNBs acting as Sensing Entities (SenE, §5.2.2), collects their sensing
//! data over SEN2 (§4.3.2, §5.3) and returns sensing results (§5.4.3).
//!
//! It registers with the NRF as nfType `SENF`, serves `/metrics`, applies the
//! shared SBI security policy (TLS and OAuth2 by profile, the token's audience
//! checked as `SENF`) and caps request bodies at 64 KiB (C3a of the nextgsim#469
//! plan). It serves the Nsenf_SensingService subscription resource, with the AF
//! authorisation of §5.1.2 ([`nsenf`], C3b1), and sends its Notify reports and
//! terminations ([`notify`], C3b2). It serves SEN2 `/sen2/v0` to the gNBs
//! ([`sen2`], C3c), and registers it as the `sen2` service of its NF profile;
//! every other path answers 404.
//!
//! **SEN2 is non-normative here.** TS 23.137 names the SEN2 reference point but
//! leaves its definition to RAN WG3: §4.3.2 (`23137-k00.txt` l.173-175: "The
//! SEN2 reference point supports the interactions between the SenF and gNB
//! acting as Sensing Entity. Editor's note: The definition of SEN2 needs to be
//! coordinated with RAN WG3."), and §5.3 (l.281-283: "How the gNB acting as
//! Sensing Entity establishes the direct connection with SenF for sensing data
//! will be in alignment with RAN."). No Stage 3 exists. The SEN2 interface this
//! NF serves (`/sen2/v0`, `docs/sen2-v0.md`) is therefore this tree's own, versioned
//! stand-in, shaped so the RAN3 definition can replace it without changing Nsenf.
//!
//! **Demo gating (#2438).** senfd is a platform NF, off by default in the sense
//! that no base compose or Helm profile runs it. Nsenf, SEN2 and the NRF
//! registration are not behind a cargo feature. The feature
//! `demo-d442a-senf-tracking` and its `demo:` block gate only the demo's own
//! behaviour (nextgsim#469): its modes, the SEN2 capture and the assistance
//! (truth) route.
//!
//! OAuth2 producer enforcement follows the SBI security profile, and in the
//! `dev` profile the `NEXTGCORE_SBI_OAUTH2_REQUIRE=1` override or
//! `<section>.sbi.oauth2.require: true` in the YAML config; tokens are verified
//! against the NRF JWKS with audience `SENF`.
//!
//! **Configuration.** Besides the SBI and NRF settings every NF reads, senfd
//! reads `senf.sen2` (unknown keys fail start-up) and `senf.tracking`:
//!
//! ```yaml
//! senf:
//!   sen2:
//!     # The SenEs that may set up a SEN2 session (docs/sen2-v0.md §3.3); any
//!     # other gets 403 SENE_NOT_ALLOWED. Absent: every seneId may.
//!     sene_ids: [gnb-1, gnb-2]
//!     # Whose each seneId is: the access token's subject, or an identity of
//!     # the client certificate (NF instance id, URI SAN or DNS SAN). Another
//!     # caller, and a seneId not named here, gets 403 SENE_NOT_ALLOWED.
//!     # Required under the production SBI profile.
//!     sene_identities:
//!       gnb-1: 7a0c2f6e-0000-4000-8000-000000000001
//!       gnb-2: 7a0c2f6e-0000-4000-8000-000000000002
//!     # The demo's SEN2 capture (nextgsim#469 plan l.194), used only while
//!     # demo d442a-senf-tracking is built and on; otherwise ignored with a
//!     # WARN. One JSON line per accepted request and its answer, at most two
//!     # files of 50 MB (`<path>`, `<path>.1`), mode 0600, never opened
//!     # through a symlink or a FIFO. No UE identity is in it; each SenE's
//!     # seneId, NCI and position are.
//!     capture_path: /var/log/nextgcore/senf-sen2.jsonl
//!   # The tracking frame's WGS-84 origin (nextgsim#469 C4b; crate::geo). With
//!   # it, S-P reports carry the tracked objects; without it they carry none.
//!   # Required while demo d442a-senf-tracking is active; a malformed value
//!   # fails start-up.
//!   # `height` is above the WGS-84 ellipsoid. `geoid_height` is how far mean
//!   # sea level lies above it there: an `altitudeRange` is above sea level,
//!   # and is refused with 400 without it.
//!   tracking:
//!     origin: {lat: 37.5665, lon: 126.978, height: 0.0, geoid_height: 23.5}
//! ```

use anyhow::{Context, Result};
use clap::Parser;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};
use nextgcore_sbi::server::{send_not_found, SbiServer, SbiServerConfig};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

mod alignment; // nextgsim#469 C5b2c: truth alignment on the wire representation
mod area; // TS 29.572 polygons for sensing areas
mod area_events; // nextgsim#469 C5: S-E ENTERING/LEAVING with a 1.5 m band
mod assistance; // nextgsim#469 C5: the AF's ground truth for validation (demo d442a)
mod authz; // TS 23.137 §5.1.2: AF authorisation (Table 5.1.2-1 modelled)
#[cfg(test)]
mod callback_uri_tests;
mod capture; // nextgsim#469: the demo's SEN2 capture (d442a-gated)
mod demos; // nextgsim#458: the demos this build registers, and /metrics
mod geo; // nextgsim#469 C4b: the tracking frame's WGS-84 origin
mod lock_order; // the Sen2 → Nsenf → tracker lock order, checked in debug builds
mod mobility_hint; // nextgsim#451: the d442s mobility HINT (crossing search, SEN2 command)
mod notify; // TS 23.137 §7.3.2.4: Nsenf Notify delivery
mod nrf; // TS 23.137 §5.2.1: NRF registration as nfType SENF
mod nsenf; // TS 23.137 §7.3.2: Nsenf_SensingService subscriptions
mod refusals; // refusal counters and their rate-limited log
mod report; // nextgsim#469 C4b2: an S-P report's objects on the wire
mod rolling; // nextgsim#451: the HINT's rolling per-object verdict
mod selection; // TS 23.137 §5.2.2: SenE selection (nextgsim#469 C5)
mod sen2; // TS 23.137 §4.3.2: SEN2 /sen2/v0 (non-normative, docs/sen2-v0.md)
mod sen2_check; // docs/sen2-v0.md §4.4: the stateless SEN2 checks
#[cfg(feature = "demo-d442s-sense-to-connect")]
mod sense_to_connect; // nextgsim#451: demo d442s-sense-to-connect (the HINT)
#[cfg(feature = "demo-d442a-senf-tracking")]
mod sensing_demo; // nextgsim#469: demo d442a-senf-tracking (Act 1)
mod subscription; // TS 23.137 §5.4.2: the sensing service request
mod tracker; // TS 23.137 §5.4.3: the multi-SenE object tracker (nextgsim#469 C4)
mod tracking; // the reorder buffer and tracker behind SEN2 (nextgsim#469 C3c2)
#[cfg(any(test, feature = "demo-d442a-senf-tracking"))]
mod validating; // nextgsim#469 C5b2c: validating S-P reports against the AF's truth
mod validation; // nextgsim#469 C5: verdicts on sensing results against truth

/// The largest request body senfd accepts; a larger one is refused with 413
/// `MAX_JSON_SIZE_EXCEEDED` (TS 29.500 Table 5.2.7.2-1, #2481) before any handler
/// runs (nextgsim#469 plan §5 "Bodies").
/// A SEN2 report of the plan's 64 detections is well under it.
pub const MAX_REQUEST_BODY: usize = 64 * 1024;

/// The default SBI port: the next free one after the TSCTSF's 7819.
pub const DEFAULT_SBI_PORT: u16 = 7820;

/// Outbound OAuth2 client (installed only when enforcement is enabled).
static OAUTH2_CLIENT: std::sync::OnceLock<Option<Arc<nextgcore_sbi::oauth::OAuth2Client>>> =
    std::sync::OnceLock::new();

/// NextGCore SenF - Sensing Function
#[derive(Parser, Debug)]
#[command(name = "nextgcore-senfd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "Rel-20 SenF, Sensing Function (TS 23.137)", long_about = None)]
struct Args {
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/senf.yaml")]
    config: String,

    #[arg(short = 'e', long)]
    log_level: Option<String>,

    #[arg(long, default_value = nextgcore_core::sockaddr::DEFAULT_LISTEN_HOST)]
    sbi_addr: String,

    #[arg(long, default_value_t = DEFAULT_SBI_PORT)]
    sbi_port: u16,

    /// The SBI host advertised in the NRF NFProfile (#1322). Without it,
    /// `NEXTGCORE_SBI_ADVERTISE`, else the bind address when it is not a wildcard.
    /// A wildcard is never registered: the NF then skips NRF registration.
    #[arg(long)]
    sbi_advertise: Option<String>,

    #[arg(long)]
    tls: bool,

    #[arg(long)]
    tls_cert: Option<String>,

    #[arg(long)]
    tls_key: Option<String>,

    #[arg(long, default_value = "http://127.0.0.1:7777")]
    nrf_uri: String,

    /// NF instance ID
    #[arg(long)]
    nf_instance_id: Option<String>,
}

/// #1665: the outbound OAuth2 client: under the `production` SBI profile or the
/// `sbi.oauth2.require` knob, when an NRF is configured.
fn outbound_oauth2_client(
    profile: nextgcore_sbi::security::SbiProfile,
    require_oauth2: bool,
    nrf_uri: Option<&str>,
) -> Option<Arc<nextgcore_sbi::oauth::OAuth2Client>> {
    nextgcore_sbi::oauth::outbound_oauth2_client(
        profile,
        require_oauth2,
        nrf_uri,
        nextgcore_sbi::types::NfType::Senf,
    )
}

/// OAuth2 enforcement toggle (dccfd pattern): env override, else
/// `<any-section>.sbi.oauth2.require: true` in the YAML config root.
fn oauth2_required(config_root: &serde_yaml::Value) -> bool {
    if let Ok(v) = std::env::var("NEXTGCORE_SBI_OAUTH2_REQUIRE") {
        return matches!(v.trim(), "1" | "true" | "TRUE" | "yes");
    }
    config_root.as_mapping().is_some_and(|map| {
        map.values().any(|section| {
            section
                .get("sbi")
                .and_then(|s| s.get("oauth2"))
                .and_then(|o| o.get("require"))
                .and_then(|r| r.as_bool())
                .unwrap_or(false)
        })
    })
}

/// OAuth2 producer enforcement: verify incoming Bearer tokens against the NRF
/// JWKS with audience `SENF`; with no NRF URI it fails closed.
fn apply_oauth2_enforcement(mut cfg: SbiServerConfig, nrf_uri: &str) -> SbiServerConfig {
    cfg.require_oauth2 = true;
    let uri = (!nrf_uri.is_empty()).then_some(nrf_uri);
    cfg.oauth2_jwks_uri = uri.map(|u| {
        nextgcore_sbi::oauth::JwksCache::for_nrf(u)
            .jwks_uri()
            .to_string()
    });
    cfg = cfg.with_expected_audience_nf_type(nextgcore_sbi::types::NfType::Senf);
    log::info!(
        "OAuth2 enforcement enabled (JWKS: {})",
        cfg.oauth2_jwks_uri.as_deref().unwrap_or("UNCONFIGURED")
    );
    cfg
}

/// The listener's own settings before the security profile: the bind address,
/// TLS when asked, and the body cap.
fn base_listener_config(addr: SocketAddr) -> SbiServerConfig {
    SbiServerConfig::new(addr).with_max_request_body_size(MAX_REQUEST_BODY)
}

/// #1795: the SBI listener under the SBI security profile. Under `production`:
/// TLS from `policy`'s certificate paths, the client certificate verified against
/// its CA, and an access token required with SENF as the audience. A missing
/// certificate fails startup. Under `dev` the config is left as the NF's own
/// settings made it.
fn sbi_listener_config(
    config: SbiServerConfig,
    profile: nextgcore_sbi::security::SbiProfile,
    policy: &nextgcore_sbi::security::SbiSecurityPolicy,
    nrf_uri: &str,
) -> nextgcore_sbi::SbiResult<SbiServerConfig> {
    nextgcore_sbi::security::apply_sbi_security_policy(
        config,
        profile,
        policy,
        nextgcore_sbi::types::NfType::Senf,
        nrf_uri,
    )
}

/// The config file's root, for the `demo:` block and the OAuth2 knob. A missing
/// file is an empty root.
fn config_root(config_path: &str) -> Result<serde_yaml::Value> {
    match std::fs::read_to_string(config_path) {
        Ok(content) => serde_yaml::from_str(&content)
            .map_err(|e| anyhow::anyhow!("config file '{config_path}' does not parse: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(serde_yaml::Value::Null),
        Err(e) => anyhow::bail!("cannot read the config file '{config_path}': {e}"),
    }
}

/// `senf.tracking.origin` (nextgsim#469 C4b2): used whenever it is given, and
/// required while demo `d442a-senf-tracking` is active, whose story needs
/// objects in its reports. A malformed value fails start-up either way.
fn tracking_origin(
    config_root: &serde_yaml::Value,
    demo_active: bool,
) -> Result<Option<geo::GeoOrigin>> {
    let origin = geo::GeoOrigin::from_config(config_root).map_err(|e| anyhow::anyhow!(e))?;
    if origin.is_none() && demo_active {
        anyhow::bail!("senf.tracking.origin is required while demo d442a-senf-tracking is active");
    }
    Ok(origin)
}

/// Whether demo `d442a-senf-tracking`, which owns the SEN2 capture, is built
/// and active.
fn demo_capture_active() -> bool {
    #[cfg(feature = "demo-d442a-senf-tracking")]
    {
        nextgcore_demo::active_mode(sensing_demo::DEMO_KEY).is_some()
    }
    #[cfg(not(feature = "demo-d442a-senf-tracking"))]
    {
        false
    }
}

/// The SEN2 HINT mode: off unless demo `d442s-sense-to-connect` is built and
/// active (nextgsim#451).
/// The start-up line, once tracking is set up (#2519). senfd keeps no track
/// across a restart: the tracker starts empty and Object Ids start afresh.
/// Demo d442a's `senf-restart` arm matches the text up to "state".
fn started_line(mode: tracking::TrackingMode, origin: bool) -> String {
    format!(
        "SENF started with no track state mode={mode:?} origin={}",
        if origin { "set" } else { "none" }
    )
}

fn hint_mode() -> sen2::HintMode {
    #[cfg(feature = "demo-d442s-sense-to-connect")]
    {
        sense_to_connect::hint_mode()
    }
    #[cfg(not(feature = "demo-d442s-sense-to-connect"))]
    {
        sen2::HintMode::Off
    }
}

/// How the tracker runs: the active `d442a-senf-tracking` mode's arm, or the
/// story without the demo (nextgsim#469 C4b3).
fn tracking_mode() -> Result<tracking::TrackingMode> {
    #[cfg(feature = "demo-d442a-senf-tracking")]
    if let Some(mode) = nextgcore_demo::active_mode(sensing_demo::DEMO_KEY) {
        return tracking::TrackingMode::from_demo_mode(mode).ok_or_else(|| {
            anyhow::anyhow!(
                "demo {} mode {mode} has no tracking mode",
                sensing_demo::DEMO_KEY
            )
        });
    }
    Ok(tracking::TrackingMode::Honest)
}

/// SenE selection (TS 23.137 §5.2.2): by the requested areas and the tracked
/// objects (#3100). The d442a demo, and d442s which needs it, selects by the
/// tracked objects only (nextgsim#469 C5); its `static-selection` mode, the
/// control arm, keeps every SenE active instead.
fn selection_mode() -> selection::Mode {
    #[cfg(feature = "demo-d442a-senf-tracking")]
    let demo = nextgcore_demo::active_mode(sensing_demo::DEMO_KEY);
    #[cfg(not(feature = "demo-d442a-senf-tracking"))]
    let demo = None;
    let mode = selection_mode_for(demo);
    if mode == selection::Mode::Static {
        log::info!("SENF selection mode=static-selection: every SenE stays active");
    }
    mode
}

/// The selection for the d442a demo's senfd mode (`None`: the demo is off).
fn selection_mode_for(demo_mode: Option<&str>) -> selection::Mode {
    match demo_mode {
        None => selection::Mode::Coverage,
        Some("static-selection") => selection::Mode::Static,
        Some(_) => selection::Mode::Dynamic,
    }
}

fn setup_signal_handlers(shutdown: Arc<AtomicBool>) {
    ctrlc::set_handler(move || {
        log::info!("Received shutdown signal");
        shutdown.store(true, Ordering::SeqCst);
    })
    .expect("value expected");
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    nextgcore_core::log::nf_log_builder(&nextgcore_core::log::nf_log_level(
        args.log_level.as_deref(),
        Some(&args.config),
    ))
    .init();

    log::info!("NextGCore SENF v{}", env!("CARGO_PKG_VERSION"));
    log::info!("Sensing Function (TS 23.137); SEN2 is a non-normative stand-in");

    // nextgsim#458: the demo: block, checked against the demos this build was
    // compiled with, so an unknown key or mode, or a demo whose cargo feature is
    // not built, fails start-up. With no demo active nothing below changes.
    let config_root = config_root(&args.config)?;
    nextgcore_demo::init_from_root(&config_root, &demos::registry())
        .map_err(|e| anyhow::anyhow!("{e} ({e:?})"))?;
    // TS 23.137 §5.1.2: the AF authorisation data; a malformed entry fails
    // start-up, and none at all authorises no AF.
    let authorizer = authz::Authorizer::from_root(&config_root).map_err(|e| anyhow::anyhow!(e))?;
    match authorizer.entries.len() {
        0 => log::info!("Nsenf: no AF is authorised (no senf.af_authorization entries)"),
        n => log::info!("Nsenf: {n} AF(s) authorised"),
    }
    // senfd's one clock: Nsenf, SEN2 and the tracker pipeline read it.
    let clock = nsenf::system_clock();
    let mode = tracking_mode()?;
    if mode != tracking::TrackingMode::Honest {
        log::warn!("Tracking: mode {mode:?} (a demo arm, not the story)");
    }
    let tracking =
        tracking::Tracking::with_mode(tracker::TrackerConfig::default(), mode, clock.clone());
    // Demo d442s (nextgsim#451): the rolling verdicts and the HINTs are held
    // only while it is active.
    let hints = hint_mode();
    let tracking = Arc::new(if hints == sen2::HintMode::Off {
        tracking
    } else {
        tracking.with_verdicts()
    });
    // nextgsim#469 C4b2: the tracking frame's origin; reports carry objects
    // only with it, and the tracking demo cannot run without it.
    let origin = tracking_origin(&config_root, demo_capture_active())?;
    log::info!("{}", started_line(mode, origin.is_some()));
    // nextgsim#469 C5b2c: SEN2's published active set, validation's phase.
    let active_set = Arc::new(selection::ActiveSet::default());
    let mut nsenf = nsenf::Nsenf::new(
        authorizer,
        clock.clone(),
        notify::Notifier::new(notify::sbi_transport()),
    )
    .with_assistance(assistance_route_enabled());
    if let Some(origin) = origin {
        log::info!(
            "Nsenf: reports carry tracked objects (origin lat {} lon {} height {} m)",
            origin.lat_deg,
            origin.lon_deg,
            origin.height_m
        );
        let geoid = geo::GeoOrigin::geoid_height_from_config(&config_root)
            .map_err(|e| anyhow::anyhow!(e))?;
        if geoid.is_none() {
            log::info!(
                "Nsenf: an altitudeRange (above sea level) is refused (no \
                 senf.tracking.origin.geoid_height)"
            );
        }
        nsenf = nsenf
            .with_sensing(tracking.clone(), origin)
            .with_geoid_height(geoid);
    } else {
        log::info!("Nsenf: reports carry no objects (no senf.tracking.origin)");
    }
    // Validation runs in a build with the demo: truth only ever arrives
    // through its assistance route, so off the demo it validates nothing.
    #[cfg(feature = "demo-d442a-senf-tracking")]
    let validating = origin.map(|origin| {
        let level = if demo_capture_active() {
            log::Level::Info
        } else {
            log::Level::Debug
        };
        // Each settled epoch feeds the object's rolling verdict (demo d442s,
        // nextgsim#451); record_epoch does nothing without it.
        let rolling = tracking.clone();
        Arc::new(
            validating::ValidationHook::new(origin, active_set.clone(), level).with_epoch_sink(
                Arc::new(move |id, t_ms, epoch| rolling.record_epoch(id, t_ms, epoch)),
            ),
        )
    });
    #[cfg(feature = "demo-d442a-senf-tracking")]
    if let Some(v) = &validating {
        nsenf = nsenf.with_notify_hook(v.clone());
    }
    let nsenf = Arc::new(nsenf);
    // SEN2: a SenE is ACTIVE while an Nsenf sensing window is open and SenE
    // selection keeps it (TS 23.137 §5.2.2; every SenE until a track is
    // confirmed).
    let allowed = sen2::allow_list_from_root(&config_root).map_err(|e| anyhow::anyhow!(e))?;
    let identities = sen2::identities_from_root(&config_root).map_err(|e| anyhow::anyhow!(e))?;
    sen2::check_identities(
        allowed.as_ref(),
        identities.as_ref(),
        nextgcore_sbi::security::SbiProfile::resolve()
            == nextgcore_sbi::security::SbiProfile::Production,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    if let Some(i) = &identities {
        log::info!("SEN2: {} seneId(s) bound to an identity", i.len());
    }
    match &allowed {
        None if identities.is_some() => {}
        None => log::info!("SEN2: any seneId may set up (no senf.sen2.sene_ids)"),
        Some(a) => log::info!("SEN2: {} seneId(s) may set up", a.len()),
    }
    let (wanting, covering) = (nsenf.clone(), nsenf.clone());
    // The SEN2 capture is the demo's: opened only while d442a is active.
    let capture = match capture::wanted(
        sen2::capture_path_from_root(&config_root).map_err(|e| anyhow::anyhow!(e))?,
        demo_capture_active(),
    ) {
        Some(p) => Some(Arc::new(
            capture::Capture::open(&p, capture::MAX_FILE_BYTES)
                .with_context(|| format!("cannot open the SEN2 capture {}", p.display()))?,
        )),
        None => None,
    };
    let sen2 = Arc::new(
        sen2::Sen2::new(
            clock.clone(),
            Arc::new(move |now_ms| wanting.sensing_wanted(now_ms)),
            allowed,
            tracking.clone(),
        )
        .with_identities(identities)
        .with_covering(Arc::new(move |now_ms, senes| {
            covering.covering(now_ms, senes)
        }))
        .with_capture(capture)
        .with_selection_mode(selection_mode())
        .with_hints(hints)
        .with_active_set(active_set),
    );

    // Issue #187: the flag seeds the shared resolver.
    if let Some(id) = args.nf_instance_id.as_deref() {
        nextgcore_sbi::nf_instance_id::seed(id);
    }
    let nf_instance_id =
        nextgcore_sbi::nf_instance_id::nf_instance_id(nextgcore_sbi::types::NfType::Senf)
            .to_string();

    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone());

    let addr: SocketAddr =
        nextgcore_core::sockaddr::parse_listen_addr(&args.sbi_addr, args.sbi_port)
            .context("Invalid SBI address")?;
    // #1308: loopback by default; say which setting opens it to remote peers.
    nextgcore_core::sockaddr::warn_if_loopback_listener("SBI", &addr, "--sbi-addr");

    let mut sbi_server_config = base_listener_config(addr);
    if args.tls {
        let cert = args
            .tls_cert
            .as_deref()
            .unwrap_or("/etc/nextgcore/tls/server.crt");
        let key = args
            .tls_key
            .as_deref()
            .unwrap_or("/etc/nextgcore/tls/server.key");
        sbi_server_config = sbi_server_config.with_tls(key, cert);
    }
    let require_oauth2 = oauth2_required(&config_root);
    let sbi_profile = nextgcore_sbi::security::SbiProfile::resolve();
    let _ = OAUTH2_CLIENT.set(outbound_oauth2_client(
        sbi_profile,
        require_oauth2,
        Some(&args.nrf_uri),
    ));
    // #1667: the same client gives this NF's own NRF calls their access token.
    nextgcore_sbi::nrf_tls::set_nrf_oauth2_client(OAUTH2_CLIENT.get().cloned().flatten());
    if require_oauth2 {
        sbi_server_config = apply_oauth2_enforcement(sbi_server_config, &args.nrf_uri);
    }
    // #1795: the listener follows the SBI security profile.
    let sbi_server_config = sbi_listener_config(
        sbi_server_config,
        sbi_profile,
        &nextgcore_sbi::security::SbiSecurityPolicy::for_profile(sbi_profile),
        &args.nrf_uri,
    )
    .map_err(|e| anyhow::anyhow!("SBI security profile: {e}"))?;

    // #1791: the scheme the listener serves, advertised in the NF profile.
    let sbi_scheme = sbi_server_config.scheme;
    let sbi_server = SbiServer::new(sbi_server_config);
    log::info!("Starting SENF SBI server on {addr}");
    let (served, served_sen2) = (nsenf.clone(), sen2.clone());
    sbi_server
        .start(move |request| {
            senf_sbi_request_handler(served.clone(), served_sen2.clone(), request)
        })
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start SBI server: {e}"))?;

    // On every tick: the SEN2 reports whose reorder slot is due go through
    // the tracker; with demo d442s (nextgsim#451) the reports that updated a
    // confirmed track give the HINTs, computed after the tracker's lock is
    // released; SenE selection (TS 23.137 §5.2.2) reads its objects, then
    // the Nsenf reports and terminations that are due go out (§7.3.2.4).
    let (ticking, selecting) = (nsenf.clone(), sen2.clone());
    tokio::spawn(async move {
        let mut every = tokio::time::interval(nsenf::TICK);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            every.tick().await;
            selecting.tick(|| ticking.tick());
        }
    });

    // Register with the NRF as nfType SENF (non-fatal: retried in the
    // background, the heartbeat starting after the attempt that succeeds).
    let sbi_ctx = nextgcore_sbi::context::global_context();
    sbi_ctx.set_nrf_uri(&args.nrf_uri).await;
    match nrf::nrf_registration_host(
        &args.sbi_addr,
        args.sbi_port,
        args.sbi_advertise.as_deref(),
        std::env::var(nextgcore_core::sockaddr::SBI_ADVERTISE_ENV)
            .ok()
            .as_deref(),
    ) {
        Ok(host) => {
            let id = nf_instance_id.clone();
            let sbi_port = args.sbi_port;
            nextgcore_sbi::heartbeat::register_or_retry(
                "SENF",
                Default::default(),
                move || {
                    let (ctx, host, id) = (sbi_ctx.clone(), host.clone(), id.clone());
                    async move {
                        nrf::register_with_nrf(ctx, &host, sbi_port, &id, sbi_scheme)
                            .await
                            .map(|()| Some(id))
                    }
                },
                |nf_instance_id| {
                    nextgcore_sbi::heartbeat::spawn_heartbeat_worker(nf_instance_id, 5);
                },
            )
            .await;
        }
        Err(e) => log::warn!("NRF registration not attempted (will operate without NRF): {e}"),
    }

    // The Prometheus endpoint on NEXTGCORE_METRICS_BIND (loopback by default)
    // and SENF_METRICS_PORT (9090). Non-fatal, like every NF's.
    let metered = nsenf.clone();
    let _metrics = nextgcore_metrics::nf::serve_nf_metrics(
        "SENF",
        "SENF_METRICS_PORT",
        Arc::new(move || {
            let mut out = demos::render_metrics();
            metered.render_metrics(&mut out);
            sen2.render_metrics(&mut out);
            tracking.render_metrics(&mut out);
            #[cfg(feature = "demo-d442a-senf-tracking")]
            if let Some(v) = &validating {
                v.render_metrics(&mut out);
            }
            out
        }),
    )
    .await;

    log::info!("NextGCore SENF ready (instance: {nf_instance_id})");

    while !shutdown.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    log::info!("Shutting down...");
    // #235: NFDeregister before the listener goes away.
    nextgcore_sbi::heartbeat::deregister_self().await;
    sbi_server
        .stop()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to stop SBI server: {e}"))?;
    log::info!("SENF shutdown complete");
    Ok(())
}

/// nextgsim#469 C5: the assistance (ground truth) route is the demo's own, so
/// senfd serves it only in a build with `demo-d442a-senf-tracking` whose
/// `demo:` block turns that demo on. Elsewhere its path is unknown (404).
fn assistance_route_enabled() -> bool {
    #[cfg(feature = "demo-d442a-senf-tracking")]
    {
        nextgcore_demo::installed().is_some_and(|a| a.is_active(sensing_demo::DEMO_KEY))
    }
    #[cfg(not(feature = "demo-d442a-senf-tracking"))]
    {
        false
    }
}

/// The SBI request handler: Nsenf, then SEN2, then 404.
async fn senf_sbi_request_handler(
    nsenf: Arc<nsenf::Nsenf>,
    sen2: Arc<sen2::Sen2>,
    request: SbiRequest,
) -> SbiResponse {
    let uri = &request.header.uri;
    log::debug!(
        "SENF SBI: {} {}",
        request.header.method,
        nextgcore_sbi::log_redact::redact_callback_tokens(uri)
    );
    if let Some(resp) = nsenf.handle(&request) {
        return resp;
    }
    if let Some(resp) = sen2.handle(&request) {
        return resp;
    }
    send_not_found("no such SENF resource", Some("RESOURCE_NOT_FOUND"))
}

#[cfg(test)]
mod tests;
