//! NextGCore HSS (Home Subscriber Server)
//!
//! The HSS is a central database for LTE/EPC networks responsible for:
//! - Subscriber authentication (S6a interface with MME)
//! - IMS authentication (Cx interface with I-CSCF/S-CSCF)
//! - Non-3GPP authentication (SWx interface with 3GPP AAA)
//! - Subscriber data management

use anyhow::{Context, Result};
use clap::Parser;
use nextgcore_core::no_effect::NoEffect;
use nextgcore_hssd::{
    hss_context_final, hss_context_init, hss_context_parse_config, hss_cx_final, hss_cx_init,
    hss_fd_final, hss_fd_init, hss_s6a_final, hss_s6a_init, hss_swx_final, hss_swx_init,
    udm_client, HssSmContext,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// NextGCore HSS - Home Subscriber Server
#[derive(Parser, Debug)]
#[command(name = "nextgcore-hssd")]
#[command(author = "NextGCore")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "LTE/EPC Home Subscriber Server", long_about = None)]
struct Args {
    /// Configuration file path
    #[arg(short = 'c', long, default_value = "/etc/nextgcore/hss.yaml")]
    config: String,

    /// Deprecated, no effect: the log goes to stderr
    #[arg(short = 'l', long)]
    log_file: Option<String>,

    /// Log level (trace, debug, info, warn, error). Without it, the config
    /// file's `logger.level`, else `info`; `RUST_LOG` overrides (#691).
    #[arg(short = 'e', long)]
    log_level: Option<String>,

    /// Disable color output
    #[arg(short = 'm', long)]
    no_color: bool,

    /// Kill a running instance (NOT SUPPORTED: exits with an error;
    /// stop the NF through its supervisor)
    #[arg(short = 'k', long)]
    kill: bool,

    /// Deprecated, no effect: use `hss.freeDiameter` of the configuration file
    #[arg(long)]
    diameter_config: Option<String>,

    // Parity with pcrfd, which has had these three since it was written. hssd
    // had NEITHER a config path nor a CLI flag for its Diameter identity, so it
    // was hard-locked to the mnc001/mcc001 defaults below with no runtime
    // workaround at all -- that combination is what made issue #58 a blocker
    // rather than an inconvenience. Option (no clap default) so "not passed" is
    // distinguishable from "passed the default": precedence is
    // CLI > YAML > built-in default.
    /// Diameter Origin-Host identity of this HSS
    /// [default: hss.epc.mnc001.mcc001.3gppnetwork.org]
    #[arg(long)]
    diameter_id: Option<String>,

    /// Diameter Origin-Realm of this HSS
    /// [default: epc.mnc001.mcc001.3gppnetwork.org]
    #[arg(long)]
    diameter_realm: Option<String>,

    /// Diameter listen address for S6a [default: 127.0.0.1, loopback (#1308); an
    /// MME on another host needs this, or `hss.diameter.addr`, set]
    #[arg(long)]
    diameter_addr: Option<String>,

    /// Diameter listen port for S6a [default: 3868]
    #[arg(long)]
    diameter_port: Option<u16>,

    /// Maximum number of UEs
    #[arg(long, default_value = "1024")]
    max_ue: usize,

    /// Database URI (MongoDB)
    #[arg(long)]
    db_uri: Option<String>,

    /// Deprecated, no effect: the database is the one that `--db-uri` names
    #[arg(long)]
    db_name: Option<String>,
}

/// Global shutdown flag
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// The S6a Diameter listen host by precedence: `--diameter-addr`, then
/// `hss.diameter.addr`, then loopback (#1308).
fn diameter_listen_host(cli: Option<String>, config: Option<String>) -> String {
    cli.or(config)
        .unwrap_or_else(|| nextgcore_core::sockaddr::DEFAULT_LISTEN_HOST.to_string())
}

fn main() -> Result<()> {
    let args = Args::parse();

    // Initialize logging
    init_logging(&args)?;
    nextgcore_metrics::otel::log_otel_state();

    log::info!("NextGCore HSS v{} starting...", env!("CARGO_PKG_VERSION"));

    // Issue: `--kill` was advertised as "Kill running instance" and did
    // NOTHING -- it logged an intention and returned success, so the process
    // exited 0 while the instance kept serving. Fail loudly instead.
    if args.kill {
        return Err(nextgcore_core::signal::kill_unsupported().into());
    }

    // Set up signal handlers
    let shutdown = Arc::new(AtomicBool::new(false));
    setup_signal_handlers(shutdown.clone())?;

    // Initialize HSS context
    // max_impi = max_ue, max_impu = max_ue * 4 (typical ratio)
    hss_context_init(args.max_ue, args.max_ue * 4);
    log::info!(
        "HSS context initialized (max_impi={}, max_impu={})",
        args.max_ue,
        args.max_ue * 4
    );

    // Parse configuration file.
    //
    // A present-but-unparseable config is FATAL. Previously this warned and
    // continued, which silently reverted the HSS to the hardcoded
    // mnc001/mcc001 identity below -- an S6a realm mismatch (RFC 6733 §6.1)
    // presenting as peers rejecting or misrouting traffic, with a
    // "Loading configuration from ..." line in the log implying the file had
    // been applied. Refusing to start is far easier to diagnose.
    //
    // A MISSING config file stays non-fatal: the defaults are a working
    // single-PLMN dev configuration and existing deployments rely on them.
    if std::path::Path::new(&args.config).exists() {
        hss_context_parse_config(&args.config)
            .map_err(|e| anyhow::anyhow!("Failed to parse config {}: {e}", args.config))?;
        // Logged AFTER the parse succeeds, so the line means what it says.
        log::info!("Loaded configuration from {}", args.config);
    } else {
        log::debug!("Configuration file not found: {}", args.config);
    }

    // Open the subscriber store (#478). Every S6a/Cx/SWx answer that needs
    // subscriber data reads it through nextgcore-dbi, and until this call the
    // store was never opened: `--db-uri` and the YAML `db_uri` were parsed and
    // then ignored, so every AIR was answered 5012 "Database not initialized".
    // TS 29.272 §5.2.3.1.3 has the HSS answer AIR from the subscriber data it
    // holds; 5012 is for a genuine internal failure, not a store never opened.
    // An HSS that cannot reach its store cannot answer anything, so this is
    // fatal rather than a warning.
    let db_uri = resolve_db_uri(args.db_uri.as_deref(), &args.config)
        .context("no subscriber store configured: pass --db-uri or set db_uri in the config")?;
    open_subscriber_store(
        &db_uri,
        STORE_CONNECT_ATTEMPTS,
        std::time::Duration::from_secs(2),
    )?;

    // Initialize HSS state machine
    let mut hss_sm = HssSmContext::new();
    hss_sm.init(false); // use_mongodb_change_stream = false by default
    log::info!("HSS state machine initialized");

    // Initialize FreeDiameter
    if let Err(e) = hss_fd_init() {
        log::error!("Failed to initialize FreeDiameter: {e}");
        cleanup(&mut hss_sm);
        return Err(anyhow::anyhow!(e));
    }
    log::info!("FreeDiameter initialized");

    // Initialize S6a interface (MME communication)
    if let Err(e) = hss_s6a_init() {
        log::error!("Failed to initialize S6a interface: {e}");
        hss_fd_final();
        cleanup(&mut hss_sm);
        return Err(anyhow::anyhow!("{e}"));
    }
    log::info!("S6a interface initialized");

    // Off without an NRF.
    let udm_client;

    // Start the S6a Diameter server (accepts MME connections; answers
    // AIR/ULR/PUR and carries HSS-initiated CLR/IDR on the same connections)
    {
        // Precedence: CLI flag > YAML config > built-in default. The config file
        // is the primary source (it is the only one that can express peers and
        // Tc), while an explicit flag stays a usable override for a deployment
        // whose config is wrong.
        let (diam_id, diam_realm, diam_addr, diam_port, timer_tc) = {
            let ctx = nextgcore_hssd::hss_self();
            let ctx = ctx.read().expect("HSS context lock poisoned");
            let diam = &ctx.diam_config;
            (
                args.diameter_id
                    .clone()
                    .or_else(|| diam.cnf_diamid.clone())
                    .unwrap_or_else(|| "hss.epc.mnc001.mcc001.3gppnetwork.org".to_string()),
                args.diameter_realm
                    .clone()
                    .or_else(|| diam.cnf_diamrlm.clone())
                    .unwrap_or_else(|| "epc.mnc001.mcc001.3gppnetwork.org".to_string()),
                diameter_listen_host(args.diameter_addr.clone(), diam.cnf_addr.clone()),
                args.diameter_port
                    .or(if diam.cnf_port == 0 {
                        None
                    } else {
                        Some(diam.cnf_port)
                    })
                    .unwrap_or(3868),
                // .max(1) preserved: a Tc of 0 would mean "reconnect with no
                // delay", which the Diameter stack treats as unset.
                diam.cnf_timer_tc.max(1) as u32,
            )
        };
        log::info!(
            "HSS S6a Diameter identity: {diam_id} realm: {diam_realm} listen: {diam_addr}:{diam_port}"
        );
        udm_client = start_udm_client(&diam_id)?;
        // Advertise the applications this HSS actually implements (s6a_path.rs,
        // cx_path.rs, swx_path.rs) so a peer can discover them, and so a peer
        // with none in common is refused DIAMETER_NO_COMMON_APPLICATION instead
        // of being accepted and failing later (RFC 6733 §5.3).
        use nextgcore_diameter::applications::{well_known, ApplicationRegistry};
        let applications = ApplicationRegistry::new("NextGCore HSS")
            .with_application(well_known::S6A)
            .with_application(well_known::CX)
            .with_application(well_known::SWX);

        let diameter_config = nextgcore_diameter::config::DiameterConfig {
            diameter_id: diam_id,
            diameter_realm: diam_realm,
            // Advertised as Host-IP-Address; 0.0.0.0 is filtered out below since
            // advertising a wildcard tells a peer nothing routable.
            address: (diam_addr != "0.0.0.0").then(|| diam_addr.clone()),
            port: diam_port,
            timer_tc,
            applications,
            ..Default::default()
        };
        // A value that is not an IP address fails startup (#1308). It used to fall
        // back to 0.0.0.0, so a typo silently listened on every interface.
        let listen_addr = nextgcore_core::sockaddr::parse_listen_addr(&diam_addr, diam_port)
            .context("Invalid S6a Diameter listen address")?;
        nextgcore_core::sockaddr::warn_if_loopback_listener(
            "S6a Diameter",
            &listen_addr,
            "--diameter-addr (or hss.diameter.addr in the config file)",
        );

        // #2088 (R30 on #2073): the bind result comes back before start-up goes on,
        // so a listener that cannot be bound goes through `listener_bind_failed`:
        // fatal under the production profile (exit 78), as every listener but N26
        // is (#2056). It used to be logged from the server thread while the HSS ran
        // on with no S6a.
        let (bound_tx, bound_rx) = std::sync::mpsc::channel::<Result<(), String>>();
        std::thread::Builder::new()
            .name("hss-s6a-diameter".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = bound_tx.send(Err(format!("S6a tokio runtime: {e}")));
                        return;
                    }
                };
                runtime.block_on(async move {
                    match nextgcore_hssd::hss_s6a_bind(listen_addr).await {
                        Ok(listener) => {
                            let _ = bound_tx.send(Ok(()));
                            if let Err(e) =
                                nextgcore_hssd::hss_s6a_serve(listener, diameter_config).await
                            {
                                log::error!("S6a Diameter server terminated: {e}");
                            }
                        }
                        Err(e) => {
                            let _ = bound_tx.send(Err(e));
                        }
                    }
                });
            })
            .context("failed to spawn S6a Diameter server thread")?;
        match bound_rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(Ok(())) => log::info!("S6a Diameter server started on {listen_addr}"),
            Ok(Err(e)) => {
                nextgcore_metrics::nf::listener_bind_failed("HSS", "S6a Diameter", listen_addr, &e)
            }
            Err(e) => nextgcore_metrics::nf::listener_bind_failed(
                "HSS",
                "S6a Diameter",
                listen_addr,
                &format!("the listener did not start: {e}"),
            ),
        }
    }

    // Initialize Cx interface (IMS communication)
    if let Err(e) = hss_cx_init() {
        log::error!("Failed to initialize Cx interface: {e}");
        hss_s6a_final();
        hss_fd_final();
        cleanup(&mut hss_sm);
        return Err(anyhow::anyhow!("{e}"));
    }
    log::info!("Cx interface initialized");

    // Initialize SWx interface (non-3GPP AAA communication)
    if let Err(e) = hss_swx_init() {
        log::error!("Failed to initialize SWx interface: {e}");
        hss_cx_final();
        hss_s6a_final();
        hss_fd_final();
        cleanup(&mut hss_sm);
        return Err(e);
    }
    log::info!("SWx interface initialized");

    // #56 / TS 29.272 §5.2.3: if the previous run left its running marker behind it
    // died without cleaning up, so the MMEs still believe in subscriber state this
    // HSS may have lost. Arm restart restoration rather than sending now: the HSS is
    // the S6a responder, so no MME is connected at this point and an immediate send
    // would reliably reach nobody.
    if nextgcore_hssd::claim_running_marker() {
        log::warn!(
            "HSS previous shutdown was UNCLEAN (running marker present): arming S6a restart \
             restoration"
        );
        // No User-Id prefixes: the failure is not known to be limited to a subset,
        // so the Reset applies to all of this HSS's subscribers (TS 29.272
        // §7.3.50 makes User-Id optional for exactly that case).
        nextgcore_hssd::arm_restart_reset(Vec::new());
    } else {
        log::debug!("HSS previous shutdown was clean; no S6a Reset needed");
    }

    // Dispatch entry event to transition to operational state
    let mut entry_event = nextgcore_hssd::HssEvent::entry();
    hss_sm.dispatch(&mut entry_event);
    log::info!("NextGCore HSS ready");

    // Main event loop
    run_event_loop(&mut hss_sm, shutdown)?;

    // Graceful shutdown
    log::info!("Shutting down...");
    if let Some(udm_client) = udm_client {
        udm_client.stop();
    }

    // Finalize Diameter interfaces
    hss_swx_final();
    log::info!("SWx interface finalized");

    hss_cx_final();
    log::info!("Cx interface finalized");

    hss_s6a_final();
    log::info!("S6a interface finalized");

    hss_fd_final();
    log::info!("FreeDiameter finalized");

    // #56: this shutdown reached the end, so the next start must NOT treat it as a
    // crash. Released here rather than in `cleanup` so it is the last thing that
    // happens on the successful path only -- an early return above leaves the marker
    // in place, which is exactly the signal it exists to carry.
    nextgcore_hssd::release_running_marker();

    // Cleanup state machine and context
    cleanup(&mut hss_sm);

    log::info!("NextGCore HSS stopped");
    Ok(())
}

/// The client of the UDM, with the NRF of the configuration. `None`: there is none.
fn start_udm_client(diameter_id: &str) -> Result<Option<udm_client::UdmClient>> {
    let sbi = {
        let ctx = nextgcore_hssd::hss_self();
        let ctx = ctx.read().expect("HSS context lock poisoned");
        ctx.sbi.clone()
    };
    let settings =
        udm_client::Settings::resolve(&sbi, diameter_id, |name| std::env::var(name).ok())
            .map_err(|e| anyhow::anyhow!("hss.sbi: {e}"))?;
    let Some(settings) = settings else {
        log::info!("No NRF configured: the UDM is not told when a UE registers in EPS");
        return Ok(None);
    };
    let client = udm_client::start(settings).map_err(|e| anyhow::anyhow!("hss.sbi: {e}"))?;
    Ok(Some(client))
}

/// How many times startup tries to reach MongoDB before giving up, 2 s apart, so
/// a store that starts a little after the HSS (as in docker compose) is still
/// found. Each attempt waits for the store client's server selection, which
/// nextgcore-dbi bounds at 1 s unless the URI sets its own (#1462): an unreachable
/// store fails startup in about 13 s, before a k8s liveness probe would.
const STORE_CONNECT_ATTEMPTS: u32 = 5;

/// The subscriber-store URI: `--db-uri` wins over the config file's top-level
/// `db_uri` (the key the shipped `docker/rust/configs/epc/hss.yaml` uses), the
/// same CLI-over-YAML precedence as the Diameter identity flags. `None` when
/// neither names one, or when the config is absent or carries no `db_uri`.
fn resolve_db_uri(cli: Option<&str>, config_path: &str) -> Option<String> {
    if let Some(uri) = cli.filter(|u| !u.is_empty()) {
        return Some(uri.to_string());
    }
    #[derive(serde::Deserialize)]
    struct TopLevel {
        db_uri: Option<String>,
    }
    let content = std::fs::read_to_string(config_path).ok()?;
    serde_yaml::from_str::<TopLevel>(&content)
        .ok()?
        .db_uri
        .filter(|u| !u.is_empty())
}

/// Open nextgcore-dbi's subscriber collection, retrying only the "server not
/// reachable yet" failure. A malformed URI fails on the first attempt.
fn open_subscriber_store(db_uri: &str, attempts: u32, backoff: std::time::Duration) -> Result<()> {
    let mut attempt = 1;
    loop {
        match nextgcore_dbi::nextgcore_dbi_init(db_uri) {
            Ok(()) => {
                log::info!("Subscriber store opened");
                return Ok(());
            }
            Err(nextgcore_dbi::mongoc::DbiError::Retry) if attempt < attempts => {
                log::warn!(
                    "Subscriber store not reachable (attempt {attempt}/{attempts}); retrying"
                );
                attempt += 1;
                std::thread::sleep(backoff);
            }
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "cannot open the subscriber store after {attempt} attempt(s): {e}"
                ))
            }
        }
    }
}

const DIAMETER_CONFIG: NoEffect = NoEffect::new(
    "--diameter-config",
    "name the file with hss.freeDiameter in the configuration file",
);
const DB_NAME: NoEffect = NoEffect::new("--db-name", "the database is the one that --db-uri names");

/// Initialize logging based on command line arguments
fn init_logging(args: &Args) -> Result<()> {
    // RUST_LOG if set, else --log-level: the same for every NF (#691).
    nextgcore_core::log::nf_log_init(
        &nextgcore_core::log::nf_log_level(args.log_level.as_deref(), Some(&args.config)),
        args.no_color,
    );
    nextgcore_core::no_effect::LOG_FILE.warn_if(args.log_file.is_some());
    DIAMETER_CONFIG.warn_if(args.diameter_config.is_some());
    DB_NAME.warn_if(args.db_name.is_some());

    Ok(())
}

/// Set up signal handlers for graceful shutdown
fn setup_signal_handlers(shutdown: Arc<AtomicBool>) -> Result<()> {
    let shutdown_clone = shutdown.clone();
    ctrlc::set_handler(move || {
        log::info!("Received shutdown signal");
        shutdown_clone.store(true, Ordering::SeqCst);
        SHUTDOWN.store(true, Ordering::SeqCst);
    })
    .context("Failed to set Ctrl+C handler")?;

    Ok(())
}

/// How often the subscriber-change watcher polls MongoDB (#56).
///
/// One query per interval over subscribers that have a serving MME. Deliberately
/// much slower than the loop tick: an administrative subscription edit is a
/// human-scale event, and polling it every 100 ms would put a query per 100 ms on
/// the subscriber collection for a change that arrives once an hour.
const SUBSCRIBER_WATCH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// How often the outstanding HSS-initiated request table is swept (#56).
const PENDING_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// Is subscriber-change watching enabled? (#56)
///
/// A runtime switch rather than a cargo feature, matching this project's
/// convention, so CI compiles and exercises the code in both states.
///
/// Defaults **OFF**, unlike most switches here, and the reason is specific: this is
/// the one part of #56 whose MongoDB read cannot be verified by any test in this
/// tree, and a misfiring watcher does not merely fail to notify — it sends
/// unsolicited Cancel Locations that **detach live UEs**. Something that can detach
/// a subscriber must be switched on deliberately by an operator who can watch it.
/// Set `HSS_SUBSCRIBER_WATCH=1` (or `true`) to enable.
fn subscriber_watch_enabled() -> bool {
    matches!(
        std::env::var("HSS_SUBSCRIBER_WATCH")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Main event loop
fn run_event_loop(hss_sm: &mut HssSmContext, shutdown: Arc<AtomicBool>) -> Result<()> {
    log::debug!("Entering main event loop");

    // Polling interval for DB changes
    let poll_interval = std::time::Duration::from_millis(100);

    // #56: subscriber-change watching. The first poll establishes the baseline
    // view WITHOUT acting on it -- diffing an empty previous view against a
    // populated current one must not be read as "every subscriber just appeared",
    // and (worse) the reverse on the next tick as "every subscriber was deleted".
    let watching = subscriber_watch_enabled();
    let mut watch_view = std::collections::HashMap::new();
    if watching {
        match nextgcore_hssd::subscriber_watch::read_current_view() {
            Ok(view) => {
                log::info!(
                    "HSS subscriber-change watch enabled: baseline of {} attached subscriber(s)",
                    view.len()
                );
                watch_view = view;
            }
            Err(e) => log::warn!(
                "HSS subscriber-change watch: baseline read failed ({e}); the first successful \
                 poll will establish it instead"
            ),
        }
    } else {
        log::info!(
            "HSS subscriber-change watch disabled (set HSS_SUBSCRIBER_WATCH=1): administrative \
             subscription edits will NOT reach an attached UE's MME until it re-attaches"
        );
    }
    let mut last_watch = std::time::Instant::now();
    let mut last_sweep = std::time::Instant::now();

    while !shutdown.load(Ordering::SeqCst) && !SHUTDOWN.load(Ordering::SeqCst) {
        // Poll for events with timeout
        std::thread::sleep(poll_interval);

        // Process timer expirations
        // In full implementation, check timer manager for expired timers

        // #56: retransmit or abandon outstanding HSS-initiated requests
        // (RFC 6733 §5.5.4). Runs whether or not the watcher is on, because CLR on
        // an inter-MME ULR is always tracked.
        if last_sweep.elapsed() >= PENDING_SWEEP_INTERVAL {
            last_sweep = std::time::Instant::now();
            let (retransmitted, abandoned) = nextgcore_hssd::sweep_pending_requests();
            if retransmitted > 0 || abandoned > 0 {
                log::info!(
                    "S6a outstanding requests: {retransmitted} retransmitted, {abandoned} abandoned"
                );
            }
        }

        // #56: poll the subscriber collection and drive IDR / CLR from what changed
        // (TS 29.272 §5.2.2.1.1 / §5.2.1.2.1). Replaces the comment that used to
        // stand here describing what a full implementation would do.
        if watching && last_watch.elapsed() >= SUBSCRIBER_WATCH_INTERVAL {
            last_watch = std::time::Instant::now();
            watch_view = nextgcore_hssd::subscriber_watch::poll_once(watch_view);
        }

        // Process events from queue
        // In full implementation, pop events from queue and dispatch

        // Check state machine health
        if !hss_sm.is_operational() {
            log::warn!("HSS state machine not operational: {:?}", hss_sm.state());
        }
    }

    log::debug!("Exiting main event loop");
    Ok(())
}

/// Cleanup resources
fn cleanup(hss_sm: &mut HssSmContext) {
    hss_sm.fini();
    log::info!("HSS state machine finalized");

    hss_context_final();
    log::info!("HSS context finalized");

    nextgcore_dbi::nextgcore_dbi_final();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1308: with neither `--diameter-addr` nor `hss.diameter.addr`, S6a listens
    /// on loopback, not every interface; the flag wins over the file.
    #[test]
    fn s6a_listener_defaults_to_loopback() {
        assert_eq!(diameter_listen_host(None, None), "127.0.0.1");
        assert_eq!(
            diameter_listen_host(None, Some("10.0.0.8".into())),
            "10.0.0.8"
        );
        assert_eq!(
            diameter_listen_host(Some("0.0.0.0".into()), Some("10.0.0.8".into())),
            "0.0.0.0"
        );
    }

    /// A config file unique to the calling test, removed when the guard drops.
    struct TempConfig(std::path::PathBuf);
    impl Drop for TempConfig {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    fn write_config(body: &str) -> (TempConfig, String) {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("hssd-test-{}-{n}.yaml", std::process::id()));
        std::fs::write(&path, body).unwrap();
        let s = path.to_str().unwrap().to_string();
        (TempConfig(path), s)
    }

    /// #478: the shipped config's top-level `db_uri` is what hssd opens.
    #[test]
    fn db_uri_comes_from_the_config_file() {
        let (_d, path) = write_config("db_uri: mongodb://mongodb:27017/nextgcore\nhss: {}\n");
        assert_eq!(
            resolve_db_uri(None, &path).as_deref(),
            Some("mongodb://mongodb:27017/nextgcore")
        );
    }

    #[test]
    fn cli_db_uri_overrides_the_config_file() {
        let (_d, path) = write_config("db_uri: mongodb://from-yaml:27017/x\n");
        assert_eq!(
            resolve_db_uri(Some("mongodb://from-cli:27017/y"), &path).as_deref(),
            Some("mongodb://from-cli:27017/y")
        );
    }

    #[test]
    fn no_db_uri_anywhere_is_none() {
        let (_d, path) = write_config("hss: {}\n");
        assert_eq!(resolve_db_uri(None, &path), None);
        assert_eq!(resolve_db_uri(Some(""), "/nonexistent/hss.yaml"), None);
    }

    /// A malformed URI is a configuration error: refused on the first attempt,
    /// never retried as if the server were merely slow to start.
    #[test]
    fn a_malformed_store_uri_fails_without_retrying() {
        let start = std::time::Instant::now();
        let err = open_subscriber_store("not-a-mongodb-uri", 5, std::time::Duration::from_secs(5))
            .unwrap_err()
            .to_string();
        assert!(err.contains("after 1 attempt(s)"), "{err}");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    /// An unreachable store is retried, then startup fails rather than serving
    /// 5012 for every AIR.
    #[test]
    fn an_unreachable_store_is_retried_then_fatal() {
        let err = open_subscriber_store(
            "mongodb://127.0.0.1:1/nextgcore?serverSelectionTimeoutMS=100&connectTimeoutMS=100",
            2,
            std::time::Duration::from_millis(10),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("after 2 attempt(s)"), "{err}");
    }

    #[test]
    fn test_args_default() {
        let args = Args::parse_from(["nextgcore-hssd"]);
        assert_eq!(args.config, "/etc/nextgcore/hss.yaml");
        assert_eq!(args.log_level, None);
        assert_eq!(args.diameter_config, None);
        assert_eq!(args.max_ue, 1024);
        assert_eq!(args.db_name, None);
        assert!(!args.kill);
        // Unset by default so the YAML config can win; a clap default_value
        // would make the flag always look explicit and outrank the file.
        assert_eq!(args.diameter_id, None);
        assert_eq!(args.diameter_realm, None);
        assert_eq!(args.diameter_addr, None);
        assert_eq!(args.diameter_port, None);
    }

    /// hssd previously had no CLI path to its Diameter identity at all, which is
    /// what made #58 a hard blocker: with the parse function also a no-op, the
    /// daemon was pinned to PLMN mnc001/mcc001 with no runtime workaround.
    #[test]
    fn diameter_identity_flags_parse() {
        let args = Args::parse_from([
            "nextgcore-hssd",
            "--diameter-id",
            "hss.epc.mnc070.mcc310.3gppnetwork.org",
            "--diameter-realm",
            "epc.mnc070.mcc310.3gppnetwork.org",
            "--diameter-addr",
            "10.0.0.5",
            "--diameter-port",
            "3869",
        ]);
        assert_eq!(
            args.diameter_id.as_deref(),
            Some("hss.epc.mnc070.mcc310.3gppnetwork.org")
        );
        assert_eq!(
            args.diameter_realm.as_deref(),
            Some("epc.mnc070.mcc310.3gppnetwork.org")
        );
        assert_eq!(args.diameter_addr.as_deref(), Some("10.0.0.5"));
        assert_eq!(args.diameter_port, Some(3869));
    }

    #[test]
    fn test_args_custom() {
        let args = Args::parse_from([
            "nextgcore-hssd",
            "-c",
            "/custom/hss.yaml",
            "-e",
            "debug",
            "--diameter-config",
            "/custom/hss.conf",
            "--max-ue",
            "2048",
            "--db-uri",
            "mongodb://localhost:27017",
            "--db-name",
            "custom_db",
        ]);
        assert_eq!(args.config, "/custom/hss.yaml");
        assert_eq!(args.log_level.as_deref(), Some("debug"));
        assert_eq!(args.diameter_config.as_deref(), Some("/custom/hss.conf"));
        assert_eq!(args.max_ue, 2048);
        assert_eq!(args.db_uri, Some("mongodb://localhost:27017".to_string()));
        assert_eq!(args.db_name.as_deref(), Some("custom_db"));
    }

    #[test]
    fn test_args_kill() {
        let args = Args::parse_from(["nextgcore-hssd", "-k"]);
        assert!(args.kill);
    }

    #[test]
    fn test_args_log_options() {
        let args = Args::parse_from(["nextgcore-hssd", "-l", "/var/log/hss.log", "-m"]);
        assert_eq!(args.log_file, Some("/var/log/hss.log".to_string()));
        assert!(args.no_color);
    }
}
