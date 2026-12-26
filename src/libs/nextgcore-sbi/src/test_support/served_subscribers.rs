//! The setting `served_subscribers` of an AUSF, a UDM or a UDR in the real program (#3511).

use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::NfSpawn;
use crate::message::{SbiRequest, SbiResponse};

/// How the program of an NF is started.
pub struct Program<'a> {
    /// `env!("CARGO_BIN_EXE_...")`
    pub path: &'a str,
    /// The section of its configuration file, such as `ausf`.
    pub section: &'a str,
    /// The variable with the port of its metrics.
    pub metrics_port: &'a str,
    /// More lines of the `sbi` block.
    pub sbi: &'a str,
}

impl Program<'_> {
    fn prepare(&self, cmd: &mut Command, dir: &std::path::Path, served: &str, nrf: &str) {
        let file = dir.join("config.yaml");
        let text = format!(
            "{}:\n{served}  sbi:\n{}    client:\n      nrf:\n        - uri: http://{nrf}\n",
            self.section, self.sbi
        );
        std::fs::write(&file, text).expect("the configuration is written");
        cmd.arg("-c")
            .arg(&file)
            .env("NEXTGCORE_SBI_PROFILE", "dev")
            .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
            .env(self.metrics_port, "0")
            .env_remove("DB_URI")
            .env_remove("NEXTGCORE_SBI_ADVERTISE");
    }

    /// The profile that it registers, with `served` in its section.
    pub async fn registered_profile(&self, served: &str) -> Value {
        let registered: Arc<Mutex<Option<Value>>> = Arc::default();
        let seen = registered.clone();
        let (nrf, addr) = super::sbi_server_on_free_port(move |request: SbiRequest| {
            let seen = seen.clone();
            async move {
                let uri = &request.header.uri;
                if request.header.method != "PUT" || !uri.contains("/nnrf-nfm/v1/nf-instances/") {
                    return SbiResponse::with_status(404);
                }
                let body = request.http.content.as_deref().unwrap_or_default();
                let profile: Value = serde_json::from_str(body).unwrap_or(json!("no JSON"));
                *seen.lock().unwrap() = Some(profile);
                SbiResponse::with_status(201).with_body(body.to_string(), "application/json")
            }
        })
        .await;
        let (path, tag) = (self.path.to_string(), format!("{}-served", self.section));
        let nf = tokio::task::block_in_place(|| {
            NfSpawn::new(path, &tag)
                .ready_when_accepting([127, 0, 0, 1].into())
                .within(Duration::from_secs(40))
                .spawn(|cmd, port, dir| {
                    self.prepare(cmd, dir, served, &addr.to_string());
                    cmd.args(["--sbi-addr", "127.0.0.1", "--sbi-port", &port.to_string()]);
                })
        });
        let (budget, tick) = (Duration::from_secs(30), Duration::from_millis(20));
        let profile = super::poll_until(budget, tick, || async {
            registered.lock().unwrap().clone()
        })
        .await;
        drop(nf);
        let _ = nrf.stop().await;
        profile.expect("the NF registers its profile")
    }

    /// What it writes when it does not start, with `served` in its section.
    pub fn refusal(&self, served: &str) -> String {
        let name = format!("{}-served-{}", self.section, std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).expect("a folder for the test");
        let log = dir.join("stderr");
        let mut cmd = Command::new(self.path);
        self.prepare(&mut cmd, &dir, served, "127.0.0.1:1");
        let stderr = std::fs::File::create(&log).expect("a file for the log");
        cmd.stdout(Stdio::null()).stderr(stderr);
        let mut nf = cmd.spawn().expect("the program is there");
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            match nf.try_wait().expect("its status") {
                Some(status) => break Some(status),
                None if Instant::now() >= deadline => {
                    let _ = nf.kill();
                    let _ = nf.wait();
                    break None;
                }
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        let status = status.expect("it ends on a wrong setting");
        assert!(!status.success(), "with a failure status, not 0");
        text
    }
}
