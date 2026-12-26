//! A throwaway `mongo:6.0` container on a loopback port.

use std::process::{Command, Stdio};

pub(super) struct Mongo {
    pub(super) uri: String,
    container: Option<String>,
}

impl Mongo {
    /// One that runs already.
    pub(super) fn at(uri: String) -> Self {
        Self {
            uri,
            container: None,
        }
    }

    /// `None` when docker is not there and not required.
    pub(super) fn start() -> Option<Self> {
        let quiet = |c: &mut Command| c.stdout(Stdio::null()).stderr(Stdio::null()).status();
        if !quiet(Command::new("docker").arg("info")).is_ok_and(|s| s.success()) {
            assert!(
                std::env::var_os("NEXTGCORE_DOCKER_REQUIRED").is_none(),
                "docker is required and not available"
            );
            eprintln!("skipped: docker is not available");
            return None;
        }
        let run = ["run", "-d", "--rm", "-p", "127.0.0.1::27017", "mongo:6.0"];
        let id = docker(&run);
        let mapping = docker(&["port", &id, "27017/tcp"]);
        let port = mapping.rsplit(':').next().unwrap_or_default().to_string();
        Some(Self {
            uri: format!("mongodb://127.0.0.1:{port}/nextgcore"),
            container: Some(id),
        })
    }
}

fn docker(args: &[&str]) -> String {
    let out = Command::new("docker").args(args).output().expect("docker");
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "docker {args:?}: {error}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

impl Drop for Mongo {
    fn drop(&mut self) {
        if let Some(id) = &self.container {
            let _ = Command::new("docker").args(["rm", "-f", "-v", id]).output();
        }
    }
}
