//! #1848: the real `nextgcore-seppd` binary refuses to start under the
//! production SBI profile with a lab flag that weakens N32, or with a peer SEPP
//! whose PLMN IDs are not configured, or configured twice.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Run seppd with `flags` under `profile`; `Some(stderr)` if it exited within
/// the deadline, `None` if it was still running (it started).
fn run(flags: &[&str], profile: &str) -> Option<(bool, String)> {
    run_with(flags, profile, &[])
}

/// [`run`] with more environment.
fn run_with(flags: &[&str], profile: &str, env: &[(&str, &str)]) -> Option<(bool, String)> {
    let port = nextgcore_sbi::test_support::free_port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_nextgcore-seppd"))
        .args([
            "-c",
            "/nonexistent/sepp.yaml",
            "--sbi-addr",
            "127.0.0.1",
            "--sbi-port",
            &port.to_string(),
        ])
        .args(flags)
        .env("NEXTGCORE_SBI_PROFILE", profile)
        .env("SEPP_METRICS_PORT", "0")
        .envs(env.iter().copied())
        .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn seppd");
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("wait") {
            let out = child.wait_with_output().expect("output");
            return Some((
                status.success(),
                String::from_utf8_lossy(&out.stderr).into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

/// REVERT-VERIFIED: with `refuse_lab_flags_under_production` short-circuited,
/// seppd keeps running under production and this fails.
#[test]
fn production_seppd_refuses_to_start_with_a_lab_flag_1848() {
    for flag in ["--n32-allow-insecure-no-mtls", "--allow-insecure-no-tls"] {
        let (ok, stderr) = run(&[flag], "production")
            .unwrap_or_else(|| panic!("{flag}: seppd started under production"));
        assert!(!ok, "{flag}: a non-zero exit");
        assert!(
            stderr.contains("lab-only flags") && stderr.contains(flag),
            "{flag}: the refusal names the flag: {stderr}"
        );
    }
}

/// R26 on #1881: an `http` peer SEPP is a cleartext N32 too.
///
/// REVERT-VERIFIED: with the scheme check in `n32_peer_client_tls` removed,
/// seppd keeps running under production and this fails.
#[test]
fn production_seppd_refuses_to_start_with_a_cleartext_peer_1848() {
    let flags = [
        "--peer-sepp=sepp.peer.example=http://127.0.0.1:1",
        "--peer-plmn=sepp.peer.example=001:01",
    ];
    let (ok, stderr) =
        run(&flags, "production").unwrap_or_else(|| panic!("seppd started with an http peer"));
    assert!(!ok, "a non-zero exit");
    assert!(
        stderr.contains("is not https"),
        "the refusal names it: {stderr}"
    );
}

/// #3340, TS 33.310 §5.2.2.2: no N32 under production without a revocation check.
#[test]
fn production_seppd_refuses_to_start_without_revocation_lists_3340() {
    // Any file: what is in it is not read before the lists are looked for.
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let env = [
        ("NEXTGCORE_SBI_TLS_CERT", file),
        ("NEXTGCORE_SBI_TLS_KEY", file),
        ("NEXTGCORE_SBI_TLS_CA", file),
        ("NEXTGCORE_SBI_TLS_CLIENT_CERT", file),
        ("NEXTGCORE_SBI_TLS_CLIENT_KEY", file),
    ];
    for (flags, wanted) in [
        (&[][..], "Set --n32-crl to a file or a directory"),
        (&["--n32-crl=/nonexistent/crls"], "/nonexistent/crls"),
        (&["--n32-crl-host=http://crl.example"], "--n32-crl-host: "),
    ] {
        let (ok, stderr) = run_with(flags, "production", &env)
            .unwrap_or_else(|| panic!("{flags:?}: seppd started"));
        assert!(!ok, "{flags:?}: a non-zero exit");
        assert!(stderr.contains(wanted), "{flags:?}: {stderr}");
    }
}

/// TS 33.501 §5.9.3.2: every dialled peer needs its PLMN IDs, and one message
/// names all that have none.
#[test]
fn production_seppd_refuses_to_start_with_peers_without_plmns() {
    let flags = [
        "--peer-sepp=sepp.a.example=https://127.0.0.1:1",
        "--peer-sepp=sepp.b.example=https://127.0.0.1:1",
        "--peer-sepp=sepp.c.example=https://127.0.0.1:1",
        "--peer-plmn=sepp.b.example=001:01",
    ];
    let (ok, stderr) =
        run(&flags, "production").unwrap_or_else(|| panic!("seppd started with peers a and c"));
    assert!(!ok, "a non-zero exit");
    assert!(
        stderr.contains("sepp.a.example, sepp.c.example.") && stderr.contains("--peer-plmn"),
        "the refusal names both: {stderr}"
    );
}

/// TS 33.501 §13.1.2: a PLMN ID belongs to one peer SEPP, in every profile.
#[test]
fn seppd_refuses_to_start_with_one_plmn_for_two_peers() {
    let flags = [
        "--peer-plmn=sepp.a.example=001:01",
        "--peer-plmn=sepp.b.example=001:01",
    ];
    for profile in ["production", "dev"] {
        let (ok, stderr) =
            run(&flags, profile).unwrap_or_else(|| panic!("{profile}: seppd started"));
        assert!(!ok, "{profile}: a non-zero exit");
        assert!(
            stderr.contains("to both [sepp.a.example] and [sepp.b.example]"),
            "{profile}: the refusal names both: {stderr}"
        );
    }
}

/// A `--peer-security` that cannot take effect is a start-up error, in every
/// profile: the peer would be reached with another mechanism, or not at all.
#[test]
fn seppd_refuses_to_start_with_an_unusable_peer_security() {
    let peer = "--peer-plmn=sepp.a.example=001:01";
    let prins = "--peer-security=sepp.a.example=prins";
    for (flags, wanted) in [
        (
            &[peer, "--prins", "--peer-security=sepp.b.example=prins"][..],
            "[sepp.b.example]",
        ),
        (&[peer, prins], "needs --prins"),
        (
            &[peer, "--prins", prins, "--peer-security=SEPP.A.example=tls"],
            "twice for [sepp.a.example]",
        ),
        (
            &[peer, "--peer-security=sepp.a.example=PRINS"],
            "want fqdn=tls or fqdn=prins",
        ),
        (
            &[
                peer,
                "--prins",
                prins,
                "--peer-sepp=sepp.a.example=http://127.0.0.1:1",
            ],
            "needs TLS on N32",
        ),
        (
            &[
                peer,
                "--prins",
                prins,
                "--n32-addr=127.0.0.1",
                "--n32-port=1",
            ],
            "needs TLS on N32",
        ),
    ] {
        for profile in ["production", "dev"] {
            let (ok, stderr) =
                run(flags, profile).unwrap_or_else(|| panic!("{profile} {flags:?}: started"));
            assert!(!ok, "{profile} {flags:?}: a non-zero exit");
            assert!(stderr.contains(wanted), "{profile} {flags:?}: {stderr}");
        }
    }
}

/// A `--peer-encryption` that has no effect, or that is not understood, is a
/// start-up error in every profile.
#[test]
fn seppd_refuses_to_start_with_an_unusable_peer_encryption() {
    let peer = "--peer-plmn=sepp.a.example=001:01";
    let entry = "--peer-encryption=sepp.a.example=UEID,OTHER";
    for (flags, wanted) in [
        (
            &[peer, "--prins", "--peer-encryption=sepp.b.example=UEID"][..],
            "[sepp.b.example]",
        ),
        (&[peer, entry], "needs --prins"),
        (
            &[peer, "--prins", "--peer-security=sepp.a.example=tls", entry],
            "--peer-security sepp.a.example=tls",
        ),
        (
            &[
                peer,
                "--prins",
                entry,
                "--peer-encryption=SEPP.A.example=UEID",
            ],
            "twice for [sepp.a.example]",
        ),
        (
            &[
                peer,
                "--prins",
                "--peer-encryption=sepp.a.example=UEID,SUPI",
            ],
            "is no type",
        ),
        (
            &[peer, "--prins", "--peer-encryption=sepp.a.example="],
            "is no type",
        ),
        (
            &[
                peer,
                "--prins",
                "--peer-encryption=sepp.a.example=RECURSIVE_NON_LEAF",
            ],
            "is no type",
        ),
        (&[peer, "--prins", "--peer-encryption=UEID"], "want fqdn="),
    ] {
        for profile in ["production", "dev"] {
            let (ok, stderr) =
                run(flags, profile).unwrap_or_else(|| panic!("{profile} {flags:?}: started"));
            assert!(!ok, "{profile} {flags:?}: a non-zero exit");
            assert!(stderr.contains(wanted), "{profile} {flags:?}: {stderr}");
        }
    }
}

/// A CA for a peer that is not configured, or that cannot be read, is not
/// skipped: that peer would be verified against the common CA.
#[test]
fn seppd_refuses_to_start_with_an_unusable_peer_ca() {
    for (ca, wanted) in [
        (
            "--peer-ca=sepp.b.example=/nonexistent/b.crt",
            "[sepp.b.example]",
        ),
        (
            "--peer-ca=sepp.a.example=/nonexistent/a.crt",
            "/nonexistent/a.crt",
        ),
    ] {
        for profile in ["production", "dev"] {
            let flags = ["--peer-plmn=sepp.a.example=001:01", ca];
            let (ok, stderr) =
                run(&flags, profile).unwrap_or_else(|| panic!("{profile} {ca}: seppd started"));
            assert!(!ok, "{profile} {ca}: a non-zero exit");
            assert!(stderr.contains(wanted), "{profile} {ca}: {stderr}");
        }
    }
}

#[test]
fn seppd_refuses_to_start_with_an_unusable_peer_sepp() {
    for (flags, wanted) in [
        (&["--peer-sepp=sepp.a.example"][..], "expected fqdn=apiroot"),
        (
            &["--peer-sepp=sepp.a.example=ftp://127.0.0.1"],
            "--peer-sepp of sepp.a.example",
        ),
        (
            &[
                "--peer-sepp=sepp.a.example=http://127.0.0.1:1",
                "--peer-sepp=SEPP.A.example=http://127.0.0.1:2",
            ],
            "two --peer-sepp",
        ),
        (
            &[
                "--max-node=1",
                "--peer-sepp=sepp.a.example=http://127.0.0.1:1",
                "--peer-sepp=sepp.b.example=http://127.0.0.1:1",
            ],
            "no room for the peer SEPP [sepp.b.example]",
        ),
    ] {
        let (ok, stderr) = run(flags, "dev").unwrap_or_else(|| panic!("{flags:?}: started"));
        assert!(!ok, "{flags:?}: a non-zero exit");
        assert!(stderr.contains(wanted), "{flags:?}: {stderr}");
    }
}

/// A rate limit that is not understood is a start-up error, and not "no limit".
#[test]
fn seppd_refuses_to_start_with_an_unusable_rate_limit() {
    for (flag, wanted) in [
        ("--n32f-rate-limit=1000", "want <per peer>:<total>"),
        ("--n32f-rate-limit=10:5", "above that of all peers"),
        ("--n32c-rate-limit=-1:5", "want <per peer>:<total>"),
    ] {
        let (ok, stderr) = run(&[flag], "dev").unwrap_or_else(|| panic!("{flag}: started"));
        assert!(!ok, "{flag}: a non-zero exit");
        assert!(stderr.contains(wanted), "{flag}: {stderr}");
    }
}

/// An `--scp` that no request could go to is a start-up error.
#[test]
fn seppd_refuses_to_start_with_an_unusable_scp() {
    for (flags, profile, wanted) in [
        (&["--scp=scp.home.example"][..], "dev", "is no apiRoot"),
        (&["--scp=ftp://scp.home.example"], "dev", "is no apiRoot"),
        (&["--telescopic-fqdn"], "dev", "--sender"),
    ] {
        let (ok, stderr) = run(flags, profile).unwrap_or_else(|| panic!("{flags:?}: started"));
        assert!(!ok, "{flags:?}: a non-zero exit");
        assert!(stderr.contains(wanted), "{flags:?}: {stderr}");
    }
}
