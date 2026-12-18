//! #2322: the `demo:` block of upfd's `--config` file (nextgsim#458).
//!
//! upfd takes its settings from the command line; the config file is read only
//! for its log level (`nf_log_level`), for the shared `demo:` block and, with
//! the `demo-d443f-compute-upf` feature, for `upf.d443f` (nextgsim#476). A
//! default build registers no demo, so any `demo.<key>` block fails start-up
//! with the named [`nextgcore_demo::DemoConfigError`], as in every other NF with
//! demo support: a demo block is never ignored without a word.
//!
//! A file that is not YAML keeps the behaviour upfd always had (one DEBUG line,
//! start-up continues), unless it has a top-level `demo:` key: that block cannot
//! be checked, so start-up fails rather than ignore it.

use serde_yaml::Value;

/// The demos this build can run: `d443f-compute-upf` under its feature
/// (nextgsim#476), none otherwise.
pub(crate) fn demo_registry() -> nextgcore_demo::DemoRegistry {
    #[cfg(feature = "demo-d443f-compute-upf")]
    return nextgcore_demo::DemoRegistry::new(&[nextgcore_upfd::demo_d443f::DEMO_SPEC]);
    #[cfg(not(feature = "demo-d443f-compute-upf"))]
    nextgcore_demo::DemoRegistry::new(&[])
}

/// The YAML root of the config file at `path`, for its `demo:` block.
///
/// - Missing: an empty root (DEBUG line), as before.
/// - Unreadable (permissions, a directory): an empty root with a WARN line, as
///   before; upfd never needed the file to start.
/// - Not YAML: an empty root with a DEBUG line, or an error when the text has a
///   top-level `demo:` key.
pub(crate) fn config_root(path: &str) -> Result<Value, String> {
    match std::fs::read(path) {
        Ok(bytes) => {
            log::info!("Loading configuration from {path}");
            root_of(path, &bytes)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            log::debug!("Configuration file not found: {path}");
            Ok(Value::Null)
        }
        Err(e) => {
            log::warn!("Failed to read configuration file {path}: {e}");
            Ok(Value::Null)
        }
    }
}

/// [`config_root`] on the file's bytes.
fn root_of(path: &str, bytes: &[u8]) -> Result<Value, String> {
    match serde_yaml::from_slice::<Value>(bytes) {
        Ok(root) => {
            log::debug!("Configuration file loaded ({} bytes)", bytes.len());
            Ok(root)
        }
        Err(e) if has_top_level_demo_key(&String::from_utf8_lossy(bytes)) => Err(format!(
            "{path} is not valid YAML ({e}) and has a top-level demo: block, which cannot be \
             checked"
        )),
        Err(e) => {
            log::debug!("Configuration file {path} is not valid YAML ({e}); ignored");
            Ok(Value::Null)
        }
    }
}

/// Whether a line of `text` opens a top-level `demo` mapping key: `demo:`
/// (plain, single- or double-quoted) at column 0, followed by nothing, a space,
/// a tab or a comment. `demo:x` is a scalar, not the key, and an indented
/// `demo:` belongs to another block.
fn has_top_level_demo_key(text: &str) -> bool {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    text.lines().any(|line| {
        ["demo:", "\"demo\":", "'demo':"].iter().any(|key| {
            line.strip_prefix(key)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t', '\r', '#']))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What start-up checks: the root's `demo:` block against this build's
    /// registry. (`init_from_root` installs a write-once global, so the tests
    /// stop one step before it.)
    fn check(root: &Value) -> Result<nextgcore_demo::ActiveDemos, nextgcore_demo::DemoConfigError> {
        nextgcore_demo::DemoConfig::from_root(root)?.validate(&demo_registry())
    }

    fn root(text: &str) -> Result<Value, String> {
        root_of("upf.yaml", text.as_bytes())
    }

    fn repo_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
    }

    fn assert_starts(rel: &str, text: &str) {
        let r = root(text).unwrap_or_else(|e| panic!("{rel}: {e}"));
        assert!(r.is_mapping(), "{rel}: not a YAML mapping");
        let active = check(&r).unwrap_or_else(|e| panic!("{rel}: {e}"));
        assert!(active.is_empty(), "{rel}: a demo is active");
    }

    /// Every shipped launch config of upfd starts unchanged: the compose 5G
    /// config (the 6G profile renders the same ConfigMap and does not touch
    /// upf.yaml), the EPC PGW-U config (compose and the EKS epc profile mount
    /// the same file), the Kind ConfigMap and the Helm chart's render.
    #[test]
    fn the_shipped_configs_start_unchanged_2322() {
        let root_dir = repo_root();
        for rel in [
            "docker/rust/configs/5gc/upf.yaml",
            "docker/rust/configs/epc/pgwu.yaml",
        ] {
            let text = std::fs::read_to_string(root_dir.join(rel)).unwrap();
            assert_starts(rel, &text);
        }
        let cm: Value = serde_yaml::from_str(
            &std::fs::read_to_string(root_dir.join("k8s/manifests/configmap.yaml")).unwrap(),
        )
        .unwrap();
        let text = cm["data"]["upf.yaml"]
            .as_str()
            .expect("the ConfigMap's upf.yaml");
        assert_starts("k8s upf.yaml", text);
        // CI installs helm and sets NEXTGCORE_HELM_REQUIRED, so this is never
        // skipped there.
        if let Some(text) = nextgcore_core::helm_render::helm_rendered_config(&root_dir, "upf.yaml")
        {
            assert_starts("Helm upf.yaml", &text);
        }
    }

    #[test]
    fn an_unknown_demo_key_fails_startup_2322() {
        let r = root("upf:\n  pfcp: {}\ndemo:\n  enabled: true\n  d441a-congestion-loop:\n    enabled: true\n    mode: a\n").unwrap();
        assert!(matches!(
            check(&r),
            Err(nextgcore_demo::DemoConfigError::UnknownKey { .. })
        ));
        // Behind the kill switch too: a typo cannot hide behind enabled: false.
        let r = root("demo:\n  enabled: false\n  some-demo:\n    enabled: false\n").unwrap();
        assert!(matches!(
            check(&r),
            Err(nextgcore_demo::DemoConfigError::UnknownKey { .. })
        ));
    }

    #[test]
    fn an_empty_or_absent_demo_block_starts_2322() {
        for text in [
            "upf: {}\n",
            "demo:\n",
            "demo: {}\n",
            "demo:\n  enabled: false\n",
            "",
        ] {
            let r = root(text).unwrap();
            assert!(check(&r).unwrap().is_empty(), "{text:?}");
        }
    }

    #[test]
    fn a_malformed_file_without_a_demo_key_stays_quiet_2322() {
        for text in [
            "upf: [unclosed\n",
            "upf: {a\n",
            "upf:\n  demo: [\n",
            "demo:x: [\n",
            "# demo: {\nupf: [\n",
        ] {
            assert_eq!(root(text), Ok(Value::Null), "{text:?}");
        }
        // Not UTF-8 either.
        assert_eq!(root_of("upf.yaml", b"upf: \xff\xfe ["), Ok(Value::Null));
    }

    #[test]
    fn a_malformed_file_with_a_demo_key_fails_startup_2322() {
        for text in [
            "upf: [unclosed\ndemo:\n  enabled: true\n",
            "demo: {enabled: true\n",
            "\u{feff}demo:\n  x: [\n",
            "\"demo\": [\n",
            "'demo':\t[\n",
            "demo: # the block\n  a: [\n",
            "upf: [\r\ndemo:\r\n",
        ] {
            let e = root(text).expect_err(text);
            assert!(e.contains("demo:"), "{e}");
        }
        assert!(root_of("upf.yaml", b"\xff [\ndemo:\n").is_err());
    }

    /// nextgsim#476: a build with the d443f demo knows its key and modes; an
    /// unknown mode fails start-up with `UnknownMode`.
    #[cfg(feature = "demo-d443f-compute-upf")]
    #[test]
    fn the_d443f_demo_block_476() {
        for mode in ["colocated-eas", "sessions"] {
            let r = root(&format!(
                "demo:\n  enabled: true\n  d443f-compute-upf:\n    enabled: true\n    mode: {mode}\n"
            ))
            .unwrap();
            assert_eq!(
                check(&r).unwrap().mode("d443f-compute-upf"),
                Some(mode),
                "{mode}"
            );
        }
        let r = root(
            "demo:\n  enabled: true\n  d443f-compute-upf:\n    enabled: true\n    mode: bogus\n",
        )
        .unwrap();
        assert!(matches!(
            check(&r),
            Err(nextgcore_demo::DemoConfigError::UnknownMode { ref demo, ref mode, .. })
                if demo == "d443f-compute-upf" && mode == "bogus"
        ));
    }

    /// A default build does not know the d443f key.
    #[cfg(not(feature = "demo-d443f-compute-upf"))]
    #[test]
    fn a_default_build_refuses_the_d443f_block_476() {
        let r = root(
            "demo:\n  enabled: true\n  d443f-compute-upf:\n    enabled: true\n    mode: sessions\n",
        )
        .unwrap();
        assert!(matches!(
            check(&r),
            Err(nextgcore_demo::DemoConfigError::UnknownKey { .. })
        ));
    }

    #[test]
    fn missing_or_unreadable_file_starts_2322() {
        assert_eq!(config_root("/nonexistent/upf-2322.yaml"), Ok(Value::Null));
        // A directory cannot be read as a file: WARN, as before, and start.
        assert_eq!(config_root(env!("CARGO_MANIFEST_DIR")), Ok(Value::Null));
    }
}
