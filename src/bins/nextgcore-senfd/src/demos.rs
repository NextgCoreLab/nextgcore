//! The demos this senfd build can run, and the `/metrics` body.
//!
//! senfd is a platform NF (#2438), so `/metrics` is served in every build, with
//! the families every NF shares. A demo adds the shared `nextg_demo_enabled`
//! family, and later its own, only while it is active. A default build registers
//! no demo, so it rejects every `demo.<key>` block (nextgsim#458).

use nextgcore_demo::{ActiveDemos, DemoRegistry, DemoSpec};

/// The demos this build registered, in registration order.
fn specs() -> &'static [DemoSpec] {
    &[
        #[cfg(feature = "demo-d442a-senf-tracking")]
        crate::sensing_demo::DEMO_SPEC,
        #[cfg(feature = "demo-d442s-sense-to-connect")]
        crate::sense_to_connect::DEMO_SPEC,
    ]
}

/// The registry the `demo:` block is checked against at start-up.
pub fn registry() -> DemoRegistry {
    DemoRegistry::new(specs())
}

/// The `/metrics` body: the common NF families, then the demo families for the
/// installed demo state (none before it is installed or with every demo off).
pub fn render_metrics() -> String {
    let mut out = nextgcore_metrics::nf::render_common(&nextgcore_metrics::nf::NfIdentity {
        nf: "senf",
        version: env!("CARGO_PKG_VERSION"),
        nrf_client: true,
    });
    if let Some(active) = nextgcore_demo::installed() {
        render_demo_families(active, &mut out);
    }
    out
}

/// Append the demo families of `active`: the shared `nextg_demo_enabled` family
/// once, and nothing at all when no demo is active.
pub fn render_demo_families(active: &ActiveDemos, out: &mut String) {
    active.render_metrics(out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextgcore_demo::DemoConfig;

    fn validate(yaml: &str) -> Result<ActiveDemos, nextgcore_demo::DemoConfigError> {
        let root: serde_yaml::Value = serde_yaml::from_str(yaml).expect("yaml");
        DemoConfig::from_root(&root).and_then(|c| c.validate(&registry()))
    }

    fn demo_families(active: &ActiveDemos) -> String {
        let mut out = String::new();
        render_demo_families(active, &mut out);
        out
    }

    /// The plan's "off x3" (redefined by #2438 for a platform NF): no block, the
    /// kill switch off, and the demo's own switch off each leave senfd with no
    /// demo behaviour: no banner and no demo metric. (No SEN2 capture either:
    /// `main` opens it only for the active demo, `tests/demo_toggle.rs`; the
    /// assistance route is still to come.)
    #[test]
    fn off_three_ways_means_no_banner_and_no_demo_metric() {
        let offs: &[&str] = &[
            "{}",
            "demo: {enabled: false}",
            #[cfg(feature = "demo-d442a-senf-tracking")]
            "demo: {enabled: false, d442a-senf-tracking: {enabled: true, mode: honest}}",
            #[cfg(feature = "demo-d442a-senf-tracking")]
            "demo: {enabled: true, d442a-senf-tracking: {enabled: false, mode: honest}}",
        ];
        for yaml in offs.iter().copied() {
            let active = validate(yaml).unwrap_or_else(|e| panic!("{yaml}: {e}"));
            assert!(active.is_empty(), "{yaml}");
            assert_eq!(active.banner(), None, "{yaml}");
            assert_eq!(demo_families(&active), "", "{yaml}");
        }
    }

    /// The common families are there whatever the demo state: senfd is an NF
    /// first, a demo host second.
    #[test]
    fn the_metrics_body_carries_the_common_nf_families() {
        let body = render_metrics();
        assert!(body.contains("nf=\"senf\""), "{body}");
    }

    #[cfg(not(feature = "demo-d442a-senf-tracking"))]
    #[test]
    fn a_default_build_registers_no_demo_and_rejects_its_block() {
        assert_eq!(registry(), DemoRegistry::default());
        assert!(validate(
            "demo: {enabled: true, d442a-senf-tracking: {enabled: true, mode: honest}}"
        )
        .is_err());
    }

    #[cfg(feature = "demo-d442a-senf-tracking")]
    #[test]
    fn the_d442a_build_registers_it_with_the_plan_modes() {
        assert_eq!(registry().keys()[0], crate::sensing_demo::DEMO_KEY);
        #[cfg(not(feature = "demo-d442s-sense-to-connect"))]
        assert_eq!(registry().keys().len(), 1);
        // The plan's list (§5 "Toggle"), written out, so a mode dropped from or
        // added to `MODES` fails here.
        let plan = [
            "honest",
            "per-sene",
            "static-selection",
            "hold",
            "one-of-one",
        ];
        assert_eq!(crate::sensing_demo::MODES, plan);
        for mode in plan {
            let active = validate(&format!(
                "demo: {{enabled: true, d442a-senf-tracking: {{enabled: true, mode: {mode}}}}}"
            ))
            .unwrap_or_else(|e| panic!("{mode}: {e}"));
            assert_eq!(
                active.banner().as_deref(),
                Some(format!("DEMO MODE ACTIVE: d442a-senf-tracking={mode}").as_str())
            );
            assert_eq!(
                demo_families(&active),
                format!(
                    "# HELP nextg_demo_enabled 1 for each demo active in this process \
                     (nextgsim#458)\n# TYPE nextg_demo_enabled gauge\n\
                     nextg_demo_enabled{{demo=\"d442a-senf-tracking\",mode=\"{mode}\"}} 1\n"
                )
            );
        }
    }

    /// `mode: bogus` fails start-up with UnknownMode (plan §9).
    #[cfg(feature = "demo-d442a-senf-tracking")]
    #[test]
    fn an_unknown_mode_is_refused() {
        let err =
            validate("demo: {enabled: true, d442a-senf-tracking: {enabled: true, mode: bogus}}")
                .expect_err("bogus mode");
        assert!(
            matches!(err, nextgcore_demo::DemoConfigError::UnknownMode { .. }),
            "{err:?}"
        );
    }

    /// The plan's d442s toggle (§5): two modes, both announced with d442a's,
    /// and refused without d442a active or with an unknown mode.
    #[cfg(feature = "demo-d442s-sense-to-connect")]
    #[test]
    fn the_d442s_build_registers_it_with_its_modes_and_needs_d442a() {
        use crate::sense_to_connect::{DEMO_KEY, MODES};
        assert_eq!(
            registry().keys(),
            vec![crate::sensing_demo::DEMO_KEY, DEMO_KEY]
        );
        assert_eq!(MODES, ["hints", "no-hints"]);
        for mode in MODES {
            let active = validate(&format!(
                "demo: {{enabled: true, d442a-senf-tracking: {{enabled: true, mode: honest}}, \
                 d442s-sense-to-connect: {{enabled: true, mode: {mode}}}}}"
            ))
            .unwrap_or_else(|e| panic!("{mode}: {e}"));
            assert_eq!(active.mode(DEMO_KEY), Some(*mode));
            let banner = active.banner().expect("banner");
            assert!(
                banner.contains(&format!("d442s-sense-to-connect={mode}")),
                "{banner}"
            );
            assert!(
                demo_families(&active).contains(&format!(
                    "nextg_demo_enabled{{demo=\"d442s-sense-to-connect\",mode=\"{mode}\"}} 1"
                )),
                "{mode}"
            );
        }
        for missing in [
            "demo: {enabled: true, d442s-sense-to-connect: {enabled: true, mode: hints}}",
            "demo: {enabled: true, d442a-senf-tracking: {enabled: false, mode: honest}, \
             d442s-sense-to-connect: {enabled: true, mode: hints}}",
        ] {
            let err = validate(missing).expect_err(missing);
            assert!(
                matches!(
                    err,
                    nextgcore_demo::DemoConfigError::MissingDependency { .. }
                ),
                "{missing}: {err:?}"
            );
        }
        let err = validate(
            "demo: {enabled: true, d442a-senf-tracking: {enabled: true, mode: honest}, \
             d442s-sense-to-connect: {enabled: true, mode: bogus}}",
        )
        .expect_err("bogus");
        assert!(
            matches!(err, nextgcore_demo::DemoConfigError::UnknownMode { .. }),
            "{err:?}"
        );
        // Off by its own switch: d442a alone is active.
        let active = validate(
            "demo: {enabled: true, d442a-senf-tracking: {enabled: true, mode: honest}, \
             d442s-sense-to-connect: {enabled: false, mode: hints}}",
        )
        .expect("off");
        assert_eq!(active.mode(DEMO_KEY), None);
    }
}
