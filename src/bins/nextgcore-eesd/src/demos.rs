//! The demos this eesd build can run, and the `/metrics` endpoint they share
//! (X3 of the nextgsim#472 and nextgsim#476 demo plans).
//!
//! eesd hosts more than one demo: d443a-edge-budget today, and the demos built
//! on it later. Each registers its [`DemoSpec`] here under its own cargo
//! feature, and adds its metric families to [`render_with`] when it is active.
//! `/metrics` is served when any demo is active, whichever it is; with every demo
//! off there is no listener. A default build registers nothing, so it rejects
//! every `demo.<key>` block and never serves `/metrics`.

use nextgcore_demo::{ActiveDemos, DemoRegistry, DemoSpec};

/// The demos this build registered, in registration order.
fn specs() -> &'static [DemoSpec] {
    &[
        #[cfg(feature = "demo-d443a-edge-budget")]
        crate::edge_budget::DEMO_SPEC,
    ]
}

/// The registry the `demo:` block is checked against at start-up.
pub fn registry() -> DemoRegistry {
    DemoRegistry::new(specs())
}

/// Whether eesd serves `/metrics`: when any demo is active. `None` is the state
/// before the `demo:` block is installed.
pub fn serves_metrics(active: Option<&ActiveDemos>) -> bool {
    active.is_some_and(|a| !a.is_empty())
}

/// The `/metrics` body for the installed demo state.
pub fn render_metrics() -> String {
    nextgcore_demo::installed().map_or_else(String::new, render_with)
}

/// The `/metrics` body for `active`: the shared `nextg_demo_enabled` family once,
/// then the families of each active demo.
pub fn render_with(active: &ActiveDemos) -> String {
    let mut out = String::new();
    active.render_metrics(&mut out);
    #[cfg(feature = "demo-d443a-edge-budget")]
    if active.is_active(crate::edge_budget::DEMO_KEY) {
        out.push_str(&crate::edge_budget::render_metrics());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextgcore_demo::DemoConfig;

    fn active(yaml: &str) -> ActiveDemos {
        let root: serde_yaml::Value = serde_yaml::from_str(yaml).expect("yaml");
        DemoConfig::from_root(&root)
            .and_then(|c| c.validate(&registry()))
            .expect("a valid demo block")
    }

    #[test]
    fn with_every_demo_off_there_is_no_metrics_endpoint_and_no_body() {
        assert!(!serves_metrics(None));
        let off = active("demo: {enabled: false}");
        assert!(!serves_metrics(Some(&off)));
        assert_eq!(render_with(&off), "");
    }

    #[cfg(not(feature = "demo-d443a-edge-budget"))]
    #[test]
    fn a_default_build_registers_no_demo() {
        assert_eq!(registry(), DemoRegistry::default());
        let root: serde_yaml::Value = serde_yaml::from_str(
            "demo: {enabled: true, d443a-edge-budget: {enabled: true, mode: static}}",
        )
        .expect("yaml");
        assert!(DemoConfig::from_root(&root)
            .and_then(|c| c.validate(&registry()))
            .is_err());
    }

    #[cfg(feature = "demo-d443a-edge-budget")]
    #[test]
    fn the_d443a_build_registers_it() {
        assert_eq!(registry().keys(), vec![crate::edge_budget::DEMO_KEY]);
    }

    /// The body is the shared family followed by the demo's own, which is what
    /// eesd served before X3 (`edge_budget::render_metrics` wrote both).
    #[cfg(feature = "demo-d443a-edge-budget")]
    #[test]
    fn an_active_d443a_gets_the_shared_family_then_its_own() {
        let _l = crate::edge_budget::lock_for_test();
        crate::edge_budget::clear_for_test();
        let on = active("demo: {enabled: true, d443a-edge-budget: {enabled: true, mode: static}}");
        assert!(serves_metrics(Some(&on)));
        let body = render_with(&on);
        let shared = "# HELP nextg_demo_enabled 1 for each demo active in this process \
                      (nextgsim#458)\n# TYPE nextg_demo_enabled gauge\n\
                      nextg_demo_enabled{demo=\"d443a-edge-budget\",mode=\"static\"} 1\n";
        assert_eq!(
            body,
            format!("{shared}{}", crate::edge_budget::render_metrics())
        );
        assert_eq!(body.matches("# TYPE nextg_demo_enabled").count(), 1);
    }
}
