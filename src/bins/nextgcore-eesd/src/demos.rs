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
        #[cfg(feature = "demo-d443f-compute-upf")]
        crate::compute_upf::DEMO_SPEC,
        #[cfg(feature = "demo-d443b-eas-lifecycle")]
        crate::instantiation::DEMO_SPEC,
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
    #[cfg(feature = "demo-d443f-compute-upf")]
    if active.is_active(crate::compute_upf::DEMO_KEY) {
        out.push_str(&crate::compute_upf::render_metrics());
    }
    #[cfg(feature = "demo-d443b-eas-lifecycle")]
    if active.is_active(crate::instantiation::DEMO_KEY) {
        out.push_str(&crate::instantiation::render_metrics());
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

    #[cfg(not(any(
        feature = "demo-d443a-edge-budget",
        feature = "demo-d443b-eas-lifecycle"
    )))]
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
        // nextgsim#476: d443f builds on d443a, so its build registers both;
        // nextgsim#472's d443b, when built too, comes last.
        #[allow(unused_mut)]
        let mut want = vec![crate::edge_budget::DEMO_KEY];
        #[cfg(feature = "demo-d443f-compute-upf")]
        want.push(crate::compute_upf::DEMO_KEY);
        #[cfg(feature = "demo-d443b-eas-lifecycle")]
        want.push(crate::instantiation::DEMO_KEY);
        assert_eq!(registry().keys(), want);
    }

    /// nextgsim#472: d443b needs no other demo, and its families (the request
    /// family, then the subscription family) follow the shared one; a block
    /// naming lifecycle-sub passes the registry and starts (P2b).
    #[cfg(feature = "demo-d443b-eas-lifecycle")]
    #[test]
    fn an_active_d443b_gets_the_shared_family_then_its_own() {
        let _l = crate::instantiation::lock_for_test();
        assert!(registry().keys().contains(&crate::instantiation::DEMO_KEY));
        let on =
            active("demo: {enabled: true, d443b-eas-lifecycle: {enabled: true, mode: lifecycle}}");
        let body = render_with(&on);
        assert!(
            body.contains("nextg_demo_enabled{demo=\"d443b-eas-lifecycle\",mode=\"lifecycle\"} 1")
        );
        let shared = body.find("# TYPE nextg_demo_enabled").expect("shared");
        let own = body
            .find("# TYPE eees_d443b_instantiation_total")
            .expect("d443b's family");
        assert!(shared < own, "{body}");
        assert!(body.contains("eees_d443b_pending 0\n"), "{body}");
        let subs = body
            .find("# TYPE eees_d443b_subscription_total")
            .expect("the subscription family");
        assert!(own < subs, "{body}");
        assert!(
            body.contains("eees_d443b_pending_subscriptions 0\n"),
            "{body}"
        );
        let sub = active(
            "demo: {enabled: true, d443b-eas-lifecycle: {enabled: true, mode: lifecycle-sub}}",
        );
        assert_eq!(
            sub.mode(crate::instantiation::DEMO_KEY),
            Some("lifecycle-sub")
        );
        assert_eq!(
            crate::instantiation::Mode::parse("lifecycle-sub"),
            Ok(crate::instantiation::Mode::LifecycleSub)
        );
    }

    /// nextgsim#476: with d443a and d443f on, the shared family names both, then
    /// each demo's families follow, d443a's first.
    #[cfg(feature = "demo-d443f-compute-upf")]
    #[test]
    fn active_d443a_and_d443f_get_one_shared_family_then_each_their_own() {
        let _l = crate::edge_budget::lock_for_test();
        let on = active(
            "demo: {enabled: true, d443a-edge-budget: {enabled: true, mode: static}, \
             d443f-compute-upf: {enabled: true, mode: colocated-eas}}",
        );
        let body = render_with(&on);
        assert_eq!(body.matches("# TYPE nextg_demo_enabled").count(), 1);
        assert!(body
            .contains("nextg_demo_enabled{demo=\"d443f-compute-upf\",mode=\"colocated-eas\"} 1"));
        let a = body
            .find("# TYPE eees_d443a_qos_mon_subscribed")
            .expect("d443a's families");
        let f = body
            .find("# TYPE eees_d443f_edn_total")
            .expect("d443f's family");
        assert!(a < f, "{body}");
        // d443a alone: no d443f family.
        let a_only =
            active("demo: {enabled: true, d443a-edge-budget: {enabled: true, mode: static}}");
        assert!(!render_with(&a_only).contains("eees_d443f_edn_total"));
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
