//! #3995: the Helm chart names the values of the 0.1.0 chart that it does not read.
//! Skipped without helm, unless `NEXTGCORE_HELM_REQUIRED` is set (CI sets it).

use nextgcore_core::helm_render::{render_chart, try_render_chart_with};
use std::path::Path;

#[test]
fn a_value_that_only_the_0_1_0_chart_read_is_refused_3995() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let refusal = |sets: &[&str]| {
        let args: Vec<&str> = sets.iter().flat_map(|v| ["--set-string", *v]).collect();
        try_render_chart_with(&root, &args)
            .map(|r| r.expect_err("the chart renders without a word"))
    };
    let old = [
        ("amf.config.plmn.mcc=001", "(now global.plmn)"),
        ("amf.config.guami.amfId=cafe00", "(now amf.config.amfId)"),
        (
            "smf.config.subnet=10.60.0.0/16",
            "(now global.session[].subnet)",
        ),
        ("smf.config.dnn=ims", "subscriber.dnn"),
        (
            "upf.config.tunIp=10.60.0.1",
            "(now global.session[].gateway)",
        ),
        ("upf.config.tunPrefix=16", "(now global.session[].subnet)"),
    ];
    for (set, new) in old {
        let Some(error) = refusal(&[set]) else { return };
        assert!(error.contains(new), "{set}: {error}");
    }
    // All of them at once, so that one run is enough to correct a file.
    let error = refusal(&old.map(|(set, _)| set)).expect("helm is there");
    for (set, _) in old {
        let key = set.split('=').next().unwrap();
        let key = key.trim_end_matches(".mcc").trim_end_matches(".amfId");
        assert!(error.contains(key), "{key}: {error}");
    }
    assert!(render_chart(&root).is_some());

    // The database of 0.1.0 was a subchart: this chart must not start an empty one instead.
    let error = refusal(&["mongodb.auth.enabled=true"]).expect("helm is there");
    assert!(error.contains("mongodb.enabled=false"), "{error}");
    let args = ["--set", "mongodb.enabled=false"];
    let error = try_render_chart_with(&root, &args).expect("helm is there");
    let error = error.expect_err("no database is named");
    assert!(error.contains("mongodb.uriSecret.name"), "{error}");
}
