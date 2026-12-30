//! #3965: the image and the resources of the init containers, the resources of the NFs
//! and of the seed Job, and the fsGroup of the pods come from the values.
//! Skipped without helm, unless `NEXTGCORE_HELM_REQUIRED` is set (CI sets it).

use nextgcore_core::helm_render::render_chart_with;
use serde::Deserialize;
use serde_yaml::Value;
use std::path::Path;

const NFS: [&str; 10] = [
    "nrf", "amf", "smf", "upf", "ausf", "udm", "udr", "pcf", "nssf", "bsf",
];

/// The pod spec of each NF, in the order of `NFS`, and that of the seed Job.
fn pods(sets: &[&str]) -> Option<(Vec<Value>, Value)> {
    let mut args = vec!["--namespace", "default"];
    args.extend(sets.iter().flat_map(|v| ["--set", v]));
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let text = render_chart_with(&root, &args)?;
    let docs: Vec<Value> = serde_yaml::Deserializer::from_str(&text)
        .map(|d| Value::deserialize(d).unwrap())
        .collect();
    let pod = |kind: &str, name: String| {
        docs.iter()
            .find(|d| d["kind"] == kind && d["metadata"]["name"] == name.as_str())
            .unwrap_or_else(|| panic!("no {kind} {name}"))["spec"]["template"]["spec"]
            .clone()
    };
    let nfs = NFS.map(|nf| pod("Deployment", format!("t-{nf}")));
    Some((nfs.to_vec(), pod("Job", "t-mongodb-init".to_string())))
}

fn init_containers(pod: &Value) -> impl Iterator<Item = &Value> {
    pod["initContainers"].as_sequence().into_iter().flatten()
}

#[test]
fn image_resources_and_group_are_those_of_the_values() {
    let Some((nfs, job)) = pods(&[
        "amf.ueContextStore.enabled=true",
        "global.initContainers.image=registry.example/tools/busybox:9",
        "global.initContainers.resources.limits.cpu=100m",
        "global.resources.limits.cpu=200m",
        "udr.resources.limits.cpu=300m",
        "mongodb.init.resources.limits.cpu=400m",
        "global.fsGroup=",
    ]) else {
        return;
    };
    let mut seen = 0;
    for (nf, pod) in NFS.iter().zip(&nfs) {
        for init in init_containers(pod) {
            seen += 1;
            assert_eq!(init["image"], "registry.example/tools/busybox:9", "{nf}");
            assert_eq!(init["resources"]["limits"]["cpu"], "100m", "{nf}");
        }
        let want = if *nf == "udr" { "300m" } else { "200m" };
        let limits = &pod["containers"][0]["resources"]["limits"];
        assert_eq!(limits["cpu"], want, "{nf}");
        assert!(pod["securityContext"].is_null(), "{nf} has a fixed group");
    }
    // Seven copy their configuration, eight wait for the NRF, five for MongoDB.
    assert_eq!(seen, 20);
    let limits = &job["containers"][0]["resources"]["limits"];
    assert_eq!(limits["cpu"], "400m");
}

#[test]
fn the_defaults_are_busybox_no_resources_and_group_999() {
    let Some((nfs, job)) = pods(&[]) else {
        return;
    };
    for (nf, pod) in NFS.iter().zip(&nfs) {
        for init in init_containers(pod) {
            assert_eq!(init["image"], "busybox:1.36", "{nf}");
            assert!(init["resources"].is_null(), "{nf}");
        }
        assert!(pod["containers"][0]["resources"].is_null(), "{nf}");
        // The UPF mounts no certificate.
        let group = pod["securityContext"]["fsGroup"].as_u64();
        assert_eq!(group, (*nf != "upf").then_some(999), "{nf}");
    }
    assert!(job["containers"][0]["resources"].is_null());
}
