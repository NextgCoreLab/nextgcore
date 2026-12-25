//! #3159: the Helm chart takes a MongoDB URI with a password from a Secret only. No
//! ConfigMap and no pod spec holds it, and the chart refuses it as a plain value.
//! Skipped without helm, unless `NEXTGCORE_HELM_REQUIRED` is set (CI sets it).

use nextgcore_core::helm_render::{render_chart_with, try_render_chart_with};
use serde::Deserialize;
use serde_yaml::Value;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

const AMF_STORE: &str = "amf.ueContextStore.enabled=true";
const SECRET: &str = "mongodb.uriSecret.name=mongodb-uri";

fn args<'a>(sets: &[&'a str]) -> Vec<&'a str> {
    // Without a namespace helm takes the one of the kubectl context.
    let mut args = vec!["--namespace", "default"];
    args.extend(sets.iter().flat_map(|v| ["--set", v]));
    args
}

fn render(sets: &[&str]) -> Option<(String, Vec<Value>)> {
    let text = render_chart_with(&root(), &args(sets))?;
    let docs = serde_yaml::Deserializer::from_str(&text)
        .map(|d| Value::deserialize(d).unwrap())
        .collect();
    Some((text, docs))
}

/// The pod spec of the workload `name`.
fn pod<'a>(docs: &'a [Value], name: &str) -> &'a Value {
    let doc = docs.iter().find(|d| {
        matches!(d["kind"].as_str(), Some("Deployment" | "Job"))
            && d["metadata"]["name"].as_str() == Some(name)
    });
    &doc.unwrap_or_else(|| panic!("no workload {name}"))["spec"]["template"]["spec"]
}

/// The environment variable `var` of the first container of `name`.
fn env<'a>(docs: &'a [Value], name: &str, var: &str) -> Option<&'a Value> {
    pod(docs, name)["containers"][0]["env"]
        .as_sequence()?
        .iter()
        .find(|e| e["name"].as_str() == Some(var))
}

/// The Secret and the key `var` of `name` comes from.
fn secret_of(docs: &[Value], name: &str, var: &str) -> (String, String) {
    let e = env(docs, name, var).unwrap_or_else(|| panic!("{name} has no {var}"));
    assert!(e["value"].is_null(), "{name}: {var} has a plain value");
    let from = &e["valueFrom"]["secretKeyRef"];
    let text = |k: &str| from[k].as_str().unwrap_or_default().to_string();
    (text("name"), text("key"))
}

const READERS: [(&str, &str); 5] = [
    ("t-udr", "DB_URI"),
    ("t-pcf", "DB_URI"),
    ("t-amf", "AMF_UE_CONTEXT_DB_URI"),
    ("t-mongodb-init", "MONGODB_URI"),
    ("t-mongodb-exporter", "MONGODB_URI"),
];

#[test]
fn every_reader_takes_the_uri_from_the_secret() {
    let sets = [
        "mongodb.enabled=false",
        SECRET,
        "mongodb.uriSecret.key=url",
        AMF_STORE,
    ];
    let Some((text, docs)) = render(&sets) else {
        return;
    };
    for (name, var) in READERS {
        assert_eq!(
            secret_of(&docs, name, var),
            ("mongodb-uri".to_string(), "url".to_string()),
            "{name}"
        );
    }
    assert!(!text.contains("mongodb://"), "a URI is in the render");
    assert!(!text.contains("db_uri:"), "a config file names a store");
    // The seed Job passes the variable on.
    let command = pod(&docs, "t-mongodb-init")["containers"][0]["command"].clone();
    assert_eq!(command[1].as_str(), Some("$(MONGODB_URI)"));
    // Nothing waits for a MongoDB the NFs do not use, deployed or not.
    assert!(!text.contains("wait-mongodb"), "a pod waits forever");
    let (text, _) = render(&[SECRET, AMF_STORE]).unwrap();
    assert!(!text.contains("wait-mongodb"), "a pod waits for another");
}

#[test]
fn a_reader_can_have_a_secret_of_its_own() {
    let sets = [
        "mongodb.enabled=false",
        SECRET,
        AMF_STORE,
        "amf.ueContextStore.uriSecret.name=amf-uri",
        "mongodb.exporter.uriSecret.name=exporter-uri",
    ];
    let Some((_, docs)) = render(&sets) else {
        return;
    };
    for ((name, var), want) in READERS.into_iter().zip([
        "mongodb-uri",
        "mongodb-uri",
        "amf-uri",
        "mongodb-uri",
        "exporter-uri",
    ]) {
        assert_eq!(
            secret_of(&docs, name, var),
            (want.to_string(), "uri".to_string()),
            "{name}"
        );
    }
}

/// The MongoDB of the chart, which has no credentials, and an existing one without them.
#[test]
fn a_uri_without_credentials_stays_a_value() {
    let own = "mongodb://t-mongodb.default.svc.cluster.local:27017/nextgcore";
    let other = "mongodb://db.example.org:27017/nextgcore";
    let external = format!("mongodb.externalUri={other}");
    let external = [
        "mongodb.enabled=false",
        external.as_str(),
        "mongodb.exporter.enabled=false",
        AMF_STORE,
    ];
    for (sets, uri, waits) in [(&[AMF_STORE][..], own, true), (&external[..], other, false)] {
        let Some((text, docs)) = render(sets) else {
            return;
        };
        assert_eq!(text.matches(&format!("db_uri: {uri}\n")).count(), 2);
        assert_eq!(
            env(&docs, "t-amf", "AMF_UE_CONTEXT_DB_URI").unwrap()["value"].as_str(),
            Some(uri)
        );
        let command = &pod(&docs, "t-mongodb-init")["containers"][0]["command"];
        assert_eq!(command[1].as_str(), Some(uri));
        assert!(env(&docs, "t-udr", "DB_URI").is_none());
        assert_eq!(text.contains("wait-mongodb"), waits, "{uri}");
    }
}

#[test]
fn a_uri_with_credentials_is_refused_as_a_value() {
    let refuse = |sets: &[&str], wants: &[&str]| {
        let Some(result) = try_render_chart_with(&root(), &args(sets)) else {
            return;
        };
        let e = result.expect_err(&format!("{sets:?} rendered"));
        for want in wants {
            assert!(e.contains(want), "{sets:?}: {want} is not in {e}");
        }
        assert!(!e.contains("pw1"), "the message repeats the password: {e}");
    };
    for uri in [
        "mongodb://u:pw1@h/db",
        "mongodb+srv://u:pw1@h/db",
        "mongodb://h/db?tlsCertificateKeyFilePassword=pw1",
    ] {
        // With and without the exporter, whose own check must not come first.
        for exporter in ["true", "false"] {
            refuse(
                &[
                    "mongodb.enabled=false",
                    &format!("mongodb.externalUri={uri}"),
                    &format!("mongodb.exporter.enabled={exporter}"),
                ],
                &[
                    "mongodb.externalUri contains credentials",
                    "kubectl create secret generic mongodb-uri",
                    "set mongodb.uriSecret.name=mongodb-uri",
                ],
            );
        }
        refuse(
            &[&format!("amf.ueContextStore.dbUri={uri}")],
            &[
                "amf.ueContextStore.dbUri contains credentials",
                "set amf.ueContextStore.uriSecret.name=amf-mongodb-uri",
            ],
        );
    }
    refuse(
        &[SECRET, "mongodb.externalUri=mongodb://h/db"],
        &["mongodb.externalUri and mongodb.uriSecret.name are both set"],
    );
    refuse(
        &[
            "amf.ueContextStore.dbUri=mongodb://h/db",
            "amf.ueContextStore.uriSecret.name=x",
        ],
        &["amf.ueContextStore.dbUri and amf.ueContextStore.uriSecret.name are both set"],
    );
}
