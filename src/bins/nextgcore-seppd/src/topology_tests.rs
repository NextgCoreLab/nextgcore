//! #2954: what a peer gets to see, and that it comes back.

use super::*;
use serde_json::json;

const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
const HOME: &str = "5gc.mnc070.mcc999.3gppnetwork.org";
const OWN: &str = "sepp.core.example";

fn hiding_with(domains: &[&str], networks: &[&str], secret: &[u8]) -> Result<Hiding, String> {
    let owned = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    Hiding::new(&owned(domains), &owned(networks), secret, HOME, Some(OWN))
}

fn hiding() -> Hiding {
    hiding_with(&["core.example"], &["10.0.0.0/8", "fd00::/16"], SECRET).unwrap()
}

fn pairs(headers: &[(&str, &str)]) -> Vec<(String, String)> {
    let owned = |(name, value): &(&str, &str)| (name.to_string(), value.to_string());
    headers.iter().map(owned).collect()
}

/// The names of all hosts are DNS names under the home domain, and each comes back.
#[test]
fn a_name_is_a_dns_name_and_comes_back_2954() {
    let hiding = hiding();
    for host in [
        "amf1.core.example",
        "10.1.2.3",
        "[fd00::1]",
        &"a".repeat(MAX_HOST),
    ] {
        let name = hiding.name_for(host);
        assert!(name.len() <= 253, "{} characters", name.len());
        assert!(name.ends_with(&format!(".{HOME}")), "{name}");
        for label in name.split('.') {
            assert!((1..=63).contains(&label.len()), "{name}");
            let legal = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
            assert!(label.bytes().all(legal), "{name}");
        }
        assert_eq!(hiding.host_of(&name).as_deref(), Some(host));
        assert_eq!(hiding.host_of(&name.to_uppercase()).as_deref(), Some(host));
        assert_eq!(hiding.name_for(host), name, "always the same one");
    }
    // Hosts of about the same length have names of the same length.
    let length = |host: &str| hiding.name_for(host).len();
    assert_eq!(length("a.core.example"), length("abc.core.example"));
    // Too long for a name: it is hidden all the same.
    let name = hiding.name_for(&"a".repeat(MAX_HOST + 1));
    assert_eq!(name, format!("unnamed.hidden.{HOME}"));
    assert_eq!(hiding.host_of(&name), None);
}

/// Only a SEPP with the key makes a name that is one here.
#[test]
fn a_name_of_somebody_else_is_none_2954() {
    let hiding = hiding();
    let good = hiding.name_for("amf1.core.example");
    let other = hiding_with(&["core.example"], &[], &[b'x'; 32]).unwrap();
    assert_eq!(other.host_of(&good), None);
    let mut changed = good.clone().into_bytes();
    changed[30] = if changed[30] == b'a' { b'b' } else { b'a' };
    let changed = String::from_utf8(changed).unwrap();
    for bad in [
        &changed[..],
        &good[1..],
        &format!("x.hidden.{HOME}"),
        &format!(".hidden.{HOME}"),
        &format!("hidden.{HOME}"),
        &format!("amf1.{HOME}"),
        "",
    ] {
        assert_eq!(hiding.host_of(bad), None, "{bad}");
        assert_eq!(hiding.restore_uri(bad), bad);
    }
}

#[test]
fn a_setting_that_cannot_be_used_is_named_2954() {
    let refused = |domains: &[&str], networks: &[&str], secret: &[u8]| {
        hiding_with(domains, networks, secret).unwrap_err()
    };
    for domain in ["", ".", "a b", "http://x"] {
        assert!(refused(&[domain], &[], SECRET).contains("--hide-domain"));
    }
    for network in [
        "",
        "10.0.0.0/33",
        "10.0.0",
        "core.example",
        "10.0.0.0/",
        "fd00::/129",
    ] {
        assert!(refused(&[], &[network], SECRET).contains("--hide-network"));
    }
    let error = refused(&["core.example"], &[], b"short-secret\n");
    assert!(error.contains("--topology-hiding-key"), "{error}");
    assert!(!error.contains("short-secret"), "{error}");
    // Neither the keys nor their octets.
    let hiding = hiding();
    let shown = format!("{hiding:?}");
    assert!(!shown.contains("key"), "{shown}");
    for key in [&hiding.key[..], &hiding.iv_key[..], SECRET] {
        assert!(!shown.contains(&format!("{key:?}")), "{shown}");
    }
}

#[test]
fn a_network_has_its_addresses_2954() {
    for (network, inside, outside) in [
        ("10.0.0.0/8", "10.255.0.1", "11.0.0.1"),
        ("10.1.2.3", "10.1.2.3", "10.1.2.4"),
        ("192.168.4.0/22", "192.168.7.255", "192.168.8.0"),
        ("fd00::/16", "fd00:1::1", "fd01::1"),
        ("0.0.0.0/0", "1.2.3.4", "::1"),
        ("::/0", "fd00::1", "1.2.3.4"),
    ] {
        let network = Network::parse(network).unwrap();
        assert!(network.has(inside.parse().unwrap()), "{network:?}");
        assert!(!network.has(outside.parse().unwrap()), "{network:?}");
    }
}

/// The hosts in a text, and only those.
#[test]
fn hosts_are_found_in_a_text_2954() {
    let hiding = hiding();
    let amf = hiding.name_for("amf1.core.example");
    let v4 = hiding.name_for("10.1.2.3");
    let v6 = hiding.name_for("[fd00::1]");
    for (text, hidden) in [
        (
            "https://amf1.core.example:7777/cb?x=1".to_string(),
            format!("https://{amf}:7777/cb?x=1"),
        ),
        (
            "https://AMF1.Core.Example/".to_string(),
            format!("https://{amf}/"),
        ),
        (
            "/a?u=https%3A%2F%2Famf1.core.example%3A7777%2Fcb".to_string(),
            format!("/a?u=https%3A%2F%2F{amf}%3A7777%2Fcb"),
        ),
        (
            "/a?u=http%3a%2f%2f10.1.2.3%3a80".to_string(),
            format!("/a?u=http%3a%2f%2f{v4}%3a80"),
        ),
        (
            "http://10.1.2.3/x, http://[fd00::1]:80/y".to_string(),
            format!("http://{v4}/x, http://{v6}:80/y"),
        ),
        (
            "\u{e9} amf1.core.example. \u{e9}".to_string(),
            format!("\u{e9} {amf}. \u{e9}"),
        ),
    ] {
        assert_eq!(hiding.hide_uri(&text), hidden);
        assert_eq!(
            hiding.restore_uri(&hidden),
            text.replace("AMF1.Core.Example", "amf1.core.example")
        );
    }
    for unchanged in [
        "",
        "%",
        "%4",
        "[",
        "[]",
        "[fd00::1",
        "https://nrf.5gc.mnc001.mcc001.3gppnetwork.org/x",
        "https://notcore.example/",
        "https://amf1.core.example.org/",
        "https://sepp.core.example/",
        "http://192.0.2.1/x",
        // The address of a UE or a UPF, no host of a URI.
        "10.1.2.3",
        "ue 10.1.2.3",
    ] {
        assert_eq!(hiding.hide_uri(unchanged), unchanged);
    }
    // What is hidden stays as it is, also when the home domain is hidden itself.
    let all = hiding_with(&[HOME], &[], SECRET).unwrap();
    let once = all.hide_uri(&format!("https://smf1.{HOME}/"));
    assert!(!once.contains("smf1"), "{once}");
    assert_eq!(all.hide_uri(&once), once);
}

/// Headers of an answer with everything in them that names an NF.
#[test]
fn a_peer_gets_no_internal_name_in_a_header_2954() {
    let hiding = hiding();
    let headers = pairs(&[
        (
            "location",
            "https://smf1.core.example:7777/nsmf-pdusession/v1/pdu-sessions/7",
        ),
        ("3gpp-sbi-target-apiroot", "http://10.1.2.3:7777"),
        (
            "3gpp-sbi-binding",
            "bl=nf-set; nfset=set1; uriprefix=https://smf1.core.example/x",
        ),
        (
            "via",
            "2.0 SCP-scp1.core.example, 1.1 10.1.2.3, 2.0 SEPP-sepp.core.example",
        ),
        (
            "server",
            "SMF-54804518-4191-46b3-955c-ac631f953ed8 smf1.core.example",
        ),
        (
            "user-agent",
            "SMF-54804518-4191-46b3-955c-ac631f953ed8 smf1.core.example",
        ),
        ("authorization", "Bearer a.b.core.example"),
        ("etag", "\"5\""),
    ]);
    let (out, body) = hiding.hide(&headers, None).unwrap();
    assert_eq!(body, None);
    let header = |name| header_of(&out, name);
    assert_eq!(header("via"), Some("2.0 SEPP-sepp.core.example"));
    assert_eq!(header("server"), Some("SMF"));
    assert_eq!(header("user-agent"), Some("SMF"));
    assert_eq!(header("etag"), Some("\"5\""));
    assert_eq!(header("authorization"), Some("Bearer a.b.core.example"));
    for (name, value) in &out {
        if name != "authorization" && name != "via" {
            assert!(!value.contains("core.example"), "{name}: {value}");
            assert!(!value.contains("10.1.2.3"), "{name}: {value}");
        }
    }
    let (back, _) = hiding.restore(&out, None);
    for name in ["location", "3gpp-sbi-target-apiroot", "3gpp-sbi-binding"] {
        assert_eq!(header_of(&back, name), header_of(&headers, name));
    }

    // An SCP of this PLMN made the answer: for the peer it is this SEPP.
    let made_by_scp = pairs(&[("Server", "SCP-scp1.core.example"), ("Via", "2.0 a.b")]);
    let (out, _) = hiding.hide(&made_by_scp, None).unwrap();
    assert_eq!(out, pairs(&[("Server", "SEPP-sepp.core.example")]));
}

/// A discovery answer: a name in the place of each address, and the ports stay.
#[test]
fn a_profile_has_names_for_its_addresses_2954() {
    let hiding = hiding();
    let answer = json!({ "nfInstances": [{
        "nfInstanceId": "54804518-4191-46b3-955c-ac631f953ed8",
        "nfType": "SMF",
        "ipv4Addresses": ["10.1.2.3", "192.0.2.7"],
        "ipv6Addresses": ["fd00::1"],
        "smfInfo": { "pgwFqdn": "smf1.core.example" },
        "nfServices": [{
            "serviceInstanceId": "1",
            "serviceName": "nsmf-pdusession",
            "ipEndPoints": [{ "ipv4Address": "10.1.2.4", "port": 7777 }],
            "apiPrefix": "p"
        }, {
            "serviceInstanceId": "2",
            "fqdn": "smf1.core.example",
            "ipEndPoints": [{ "ipv6Address": "fd00::2" }]
        }]
    }]});
    let headers = pairs(&[("Content-Type", "application/json")]);
    let (_, body) = hiding
        .hide(&headers, Some(answer.to_string().as_bytes()))
        .unwrap();
    let body = body.unwrap();
    let text = String::from_utf8(body.clone()).unwrap();
    for name in ["core.example", "10.1.2.", "fd00"] {
        assert!(!text.contains(name), "{name} in {text}");
    }
    let seen: Value = serde_json::from_slice(&body).unwrap();
    let profile = &seen["nfInstances"][0];
    assert_eq!(profile["fqdn"], hiding.name_for("10.1.2.3"));
    assert_eq!(profile["ipv4Addresses"], json!(["192.0.2.7"]));
    assert_eq!(profile.get("ipv6Addresses"), None);
    let services = &profile["nfServices"];
    assert_eq!(services[0]["fqdn"], hiding.name_for("10.1.2.4"));
    assert_eq!(services[0]["ipEndPoints"], json!([{ "port": 7777 }]));
    assert_eq!(services[1]["fqdn"], hiding.name_for("smf1.core.example"));

    // The address of a UE is of no NF.
    let ue = json!({ "ueIpv4": "10.1.2.3", "ipv4Addresses": ["10.1.2.3"] }).to_string();
    let (_, same) = hiding.hide(&headers, Some(ue.as_bytes())).unwrap();
    assert_eq!(same.as_deref(), Some(ue.as_bytes()), "byte for byte");
}

/// The bodies that are not plain JSON.
#[test]
fn every_kind_of_body_is_searched_2954() {
    let hiding = hiding();
    let hide = |kind: &str, body: &[u8]| {
        let (headers, body) = hiding
            .hide(&pairs(&[("Content-Type", kind)]), Some(body))
            .unwrap();
        let kind = header_of(&headers, "content-type").unwrap().to_string();
        (kind, body.unwrap())
    };
    let as_text = |body: &[u8]| String::from_utf8_lossy(body).into_owned();

    // The text of an error can have an address in it.
    let problem = br#"{"status":504,"detail":"no route to 10.1.2.3:7777 (amf1.core.example)"}"#;
    let (_, body) = hide("application/problem+json", problem);
    let text = as_text(&body);
    assert!(
        !text.contains("10.1.2.3") && !text.contains("core.example"),
        "{text}"
    );
    assert!(text.contains(":7777"), "{text}");

    // A change of a profile, as an NRF notifies it.
    let change = json!({ "profileChanges": [
        { "op": "REPLACE", "path": "/ipv4Addresses/0", "newValue": "10.1.2.3" }
    ]});
    let (_, body) = hide("application/json", change.to_string().as_bytes());
    assert!(!as_text(&body).contains("10.1.2.3"));

    let (_, body) = hide(
        "application/x-www-form-urlencoded",
        b"scope=a&requesterFqdn=amf1.core.example",
    );
    let amf = hiding.name_for("amf1.core.example");
    assert_eq!(as_text(&body), format!("scope=a&requesterFqdn={amf}"));
    // JSON that is cut off.
    let (_, body) = hide("application/json", b"{\"u\":\"http://10.1.2.3/\"");
    assert!(!as_text(&body).contains("10.1.2.3"));

    // The binary part of a multipart body stays, and the headers fit the new body.
    let parts = b"--b\r\nContent-Type: application/json\r\n\r\n\
        {\"smContextStatusUri\":\"https://smf1.core.example/cb\"}\r\n--b\r\n\
        Content-Type: application/vnd.3gpp.ngap\r\nContent-Id: n2\r\n\r\n\
        \x00\xff\xfe\r\n--b--\r\n";
    let (kind, body) = hide("multipart/related; boundary=b", parts);
    assert!(!as_text(&body).contains("core.example"));
    let message = nextgcore_sbi::multipart::decode(&kind, &body).unwrap();
    assert_eq!(&message.parts[0].data[..], b"\x00\xff\xfe");
    let (_, back) = hiding.restore(&pairs(&[("Content-Type", &kind)]), Some(&body));
    assert!(as_text(&back.unwrap()).contains("https://smf1.core.example/cb"));

    // Nothing to hide: byte for byte.
    let same = b"{ \"b\" : 1, \"a\":\"x\" }";
    assert_eq!(hide("application/json", same).1, same);
}

/// A body that cannot be searched does not leave.
#[test]
fn an_encoded_body_does_not_leave_2954() {
    let hiding = hiding();
    let headers = pairs(&[("Content-Encoding", "gzip")]);
    assert_eq!(hiding.hide(&headers, Some(b"\x1f\x8b")), Err(ENCODED));
    assert!(hiding.hide(&headers, None).is_ok());
    let plain = pairs(&[("Content-Encoding", "identity")]);
    assert!(hiding.hide(&plain, Some(b"x")).is_ok());
    // So the NFs here are not asked for one.
    let asked = pairs(&[("Accept-Encoding", "gzip"), ("accept", "a/b")]);
    let (headers, _) = hiding.restore_request(&asked.into_iter().collect(), None);
    assert_eq!(headers.len(), 1, "{headers:?}");
}

/// A peer is not asked for an encoded body. One that comes all the same is passed on as it
/// is, with its headers restored.
#[test]
fn an_encoded_body_of_a_peer_is_passed_on_2954() {
    let hiding = hiding();
    let asked = pairs(&[("Accept-Encoding", "gzip"), ("accept", "a/b")]);
    let (out, _) = hiding.hide(&asked, None).unwrap();
    assert_eq!(out, pairs(&[("accept", "a/b")]));

    let to = hiding.hide_uri("https://amf1.core.example/cb");
    let headers = |coding| {
        pairs(&[
            ("content-encoding", coding),
            ("content-type", "application/json"),
            ("location", &to),
        ])
    };
    let body = format!(r#"{{"a":"{to}"}}"#);
    for (coding, restored) in [("gzip", false), ("identity", true)] {
        let (headers, got) = hiding.restore(&headers(coding), Some(body.as_bytes()));
        let location = header_of(&headers, "location");
        assert_eq!(location, Some("https://amf1.core.example/cb"), "{coding}");
        assert_eq!(header_of(&headers, "content-encoding"), Some(coding));
        let got = String::from_utf8(got.unwrap()).unwrap();
        assert_eq!(got.contains("amf1.core.example"), restored, "{coding}");
        assert_eq!(got == body, !restored, "{coding}");
    }
}

#[test]
fn base32_is_that_of_rfc_4648_2954() {
    for (octets, text) in [
        ("", ""),
        ("f", "my"),
        ("fo", "mzxq"),
        ("foo", "mzxw6"),
        ("foob", "mzxw6yq"),
        ("fooba", "mzxw6ytb"),
        ("foobar", "mzxw6ytboi"),
    ] {
        assert_eq!(base32(octets.as_bytes()), text);
        assert_eq!(from_base32(text).unwrap(), octets.as_bytes());
    }
    assert_eq!(from_base32("a1"), None);
}
