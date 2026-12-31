//! Tests of [`crate::moved_consumer`]: which address a profile gives for a callback URI. That
//! the notification goes there is in `tests/moved_consumer.rs`.

use crate::callback::CallbackUri;
use crate::moved_consumer::address_in;
use crate::security::SbiProfile;
use serde_json::{json, Value};

fn service(scheme: &str, address: &str, port: u16) -> Value {
    json!({ "serviceInstanceId": format!("{address}-{port}"), "scheme": scheme,
        "ipEndPoints": [{ "ipv4Address": address, "port": port }] })
}

fn moved(uri: &str, profile: &Value, sbi: SbiProfile) -> Option<String> {
    let to = CallbackUri::under(uri, sbi).expect("a callback URI");
    let now = address_in(profile, &to, sbi)?;
    Some(format!("{}{}", now.origin(), now.path()))
}

#[test]
fn a_callback_moves_to_the_address_of_the_profile_4016() {
    let dev = |uri: &str, profile: &Value| moved(uri, profile, SbiProfile::Dev);
    let old = "http://10.0.0.1:7777/cb/token?x=1";
    let profile =
        |services: Vec<Value>| json!({ "ipv4Addresses": ["10.0.0.9"], "nfServices": services });
    let new = "http://10.0.0.2:7777/cb/token?x=1".to_string();

    let one = service("http", "10.0.0.2", 7777);
    let other = service("http", "10.0.0.3", 8000);
    // The service at the port of the URI, whatever the others are.
    assert_eq!(dev(old, &profile(vec![other.clone(), one])), Some(new));
    // All services are at another port now.
    let all = profile(vec![other.clone(), service("http", "10.0.0.3", 8000)]);
    assert_eq!(
        dev(old, &all).as_deref(),
        Some("http://10.0.0.3:8000/cb/token?x=1")
    );
    // Several ports, and none is that of the URI: only the address is new.
    let several = profile(vec![other, service("http", "10.0.0.3", 8001)]);
    let kept = Some("http://10.0.0.9:7777/cb/token?x=1");
    assert_eq!(dev(old, &several).as_deref(), kept);
    assert_eq!(dev(old, &profile(vec![])).as_deref(), kept);
    let v6 = json!({ "ipv6Addresses": ["2001:db8::2"] });
    assert_eq!(
        dev(old, &v6).as_deref(),
        Some("http://[2001:db8::2]:7777/cb/token?x=1")
    );
    assert_eq!(dev(old, &json!({})), None);
}

#[test]
fn a_callback_never_leaves_tls_and_takes_the_name_of_the_profile_4016() {
    let mut profile = json!({ "fqdn": "smf.example", "ipv4Addresses": ["10.0.0.2"],
        "nfServices": [service("https", "10.0.0.2", 7777)] });
    let (secured, clear) = ("https://10.0.0.1:7777/cb", "http://10.0.0.1:7777/cb");
    // The certificate is then checked for the name.
    let named = Some("https://smf.example:7777/cb".to_string());
    for sbi in [SbiProfile::Dev, SbiProfile::Production] {
        assert_eq!(moved(secured, &profile, sbi), named, "{sbi:?}");
    }
    assert_eq!(moved(clear, &profile, SbiProfile::Dev), named);

    profile["nfServices"][0]["scheme"] = json!("http");
    for sbi in [SbiProfile::Dev, SbiProfile::Production] {
        assert_eq!(moved(secured, &profile, sbi), None, "{sbi:?}");
    }
}
