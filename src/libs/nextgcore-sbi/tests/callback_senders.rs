//! #3445: every notification and callback of an NF names its type in `3gpp-Sbi-Callback`
//! (TS 29.500 §6.10.7).
//!
//! A function that builds a POST and has to do with a notification or callback must send it
//! with `SbiClient::notify_json` or `Callback::request`. One that posts a service request to
//! a path of an API (`"/nudm-sdm/v2/…"`) is no sender. A function that this test finds and
//! that sends no callback goes in [`NO_CALLBACK`], with the reason.

mod source_scan;

use source_scan::{functions, functions_of_the_nfs};

/// File, function, and why its POST has no `3gpp-Sbi-Callback`.
const NO_CALLBACK: &[(&str, &str, &str)] = &[
    ("amfd/nrf_subscription.rs", "subscribe_with", SERVICE),
    ("amfd/nssf_subscription.rs", "subscribe", SERVICE),
    ("amfd/racs.rs", "ucmf_assign", SERVICE),
    ("amfd/racs.rs", "ucmf_subscribe", SERVICE),
    (
        "eesd/notifier.rs",
        "deliver",
        "to an EAS, EEC or EES (TS 29.558)",
    ),
    ("eesd/ue_location.rs", "watch", SERVICE),
    ("nefd/af_qos.rs", "authorize", SERVICE),
    (
        "nefd/main.rs",
        "forward_notification_to_af",
        "over T8 to an AF; Nnef names its type",
    ),
    ("nwdafd/fl/server.rs", "call", SERVICE),
    ("nwdafd/model_monitor.rs", "subscribe_at_anlf", SERVICE),
    ("nwdafd/nrf_collector.rs", "subscribe_nf_status", SERVICE),
    ("pind/notify.rs", "deliver", "to a PEMC in a UE (TS 23.542)"),
    (
        "smfd/main.rs",
        "apply_pcf_update_answer",
        "not sent: read by this SMF itself",
    ),
];

const SERVICE: &str = "a service request";

const POSTS: &[&str] = &[
    ".post_json(",
    "Request::post(",
    "HttpMethod::Post",
    "SReq::post(",
];

/// Whether `body` sends a callback that does not say so.
fn sends_an_untyped_callback(body: &str) -> bool {
    let of_a_callback = ["notif", "callback"]
        .iter()
        .any(|word| body.to_lowercase().contains(word));
    let to_an_api = body.match_indices("\"/n").any(|(at, _)| {
        let path = &body[at + 3..];
        path.split(['"', '{'])
            .next()
            .is_some_and(|p| p.contains("/v"))
    });
    of_a_callback && !to_an_api && POSTS.iter().any(|post| body.contains(post))
}

#[test]
fn every_callback_names_its_type_3445() {
    let (mut untyped, mut typed) = (Vec::new(), 0);
    for (file, name, body) in functions_of_the_nfs() {
        typed += usize::from(body.contains(".notify_json(") || body.contains("allback::"));
        if sends_an_untyped_callback(&body) {
            untyped.push((file, name));
        }
    }
    assert!(typed > 25, "the scan found only {typed} senders");
    untyped.sort();
    let mut listed: Vec<(String, String)> = NO_CALLBACK
        .iter()
        .map(|(file, name, _)| (file.to_string(), name.to_string()))
        .collect();
    listed.sort();
    assert_eq!(
        untyped, listed,
        "left: functions that POST a notification or callback without its type. Send it with \
         `SbiClient::notify_json` or `Callback::request`, or list it in NO_CALLBACK"
    );
}

#[test]
fn the_scan_finds_a_sender_without_a_type_3445() {
    let source = r#"
async fn tell(sub: &Sub) {
    let _ = client(&sub.notify_uri).post_json(&path, &body).await;
}

async fn typed(sub: &Sub) {
    let _ = client(&sub.notify_uri).notify_json(Callback::NUDM_SDM, &path, &body).await;
}

async fn subscribe(callback_uri: &str) {
    let _ = client.post_json("/nudm-sdm/v2/subs", &json!({"callbackReference": callback_uri})).await;
}

#[cfg(test)]
mod tests {
    async fn notify_in_a_test() {
        client.post_json(&path, &body).await;
    }
}

fn built(notify_uri: &str) -> SbiRequest {
    SbiRequest::post(path_of(notify_uri))
}
"#;
    let found: Vec<String> = functions(source)
        .into_iter()
        .filter(|(_, body)| sends_an_untyped_callback(body))
        .map(|(name, _)| name)
        .collect();
    assert_eq!(found, ["tell", "built"]);
}
