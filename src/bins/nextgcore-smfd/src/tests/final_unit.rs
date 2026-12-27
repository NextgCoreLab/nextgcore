//! #3626: what follows the last quota of a rating group, through the SMF's own handlers, with a real
//! UPF (upfd's library) and a CHF that is a stand-in. A packet has 1000 octets.

use super::charged_sessions::{alone, at_cell, containers, notified, update, Chf, Got};
use super::online_charging::{
    answered, asks, granted, of_ten, online, patient, session, settled, why,
};
use super::session_release::until;
use super::usage_monitoring::{merged, Net, OTHER};
use super::*;
use serde_json::{json, Value};

const DNS: [u8; 4] = [192, 0, 2, 53];
const FREE: [u8; 4] = [192, 0, 2, 7];
const URL: &str = "http://portal.example/top-up";
const SYN: u8 = 0x02;
const PSH_ACK: u8 = 0x18;

/// The last `octets`, and then the action.
fn last(octets: u64, indication: Value) -> Value {
    of_ten(json!({ "grantedUnit": { "totalVolume": octets }, "finalUnitIndication": indication }))
}

fn redirect() -> Value {
    json!({
        "finalUnitAction": "REDIRECT",
        "redirectServer": { "redirectAddressType": "URL", "redirectServerAddress": URL },
        "restrictionFilterRule": "permit in ip from assigned to 192.0.2.7",
    })
}

fn restrict(more: Value) -> Value {
    merged(json!({ "finalUnitAction": "RESTRICT_ACCESS" }), more)
}

fn checksum(parts: &[&[u8]]) -> [u8; 2] {
    let all = parts.concat();
    let words = all
        .chunks(2)
        .map(|w| u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0)));
    let sum: u32 = words.sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    (!((sum & 0xffff) + (sum >> 16)) as u16).to_be_bytes()
}

/// An IPv4 packet of the UE to `port` of `server`; `protocol` is TCP or UDP.
fn packet(net: &Net, protocol: u8, server: [u8; 4], port: u16, flags: u8, data: &[u8]) -> Vec<u8> {
    let ue = net.binding().ue_ip;
    let ports = [&40_000u16.to_be_bytes()[..], &port.to_be_bytes()].concat();
    let mut segment = match protocol {
        6 => [
            &ports[..],
            &[0, 0, 0, 1, 0, 0, 0, 1, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0],
        ]
        .concat(),
        _ => [&ports[..], &(8 + data.len() as u16).to_be_bytes(), &[0, 0]].concat(),
    };
    segment.extend_from_slice(data);
    if protocol == 6 {
        let length = (segment.len() as u16).to_be_bytes();
        let sum = checksum(&[&ue, &server, &[0, 6], &length, &segment]);
        segment[16..18].copy_from_slice(&sum);
    }
    let length = (20 + segment.len() as u16).to_be_bytes();
    let mut ip = [
        &[0x45, 0][..],
        &length,
        &[0, 1, 0, 0, 64, protocol, 0, 0],
        &ue,
        &server,
    ]
    .concat();
    let sum = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&sum);
    [ip, segment].concat()
}

/// Whether the UPF lets the packet through; else it drops it.
async fn passes(net: &Net, packet: &[u8]) -> bool {
    let before = (net.counted(), net.dropped());
    net.ue_sends(packet).await;
    until("the packet seen", || {
        (net.counted(), net.dropped()) != before
    })
    .await;
    net.counted() > before.0
}

/// What a browser gets for `http://` and the address of `server`.
async fn page(net: &Net, server: [u8; 4]) -> String {
    net.ue_sends(&packet(net, 6, server, 80, SYN, b"")).await;
    let answer = net.ue_gets().await;
    assert_eq!(
        (&answer[12..16], answer[33]),
        (&server[..], 0x12),
        "SYN and ACK"
    );
    let get = packet(
        net,
        6,
        server,
        80,
        PSH_ACK,
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    net.ue_sends(&get).await;
    let answer = net.ue_gets().await;
    assert_eq!(answer[12..16], server);
    String::from_utf8_lossy(&answer[40..]).into_owned()
}

/// Have the CHF say `says` when it asks for a request, its number `n`.
async fn asked_again(chf: &Chf, net: &Net, says: Value, n: usize) {
    let uri = chf.got().requests[0].1["notifyUri"]
        .as_str()
        .unwrap()
        .to_string();
    chf.got().says = says;
    let report = json!({ "notificationType": "REAUTHORIZATION",
        "reauthorizationDetails": [{ "ratingGroup": 10 }] });
    assert_eq!(notified(&uri, report).await, 204);
    answered(chf, net, n).await;
}

/// Take away the fields of #3626; how many there were.
fn without_new_fields(value: &mut Value) -> usize {
    const NEW: [&str; 6] = [
        "final_unit",
        "finalUnit",
        "after_final",
        "afterFinal",
        "follows",
        "action",
    ];
    match value {
        Value::Object(fields) => {
            let before = fields.len();
            fields.retain(|name, _| !NEW.contains(&name.as_str()));
            before - fields.len() + fields.values_mut().map(without_new_fields).sum::<usize>()
        }
        Value::Array(all) => all.iter_mut().map(without_new_fields).sum(),
        _ => 0,
    }
}

fn change(net: &Net, f: impl FnOnce(&mut context::PolicyBinding)) {
    let ctx = smf_self();
    let ctx = ctx.read().unwrap();
    let mut bindings = ctx.policy_bindings.write().unwrap();
    f(bindings.get_mut(&net.reference).unwrap());
}

/// The UPF redirects as soon as the last quota is used up. The DNS server of the UE and what the CHF
/// names stay accessible, and that usage is reported as without a quota. A new quota ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_traffic_is_redirected_after_the_last_quota_3626() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().says = granted(50_000);
    let net = session(&chf, 1, online()).await;
    net.has_downlink();
    let before = net.fars_and_urrs();
    change(&net, |b| b.easdf_dns_server = Some(DNS.into()));
    asked_again(&chf, &net, last(3000, redirect()), 2).await;
    assert_eq!(net.fars_and_urrs().0.len(), before.0.len() + 1);
    assert_eq!(
        net.fars_and_urrs().1.len(),
        before.1.len(),
        "in place of the other"
    );

    // No answer of the CHF is needed for it.
    chf.got().answers = vec![(503, json!({})); 1000];
    assert_eq!(net.sends(OTHER, 5).await, 3000, "the last quota");
    let answer = page(&net, OTHER).await;
    assert!(answer.starts_with("HTTP/1.1 302 "), "{answer}");
    assert!(
        answer.contains(&format!("\r\nLocation: {URL}\r\n")),
        "{answer}"
    );
    chf.got().answers.clear();
    chf.until("the last Update", |g| g.taken().count() == 3)
        .await;
    settled(&net).await;
    {
        let got = chf.got();
        let update = &got.taken().last().unwrap().1;
        assert_eq!(why(update), ["QUOTA_EXHAUSTED"]);
        assert!(!asks(update, 10));
        let container = &containers(update, 10)[0];
        assert_eq!(container["totalVolume"], 3000);
        assert_eq!(container["quotaManagementIndicator"], "ONLINE_CHARGING");
    }
    // Also with the gate that the SMF set since.
    assert!(page(&net, OTHER).await.contains(URL));
    for (packet, goes) in [
        (packet(&net, 17, DNS, 53, 0, &[0; 100]), true),
        (packet(&net, 17, DNS, 5000, 0, &[0; 100]), false),
        (packet(&net, 6, FREE, 80, SYN, b""), true),
        (packet(&net, 6, OTHER, 443, SYN, b""), false),
        (packet(&net, 17, OTHER, 53, 0, &[0; 100]), false),
    ] {
        assert_eq!(passes(&net, &packet).await, goes, "{packet:?}");
    }

    // The number of the request: the CHF did not take some of them at first.
    asked_again(&chf, &net, granted(50_000), 4).await;
    {
        let got = chf.got();
        let container = &containers(&got.requests.last().unwrap().1, 10)[0];
        assert_eq!(
            container["totalVolume"],
            128 + 40,
            "of the DNS server and of 192.0.2.7"
        );
        assert_eq!(container["quotaManagementIndicator"], "OFFLINE_CHARGING");
    }
    assert_eq!(net.fars_and_urrs().0, before.0);
    assert_eq!(net.fars_and_urrs().1.len(), before.1.len());
    assert!(passes(&net, &packet(&net, 6, OTHER, 80, SYN, b"")).await);
    assert_eq!(net.sends(OTHER, 2).await, 2000);
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// Without units it begins at once. Only what the CHF names is accessible, by a rule or by the name
/// of a list of the setting; HTTP is dropped as the rest is. When the CHF then says that it is the
/// end, that stops, too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_access_is_restricted_after_the_last_quota_3626() {
    alone!(_state);
    let list = vec!["permit out ip from 192.0.2.7 to assigned".to_string()];
    let settings = charging::Settings {
        filter_lists: [("free".to_string(), list)].into(),
        ..patient()
    };
    let chf = Chf::start(settings).await;
    chf.got().says = last(0, restrict(json!({ "filterId": "free" })));
    let net = session(&chf, 2, online()).await;
    let udp = |server| packet(&net, 17, server, 9, 0, &[0; 10]);
    assert!(passes(&net, &udp(FREE)).await);
    assert!(!passes(&net, &udp(OTHER)).await);
    assert!(!passes(&net, &packet(&net, 6, OTHER, 80, SYN, b"")).await);

    let other = restrict(json!({ "restrictionFilterRuleList":
        ["permit out 17 from 198.51.100.0/24 to assigned"] }));
    let expected = [
        (last(0, other), [false, true]),
        (
            last(0, json!({ "finalUnitAction": "TERMINATE" })),
            [false, false],
        ),
        (
            last(0, restrict(json!({ "filterId": "free" }))),
            [true, false],
        ),
        (
            last(0, restrict(json!({ "filterId": "not there" }))),
            [false, false],
        ),
        (
            // No units are named at all.
            of_ten(json!({ "finalUnitIndication": restrict(json!({ "filterId": "free" })) })),
            [true, false],
        ),
        (
            of_ten(json!({ "resultCode": "QUOTA_LIMIT_REACHED" })),
            [false, false],
        ),
    ];
    for (n, (says, [free, documentation])) in expected.into_iter().enumerate() {
        asked_again(&chf, &net, says.clone(), n + 2).await;
        assert_eq!(passes(&net, &udp(FREE)).await, free, "{says}");
        assert_eq!(
            passes(&net, &udp([198, 51, 100, 1])).await,
            documentation,
            "{says}"
        );
        assert!(!passes(&net, &udp([203, 0, 113, 1])).await, "{says}");
    }
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// The redirection goes on over a restart of the SMF with what the UPF has, and ends with a new
/// quota as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redirection_survives_a_restart_3626() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().says = last(2000, redirect());
    let net = session(&chf, 3, online()).await;
    net.has_downlink();
    // A container that is closed before the last one: both are of the quota.
    assert_eq!(net.sends(OTHER, 1).await, 1000);
    update(&net, at_cell("000000020", "000002")).await;
    let is_known = || charging_session::knows_conditions_for_test(&net.binding());
    until("the change is known", is_known).await;
    assert_eq!(net.sends(OTHER, 2).await, 1000);
    answered(&chf, &net, 2).await;
    for container in containers(&chf.got().requests[1].1, 10) {
        assert_eq!(container["totalVolume"], 1000);
        assert_eq!(container["quotaManagementIndicator"], "ONLINE_CHARGING");
    }
    let stored = serde_json::to_value(net.binding()).unwrap();
    let restored: context::PolicyBinding = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(serde_json::to_value(&restored).unwrap(), stored);
    // The file of a release that does not have these fields.
    let mut older = stored.clone();
    assert_eq!(without_new_fields(&mut older), 4);
    let older: context::PolicyBinding = serde_json::from_value(older).unwrap();
    assert!(older.usage.live().all(|u| u.action.is_none()));
    let at_upf = net.fars_and_urrs();
    let bindings = |b: Option<context::PolicyBinding>| {
        let ctx = smf_self();
        let ctx = ctx.read().unwrap();
        let mut bindings = ctx.policy_bindings.write().unwrap();
        match b {
            Some(b) => bindings.insert(net.reference.clone(), b),
            None => bindings.remove(&net.reference),
        };
    };
    bindings(None);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    bindings(Some(restored));
    charging_session::restored();
    usage_mon::apply_locked(&net.reference).await;
    assert_eq!(net.fars_and_urrs(), at_upf);
    // Also while the SMF does not know what the UPF can do.
    let client = pfcp_path::client_for_session(smf_n4_seid_for(&net.reference)).unwrap();
    let features = client.association().await.up_function_features;
    client.set_features_for_test(None).await;
    usage_mon::apply_locked(&net.reference).await;
    client.set_features_for_test(features).await;
    assert_eq!(net.fars_and_urrs(), at_upf);
    assert!(page(&net, OTHER).await.contains(URL));
    asked_again(&chf, &net, granted(50_000), 3).await;
    assert_eq!(net.fars_and_urrs().0.len(), at_upf.0.len() - 1);
    assert_eq!(net.sends(OTHER, 2).await, 2000);
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// A UPF that does not announce it gets none of it, and the traffic stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_upf_stops_the_traffic_3626() {
    alone!(_state);
    let chf = Chf::start(patient()).await;
    chf.got().says = granted(50_000);
    let net = session(&chf, 4, online()).await;
    let client = pfcp_path::client_for_session(smf_n4_seid_for(&net.reference)).unwrap();
    let all = client.association().await.up_function_features.unwrap();
    assert!(all.treu && all.quoac && all.quasf, "this UPF does");
    let before = net.fars_and_urrs();
    let older = nextgcore_pfcp::types::UpFunctionFeatures {
        quasf: false,
        ..all
    };
    client.set_features_for_test(older).await;
    let rule = json!({ "restrictionFilterRule": "permit out ip from any to assigned" });
    for (n, indication) in [redirect(), restrict(rule)].into_iter().enumerate() {
        asked_again(&chf, &net, last(0, indication), n + 2).await;
        assert_eq!(net.fars_and_urrs(), before);
        assert_eq!(net.sends(OTHER, 2).await, 0);
        assert!(!passes(&net, &packet(&net, 6, FREE, 80, SYN, b"")).await);
    }
    net.release().await;
    chf.until("the Termination", Got::done).await;
    chf.stop().await;
}

/// The UPF refuses the action: it gets the gate without it, so that the traffic stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_upf_that_refuses_the_action_stops_the_traffic_3626() {
    alone!(_state);
    let _seeded = crate::context::SeededState::track();
    let chf = Chf::start(patient()).await;
    chf.got().says = last(0, redirect());
    // The traffic goes until the CHF answers.
    chf.got().slow = std::time::Duration::from_millis(500);
    smf_context_init(64, 256, 512);
    let features = nextgcore_pfcp::types::UpFunctionFeatures {
        ftup: true,
        treu: true,
        quoac: true,
        quasf: true,
        ..Default::default()
    };
    let upf = pfcp_path::stand_in::associated_upf_with_features(features).await;
    let mut created = online();
    created["chgDecs"]["c"]["sdfHandl"] = true.into();
    let pcf = stub_pcf_2315(created).await;
    let r = reference_of_2315(&created_2315("imsi-001010000035705", 5).await);
    let gate = || {
        let usage = lookup_policy_binding(&r).expect("binding").usage;
        let urr = usage.live().find(|u| u.group == Some(10)).cloned();
        urr.map(|u| (u.thresholds.gate.unwrap().volume.0, u.action))
    };
    until("the first gate", || gate() == Some((None, None))).await;
    upf.answer_sessions_with(73);
    let has_redirect = |body: &Vec<u8>| {
        // Destination Interface Access, and Redirect Information.
        let length = URL.len() as u8;
        let head = [0, 42, 0, 1, 0, 0, 38, 0, length + 3, 2, 0, length];
        let expected = [&head, URL.as_bytes()].concat();
        body.windows(expected.len()).any(|w| w == expected)
    };
    until("the action", || {
        upf.modification_bodies().iter().any(has_redirect)
    })
    .await;
    upf.answer_sessions_with(1);
    until("the gate without it", || gate() == Some((Some(0), None))).await;
    pcf.stop().await.ok();
    std::env::remove_var("PCF_URI");
    drop(upf);
    cancel_gsm_timer_for_test(&r);
    forget_seeded_session(&r);
    chf.stop().await;
}
