//! Bodies as in `TS29556_Neasdf_DNSContext.yaml`.

use super::*;
use crate::context::{
    easdf_context_final, easdf_context_init, easdf_self, lock_globals, DnsMissBehavior,
};
use crate::data_network::DataNetwork;
use nextgcore_sbi::message::{SbiRequest, SbiResponse};

/// A pattern of one condition.
fn names_with(operator: &str, text: &str) -> Value {
    json!({ "stringMatchingRule": { "stringMatchingConditions": [
        { "matchingOperator": operator, "matchingString": text }
    ]}})
}

fn query_rule(id: &str, precedence: u32, pattern: Value, actions: Value) -> Value {
    json!({
        "dnsRuleId": id,
        "precedence": precedence,
        "dnsQueryMdtList": { "m": { "mdtId": "m", "fqdnPatternList": [pattern] } },
        "actionList": actions,
    })
}

fn body(rules: Value) -> Value {
    json!({
        "ueIpv4Addr": "10.45.0.2",
        "dnn": "internet",
        "sNssai": { "sst": 1, "sd": "00000a" },
        "notifyUri": "http://smf.example.com:80/dns/1",
        "dnsRules": rules,
    })
}

/// The refusal of a body with `rule` as its only rule.
fn refusal(rule: Value) -> (u16, Option<&'static str>) {
    let refused = read_context(&body(json!({ "r": rule }))).expect_err("refused");
    (refused.status, refused.cause)
}

fn outcome(context: &EasdfDnsContext, name: &str) -> Option<ResolveOutcome> {
    Handling::of(context, name).expect("has rules").outcome()
}

fn resolved(address: &str) -> Option<ResolveOutcome> {
    Some(ResolveOutcome::Resolved(vec![address.into()]))
}

/// The rule with the lowest precedence value that fits is applied, and no other.
#[test]
fn the_lowest_precedence_value_comes_first_3326() {
    let respond = |ip: &str| json!({ "a": { "applyAction": "RESPOND", "respParas": { "easIpv4Addresses": [ip] } } });
    let context = read_context(&body(json!({
        "a": query_rule("1", 200, json!({ "stringMatchingRule": { "stringMatchingConditions": [
            { "matchingOperator": "MATCH_ALL" }] } }),
            json!({ "a": { "applyAction": "FORWARD", "fwdParas": { "dnsServerAddressInfo": {
                "dnsServerAddressList": [{ "ipv4Addr": "192.0.2.53" }, { "ipv6Addr": "2001:db8::53" }]
            }}}})),
        "b": query_rule("2", 20, names_with("ENDS_WITH", ".Example.com."), respond("10.60.0.2")),
        "c": query_rule("3", 10, names_with("FULL_MATCH", "app.example.com"), respond("10.60.0.3")),
        "d": query_rule("4", 5, json!({ "regex": "no\\.[a-z]+|never" }), json!({ "a": { "applyAction": "DISCARD" } })),
    })))
    .expect("read");
    assert_eq!(outcome(&context, "APP.example.com."), resolved("10.60.0.3"));
    assert_eq!(outcome(&context, "www.example.com"), resolved("10.60.0.2"));
    assert_eq!(outcome(&context, "NO.way"), Some(ResolveOutcome::Discard));
    // A regular expression has to take the whole name.
    let servers = ResolveOutcome::ForwardToAny(vec!["192.0.2.53".into(), "2001:db8::53".into()]);
    assert_eq!(outcome(&context, "never.example.net"), Some(servers));
    assert_eq!(
        context.ue_addresses,
        ["10.45.0.2".parse::<IpAddr>().unwrap()]
    );
    let network = DataNetwork::new(Some("internet"), Some((1, Some("00000A"))));
    assert_eq!(Some(context.network), network);
}

#[test]
fn every_matching_operator_3326() {
    let takes = |operator: &str, text: &str, name: &str| {
        let pattern = serde_json::from_value(names_with(operator, text)).expect("pattern");
        Names::read(pattern).expect("read").take(name)
    };
    for (operator, text, yes, no) in [
        ("FULL_MATCH", "a.b", "a.b", "x.a.b"),
        ("STARTS_WITH", "a.", "a.b", "b.a"),
        ("NOT_START_WITH", "a.", "b.a", "a.b"),
        ("ENDS_WITH", ".b", "a.b", "a.c"),
        ("NOT_END_WITH", ".b", "a.c", "a.b"),
        ("CONTAINS", "dg", "edge.a", "a.b"),
        ("NOT_CONTAIN", "dg", "a.b", "edge.a"),
    ] {
        assert!(takes(operator, text, yes), "{operator} takes {yes}");
        assert!(!takes(operator, text, no), "{operator} leaves {no}");
    }
    // All conditions of a rule have to hold.
    let both = json!({ "stringMatchingRule": { "stringMatchingConditions": [
        { "matchingOperator": "STARTS_WITH", "matchingString": "a." },
        { "matchingOperator": "ENDS_WITH", "matchingString": ".z" },
    ]}});
    let both = Names::read(serde_json::from_value(both).unwrap()).unwrap();
    assert!(both.take("a.z") && !both.take("a.b") && !both.take("b.z"));
}

/// What this EASDF cannot do is refused and not stored without effect.
#[test]
fn a_rule_that_is_not_served_is_refused_3326() {
    let any = || names_with("CONTAINS", "a");
    let action = |a: Value| query_rule("1", 1, any(), json!({ "a": a }));
    let with = |member: &str, value: Value| {
        let mut rule = action(json!({ "applyAction": "FORWARD" }));
        rule[member] = value;
        rule
    };
    let not_implemented = [
        action(json!({ "applyAction": "SEND_ANOTHER_DNS_QUERY" })),
        action(json!({ "applyAction": "SOMETHING_NEW" })),
        action(
            json!({ "applyAction": "FORWARD", "fwdParas": { "ecsOptionInfo": {
            "baseDnsAitId": { "baseDnsPatternUri": "http://a/b", "aitId": "1" } } } }),
        ),
        json!({ "dnsMsgId": "7", "actionList": { "a": { "applyAction": "REPORT" } } }),
        with("baseDnsQueryMdtList", json!([])),
        with(
            "dnsQueryMdtList",
            json!({ "m": { "mdtId": "m", "sourceIpv4Addr": "10.45.0.3" } }),
        ),
    ];
    for rule in not_implemented {
        assert_eq!(refusal(rule.clone()), (501, None), "{rule}");
    }

    let incorrect = [
        with("dnsMsgId", json!("7")),
        json!({ "dnsMsgId": "7", "actionList": { "a": { "applyAction": "BUFFER" } } }),
        action(
            json!({ "applyAction": "FORWARD", "fwdParas": { "ecsOptionInfo": { "ecsOption": {
            "sourcePrefixLength": 33, "ipAddr": { "ipv4Addr": "10.1.0.0" } } } } }),
        ),
        with("actionList", json!({})),
        with("dnsQueryMdtList", json!({})),
        with("dnsRspMdtList", json!({ "m": { "mdtId": "m" } })),
        with(
            "actionList",
            json!({ "a": { "applyAction": "FORWARD" }, "b": { "applyAction": "DISCARD" } }),
        ),
        action(
            json!({ "applyAction": "FORWARD", "fwdParas": { "dnsServerAddressInfo": {
            "dnsServerAddressList": [{ "ipv4Addr": "0.0.0.0" }] } } }),
        ),
        query_rule(
            "1",
            1,
            json!({ "regex": "a)|(b" }),
            json!({ "a": { "applyAction": "DISCARD" } }),
        ),
        query_rule(
            "1",
            1,
            json!({ "regex": "(a{1000}){1000}" }),
            json!({ "a": { "applyAction": "DISCARD" } }),
        ),
        query_rule(
            "1",
            1,
            names_with("CONTAINS", ""),
            json!({ "a": { "applyAction": "DISCARD" } }),
        ),
    ];
    for rule in incorrect {
        assert_eq!(
            refusal(rule.clone()),
            (400, Some("OPTIONAL_IE_INCORRECT")),
            "{rule}"
        );
    }
    let missing = (400, Some("MANDATORY_IE_MISSING"));
    assert_eq!(refusal(with("precedence", Value::Null)), missing);
    assert_eq!(refusal(with("dnsRuleId", Value::Null)), missing);
    assert_eq!(
        refusal(action(json!({ "applyAction": "RESPOND" }))),
        missing
    );
}

#[test]
fn the_mandatory_members_of_a_context_3326() {
    let forward = json!({ "a": { "applyAction": "FORWARD" } });
    let good = body(json!({ "r": query_rule("1", 1, names_with("CONTAINS", "a"), forward) }));
    read_context(&good).expect("read");
    let without = |member: &str| {
        let mut body = good.clone();
        body.as_object_mut().unwrap().remove(member);
        body
    };
    for member in ["dnn", "sNssai", "dnsRules", "ueIpv4Addr"] {
        let refused = read_context(&without(member)).expect_err(member);
        assert_eq!(refused.cause, Some("MANDATORY_IE_MISSING"), "{member}");
    }
    // Only REPORT needs the address for reports.
    read_context(&without("notifyUri")).expect("no report");
    let mut reporting = without("notifyUri");
    reporting["dnsRules"]["r"]["actionList"]["b"] = json!({ "applyAction": "REPORT" });
    assert_eq!(read_context(&reporting).unwrap_err().status, 400);

    let mut twice = good.clone();
    twice["dnsRules"]["s"] = twice["dnsRules"]["r"].clone();
    assert!(read_context(&twice).is_err(), "one dnsRuleId for two rules");
    // The address is not known yet: such a context matches no query.
    let mut later = good.clone();
    later["ueIpv4Addr"] = json!("0.0.0.0");
    assert!(read_context(&later).expect("read").ue_addresses.is_empty());
}

#[test]
fn a_response_is_matched_by_name_and_address_3326() {
    let template = |ranges: Value| {
        let mut mdt = json!({ "mdtId": "m", "fqdnPatternList": [names_with("ENDS_WITH", ".a")] });
        for (member, value) in ranges.as_object().unwrap() {
            mdt[member] = value.clone();
        }
        response_template(serde_json::from_value(mdt).unwrap())
    };
    let ip = |a: &str| vec![a.parse::<IpAddr>().unwrap()];
    let both = template(json!({
        "easIpv4AddrRanges": [{ "start": "10.60.0.0", "end": "10.60.0.255" }],
        "easIpv6PrefixRanges": [{ "start": "2001:db8:1::/48", "end": "2001:db8:2::/48" }],
    }))
    .expect("read");
    assert!(both.fits("x.a", &ip("10.60.0.255")));
    assert!(both.fits("x.a", &ip("2001:db8:2:ffff::1")));
    assert!(!both.fits("x.b", &ip("10.60.0.1")), "the name counts too");
    assert!(!both.fits("x.a", &ip("10.60.1.0")));
    assert!(!both.fits("x.a", &ip("2001:db8:3::1")));
    assert!(!both.fits("x.a", &[]));
    assert!(template(json!({})).expect("read").fits("x.a", &[]));

    let backwards = json!({ "easIpv4AddrRanges": [{ "start": "10.60.0.2", "end": "10.60.0.1" }] });
    assert_eq!(template(backwards).unwrap_err().status, 400);
    let server = json!({ "dnsServerSrcAddrList": [{ "ipv4Addr": "192.0.2.53" }] });
    assert_eq!(template(server).unwrap_err().status, 501);
    assert_eq!(prefix_bounds("::/0").unwrap().1, Ipv6Addr::from(u128::MAX));
    assert!(prefix_bounds("2001:db8::/129").is_err());
}

const CONTEXTS: &str = "/neasdf-dnscontext/v1/dns-contexts";

async fn call(request: SbiRequest, body: &Value) -> SbiResponse {
    let request = request.with_json_body(body).expect("json");
    crate::easdf_sbi_request_handler(request).await
}

fn fresh_easdf() {
    nextgcore_sbi::security::set_sbi_profile_override(nextgcore_sbi::security::SbiProfile::Dev);
    easdf_context_final();
    easdf_context_init(64);
    if let Ok(mut c) = easdf_self().write() {
        c.set_dns_config(Vec::new(), DnsMissBehavior::NxDomain);
        c.set_dns_security(vec!["ADEAAgAA".into()]);
        c.set_dns_addresses(vec![
            ("10.0.0.1".parse().unwrap(), DataNetwork::default()),
            ("2001:db8::1".parse().unwrap(), DataNetwork::default()),
            (
                "10.0.0.2".parse().unwrap(),
                DataNetwork::new(Some("corp"), None).unwrap(),
            ),
        ]);
    }
}

/// Create, replace and modify over the API, with the answers of TS 29.556.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_standard_smf_creates_and_updates_a_context_3326() {
    let _g = lock_globals();
    fresh_easdf();
    let respond = |ip: &str| json!({ "a": { "applyAction": "RESPOND", "respParas": { "easIpv4Addresses": [ip] } } });
    let mut context = body(
        json!({ "r": query_rule("1", 1, names_with("ENDS_WITH", ".a"), respond("10.60.0.1")) }),
    );
    context["supportedFeatures"] = json!("7");
    let created = call(SbiRequest::post(CONTEXTS), &context).await;
    assert_eq!(created.status, 201);
    let answer: Value = serde_json::from_str(created.http.content.as_deref().unwrap()).unwrap();
    assert_eq!(
        answer,
        json!({
            "easdfIpv4Addr": "10.0.0.1",
            "easdfIpv6Addr": "2001:db8::1",
            "dnsSecurityInfo": ["ADEAAgAA"],
            "supportedFeatures": "1",
        })
    );
    let location = created
        .http
        .get_header("location")
        .expect("Location")
        .clone();
    let id = location.rsplit('/').next().unwrap().to_string();
    let answer_for = |name: &str| {
        let easdf = easdf_self();
        let c = easdf.read().unwrap();
        c.resolve_in_context(&id, name).0
    };
    assert_eq!(Some(answer_for("x.a")), resolved("10.60.0.1"));
    assert_eq!(answer_for("x.b"), ResolveOutcome::Miss);

    // The data network of the session has its own DNS server address.
    let mut corp = context.clone();
    corp["dnn"] = json!("corp");
    let created = call(SbiRequest::post(CONTEXTS), &corp).await;
    let answer: Value = serde_json::from_str(created.http.content.as_deref().unwrap()).unwrap();
    assert_eq!(answer["easdfIpv4Addr"], "10.0.0.2");

    context["dnsRules"]["r"]["actionList"] = respond("10.60.0.2");
    let replaced = call(SbiRequest::put(location.clone()), &context).await;
    assert_eq!(replaced.status, 204);
    assert_eq!(Some(answer_for("x.a")), resolved("10.60.0.2"));

    let patch = json!([
        { "op": "add", "path": "/dnsRules/s",
          "value": query_rule("2", 2, names_with("ENDS_WITH", ".b"), respond("10.60.0.3")) },
    ]);
    let patched = call(SbiRequest::patch(location.clone()), &patch).await;
    assert_eq!(patched.status, 204);
    assert_eq!(Some(answer_for("x.a")), resolved("10.60.0.2"));
    assert_eq!(Some(answer_for("x.b")), resolved("10.60.0.3"));

    // A patch that ends in a context that is not served changes nothing.
    let bad = json!([
        { "op": "remove", "path": "/dnsRules/s" },
        { "op": "replace", "path": "/dnsRules/r/actionList/a/applyAction",
          "value": "SEND_ANOTHER_DNS_QUERY" },
    ]);
    let refused = call(SbiRequest::patch(location.clone()), &bad).await;
    assert_eq!(refused.status, 501);
    let nowhere = json!([{ "op": "remove", "path": "/dnsRules/none" }]);
    let refused = call(SbiRequest::patch(location), &nowhere).await;
    assert_eq!(refused.status, 400);
    assert_eq!(Some(answer_for("x.b")), resolved("10.60.0.3"));

    let unknown = call(SbiRequest::patch(format!("{CONTEXTS}/none")), &patch).await;
    assert_eq!(unknown.status, 404);
    assert!(unknown
        .http
        .content
        .unwrap()
        .contains("DNS_CONTEXT_NOT_FOUND"));
    easdf_context_final();
}

/// With `reportingOnceInd` one report is sent, also after an update, until a reset asks for
/// one more. The reset is not kept: the next update does not reset again.
#[test]
fn reporting_once_survives_an_update_and_can_be_reset_3326() {
    let _g = lock_globals();
    fresh_easdf();
    let context = |reset: bool| {
        let report = json!({ "a": { "applyAction": "REPORT", "reportingOnceInd": true,
            "resetReportingOnceInd": reset } });
        let rule = query_rule("1", 1, names_with("ENDS_WITH", ".a"), report);
        read_context(&body(json!({ "r": rule }))).expect("read")
    };
    let first = context(false);
    let id = first.id.clone();
    let easdf = easdf_self();
    let c = easdf.read().unwrap();
    c.dns_context_insert(first).expect("insert");
    let reports = || {
        let handling = c.dns_handling(&id, "x.a").expect("rules");
        let rule = handling.rules.first(false, "x.a", &[]).expect("fits");
        handling.rules.rules[rule].report_now()
    };
    assert!(reports());
    assert!(!reports());
    assert_eq!(c.dns_context_replace(&id, context(false)), Ok(true));
    assert!(!reports(), "an update alone does not reset");
    assert_eq!(c.dns_context_replace(&id, context(true)), Ok(true));
    let stored = c.dns_context_find(&id).unwrap().raw;
    assert!(!stored.contains("resetReportingOnceInd"), "{stored}");
    assert!(reports());
    assert!(!reports());
}

/// A context whose queries for `*.a` are held, and the id that it has.
async fn context_that_holds() -> String {
    let buffer = json!({ "a": { "applyAction": "BUFFER" } });
    let rules = json!({ "r": query_rule("1", 1, names_with("ENDS_WITH", ".a"), buffer) });
    let created = call(SbiRequest::post(CONTEXTS), &body(rules)).await;
    assert_eq!(created.status, 201);
    let location = created.http.get_header("Location").cloned().unwrap();
    location.rsplit('/').next().unwrap().to_string()
}

/// A query for `x.a` that is held, until its outcome.
async fn held_query(id: &str) -> tokio::task::JoinHandle<Option<ResolveOutcome>> {
    let (mut handling, held) = {
        let easdf = easdf_self();
        let c = easdf.read().unwrap();
        let held = c.dns_context_find(id).unwrap().held;
        (c.dns_handling(id, "X.a.").expect("rules"), held)
    };
    let before = held.count();
    let task = tokio::spawn(async move {
        assert!(handling.on_query().await);
        handling.outcome()
    });
    for _ in 0..200 {
        if held.count() > before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    task
}

async fn patch(id: &str, patch: Value) -> u16 {
    let request = SbiRequest::patch(format!("{CONTEXTS}/{id}"));
    call(request, &patch).await.status
}

/// A one-time rule ends the wait of its message and of no other, and is not stored. An unknown
/// `dnsMsgId` is refused, and then no message is told anything (§5.2.3.2.4).
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_one_time_rule_decides_on_a_held_message_3330() {
    let _g = lock_globals();
    fresh_easdf();
    let id = context_that_holds().await;
    let first = held_query(&id).await;
    let second = held_query(&id).await;
    let one_time =
        |msg: &str, action: Value| json!({ "dnsMsgId": msg, "actionList": { "a": action } });
    let respond = json!({ "applyAction": "RESPOND",
        "respParas": { "easIpv4Addresses": ["10.60.0.7"] } });
    let add = |key: &str, rule: Value| json!({ "op": "add", "path": format!("/dnsRules/{key}"), "value": rule });

    let unknown = json!([
        add("t", one_time("1", respond.clone())),
        add("u", one_time("9", respond.clone()))
    ]);
    assert_eq!(patch(&id, unknown).await, 400);
    let twice = json!([
        add("t", one_time("1", respond.clone())),
        add("u", one_time("1", respond.clone()))
    ]);
    assert_eq!(patch(&id, twice).await, 400);

    let decided = json!([add("t", one_time("1", respond.clone()))]);
    assert_eq!(patch(&id, decided.clone()).await, 204);
    assert_eq!(first.await.unwrap(), resolved("10.60.0.7"));
    // It is gone, and so is its message.
    assert_eq!(patch(&id, decided).await, 400);
    assert!(!second.is_finished());

    let discard = json!([add("t", one_time("2", json!({ "applyAction": "DISCARD" })))]);
    assert_eq!(patch(&id, discard).await, 204);
    assert_eq!(second.await.unwrap(), Some(ResolveOutcome::Discard));
    let stored = {
        let easdf = easdf_self();
        let context = easdf.read().unwrap().dns_context_find(&id).unwrap();
        context.raw
    };
    assert!(!stored.contains("dnsMsgId"), "{stored}");

    // A new context has no message that waits.
    let mut new = body(json!({ "r": one_time("1", respond.clone()) }));
    let refused = call(SbiRequest::post(CONTEXTS), &new).await;
    assert_eq!(refused.status, 400);
    new["dnsRules"]["s"] = query_rule(
        "1",
        1,
        names_with("ENDS_WITH", ".a"),
        json!({ "a": respond }),
    );
    let refused = call(SbiRequest::post(CONTEXTS), &new).await;
    assert_eq!(refused.status, 400);
    easdf_context_final();
}

/// A change of the actions of the rule is for the messages that wait, too (§5.2.3.4.1). One
/// that changes something else is not, and the end of the session ends the wait.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_change_of_the_rule_ends_the_wait_3330() {
    let _g = lock_globals();
    fresh_easdf();
    let id = context_that_holds().await;
    let (first, second) = (held_query(&id).await, held_query(&id).await);
    let other = json!([{ "op": "replace", "path": "/notifyUri", "value": "http://smf:80/2" }]);
    assert_eq!(patch(&id, other).await, 204);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!first.is_finished() && !second.is_finished());

    let forward = json!([{ "op": "replace", "path": "/dnsRules/r/actionList/a", "value": {
        "applyAction": "FORWARD", "fwdParas": { "dnsServerAddressInfo": {
            "dnsServerAddressList": [{ "ipv4Addr": "192.0.2.53" }] } } } }]);
    assert_eq!(patch(&id, forward).await, 204);
    let server = Some(ResolveOutcome::ForwardToAny(vec!["192.0.2.53".into()]));
    assert_eq!(first.await.unwrap(), server);
    assert_eq!(second.await.unwrap(), server);

    let id = context_that_holds().await;
    let waiting = held_query(&id).await;
    let gone = call(SbiRequest::delete(format!("{CONTEXTS}/{id}")), &Value::Null).await;
    assert_eq!(gone.status, 204);
    assert_eq!(waiting.await.unwrap(), Some(ResolveOutcome::Discard));
    easdf_context_final();
}

/// Without a word from the SMF a message goes on as without its rule, after the time limit and
/// above the number limit.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_held_message_does_not_wait_for_ever_3330() {
    let _g = lock_globals();
    fresh_easdf();
    let wait = |ms| {
        let wait = std::time::Duration::from_millis(ms);
        easdf_self().write().unwrap().set_buffer_wait(wait);
    };
    let id = context_that_holds().await;
    let held = {
        let easdf = easdf_self();
        let context = easdf.read().unwrap().dns_context_find(&id).unwrap();
        context.held
    };
    let mut waiting = Vec::new();
    for _ in 0..32 {
        waiting.push(held_query(&id).await);
    }
    assert_eq!(held.count(), 32);
    let handling = || {
        easdf_self()
            .read()
            .unwrap()
            .dns_handling(&id, "x.a")
            .unwrap()
    };
    let mut above = handling();
    let at_once = std::time::Duration::from_millis(500);
    let ended = tokio::time::timeout(at_once, above.on_query()).await;
    assert_eq!(ended, Ok(true));
    assert_eq!(above.outcome(), None);

    // A query that is given up does not keep its place.
    for task in waiting {
        task.abort();
        let _ = task.await;
    }
    assert_eq!(held.count(), 0);

    wait(50);
    let mut late = handling();
    let ended = tokio::time::timeout(at_once, late.on_query()).await;
    assert_eq!(ended, Ok(true));
    assert_eq!(late.outcome(), None);
    assert_eq!(held.count(), 0);
    easdf_context_final();
}
