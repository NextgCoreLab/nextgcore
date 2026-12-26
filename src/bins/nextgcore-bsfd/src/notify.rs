//! What a subscription is told about PDU session bindings (TS 29.521 §4.2.8.2), and
//! the notifications that wait to be sent.
//!
//! The binding table writes down each change under its own lock ([`SessionChange`]),
//! with what else was there for the same S-NSSAI and DNN. So of two registrations at
//! the same time exactly one is the first one, and the changes are told in the order
//! in which they happened (#3014). Each subscription has its own queue, sent one by
//! one: a consumer never gets the end of a combination before its begin.

use std::collections::{HashMap, VecDeque};

use serde_json::{json, Value};

use crate::context::{BsfSess, BsfSubscription, SNssai};

pub const SESSION_REGISTERED: &str = "PCF_PDU_SESSION_BINDING_REGISTRATION";
pub const SESSION_DEREGISTERED: &str = "PCF_PDU_SESSION_BINDING_DEREGISTRATION";
pub const UE_REGISTERED: &str = "PCF_UE_BINDING_REGISTRATION";
pub const UE_DEREGISTERED: &str = "PCF_UE_BINDING_DEREGISTRATION";
pub const COMBINATION_REGISTERED: &str = "SNSSAI_DNN_BINDING_REGISTRATION";
pub const COMBINATION_DEREGISTERED: &str = "SNSSAI_DNN_BINDING_DEREGISTRATION";

/// The values of `BsfEvent` that the BSF reports: all of Table 5.6.3.5-1.
pub const EVENTS: &[&str] = &[
    SESSION_REGISTERED,
    SESSION_DEREGISTERED,
    UE_REGISTERED,
    UE_DEREGISTERED,
    COMBINATION_REGISTERED,
    COMBINATION_DEREGISTERED,
];

/// Whether `event` is about PDU sessions, so that its subscription needs an S-NSSAI
/// and DNN pair (TS 29.521 §4.2.6.2).
pub fn needs_pair(event: &str) -> bool {
    [
        SESSION_REGISTERED,
        SESSION_DEREGISTERED,
        COMBINATION_REGISTERED,
        COMBINATION_DEREGISTERED,
    ]
    .contains(&event)
}

/// `SnssaiDnnPair` (TS 29.521 §5.6.2.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnssaiDnnPair {
    pub snssai: SNssai,
    pub dnn: String,
}

impl SnssaiDnnPair {
    /// The pair in `v`, or what is wrong with it.
    pub fn parse(v: &Value) -> Result<Self, &'static str> {
        let sst = v["snssai"]["sst"].as_u64();
        let sst = sst.and_then(|sst| u8::try_from(sst).ok());
        let sst = sst.ok_or("snssai.sst")?;
        let sd = match &v["snssai"]["sd"] {
            Value::Null => None,
            Value::String(sd) if sd.len() == 6 && sd.bytes().all(|b| b.is_ascii_hexdigit()) => {
                u32::from_str_radix(sd, 16).ok()
            }
            _ => return Err("snssai.sd"),
        };
        let dnn = v["dnn"].as_str().filter(|dnn| !dnn.is_empty());
        Ok(Self {
            snssai: SNssai::new(sst, sd),
            dnn: dnn.ok_or("dnn")?.to_string(),
        })
    }

    /// Whether `sess` is one of this pair. The DNN is compared as received, without
    /// adding or removing an operator identifier (Table 5.6.2.12-1, NOTE).
    pub fn is_of(&self, sess: &BsfSess) -> bool {
        self.snssai.is_same(&sess.s_nssai)
            && sess
                .dnn
                .as_deref()
                .is_some_and(|dnn| dnn.eq_ignore_ascii_case(&self.dnn))
    }

    fn json(&self) -> Value {
        json!({ "snssai": self.snssai.json(), "dnn": self.dnn })
    }
}

/// A PDU session binding at one end of a change, and the `gpsi` of each other binding
/// of the same SUPI, S-NSSAI and DNN at that moment.
#[derive(Debug, Clone)]
pub struct Side {
    pub sess: BsfSess,
    pub others: Vec<Option<String>>,
}

/// A PDU session binding that was made (`is`), went away (`was`), or changed its
/// SUPI, GPSI, S-NSSAI or DNN (both).
#[derive(Debug, Clone)]
pub struct SessionChange {
    pub was: Option<Side>,
    pub is: Option<Side>,
}

impl SessionChange {
    /// The `eventNotifs` for `sub`; empty when it did not ask about this.
    pub fn events_for<'a>(&'a self, sub: &'a BsfSubscription, now_secs: u64) -> Vec<Value> {
        let seen = |side: &'a Side| {
            let pair = sub.pair_of(&side.sess)?;
            // The first or the last one, as far as this subscription can see.
            let alone = !side.others.iter().any(|g| sub.is_for_gpsi(g.as_deref()));
            Some((&side.sess, pair, alone))
        };
        let (was, is) = (
            self.was.as_ref().and_then(seen),
            self.is.as_ref().and_then(seen),
        );
        if let (Some((_, was, _)), Some((_, is, _))) = (&was, &is) {
            if was == is {
                return Vec::new();
            }
        }
        let was = was.map(|side| (SESSION_DEREGISTERED, COMBINATION_DEREGISTERED, side));
        let is = is.map(|side| (SESSION_REGISTERED, COMBINATION_REGISTERED, side));
        let mut events = Vec::new();
        for (session, combination, (sess, pair, alone)) in was.into_iter().chain(is) {
            let wants = |event| sub.wants(event, sess.supi.as_deref(), now_secs);
            if wants(session) {
                events.push(session_event(session, sess));
            }
            if alone && wants(combination) {
                events.push(combination_event(combination, &[pair]));
            }
        }
        events
    }
}

/// The registration events for the bindings that are there when a subscription is made
/// (TS 29.521 §4.2.6.2). `sessions` are those of its SUPI.
pub fn known_sessions(sub: &BsfSubscription, sessions: &[BsfSess], now_secs: u64) -> Vec<Value> {
    let wants = |event| sub.wants(event, Some(&sub.supi), now_secs);
    let mine = sessions.iter().filter(|s| sub.pair_of(s).is_some());
    let mut events = Vec::new();
    if wants(SESSION_REGISTERED) {
        let live = mine.clone().filter(|s| !s.is_expired(now_secs as i64));
        events.extend(live.map(|s| session_event(SESSION_REGISTERED, s)));
    }
    if wants(COMBINATION_REGISTERED) {
        // One that has expired still counts until it is taken out of the table: only
        // then the end of its combination is told.
        let mut pairs: Vec<&SnssaiDnnPair> = Vec::new();
        for pair in mine.filter_map(|s| sub.pair_of(s)) {
            if !pairs.contains(&pair) {
                pairs.push(pair);
            }
        }
        if !pairs.is_empty() {
            events.push(combination_event(COMBINATION_REGISTERED, &pairs));
        }
    }
    events
}

fn combination_event(event: &str, pairs: &[&SnssaiDnnPair]) -> Value {
    let pairs: Vec<Value> = pairs.iter().map(|p| p.json()).collect();
    json!({ "event": event, "matchSnssaiDnns": pairs })
}

/// An event with the binding it is about (`PcfForPduSessionInfo`). Only what the BSF
/// holds is in it, so a consumer can tell "no FQDN" from "not known" (#3015).
fn session_event(event: &str, sess: &BsfSess) -> Value {
    let mut info = serde_json::Map::new();
    let texts = [
        ("dnn", &sess.dnn),
        ("pcfFqdn", &sess.pcf_fqdn),
        ("ipv4Addr", &sess.ipv4addr_string),
        ("ipDomain", &sess.ip_domain),
    ];
    for (name, value) in texts {
        if let Some(value) = value {
            info.insert(name.to_string(), json!(value));
        }
    }
    info.insert("snssai".to_string(), sess.s_nssai.json());
    if let Some(prefix) = &sess.ipv6prefix_string {
        info.insert("ipv6Prefixes".to_string(), json!([prefix]));
    }
    if let Some(mac) = &sess.mac_addr48 {
        info.insert("macAddrs".to_string(), json!([mac]));
    }
    crate::insert_pcf(
        &mut info,
        &sess.pcf_ip,
        [&sess.pcf_id, &sess.pcf_set_id, &sess.bind_level],
    );
    json!({ "event": event, "pcfForPduSessInfos": [info] })
}

/// The `eventNotifs` that wait, by subscription. A subscription is in here as long as
/// a task sends its notifications.
#[derive(Default)]
pub struct Outbox(HashMap<String, VecDeque<Vec<Value>>>);

impl Outbox {
    /// Queue one notification. `true`: nobody sends for `sub_id` yet, the caller has
    /// to start a task that does.
    #[must_use]
    pub fn push(&mut self, sub_id: &str, events: Vec<Value>) -> bool {
        if let Some(queue) = self.0.get_mut(sub_id) {
            queue.push_back(events);
            return false;
        }
        self.0.insert(sub_id.to_string(), VecDeque::from([events]));
        true
    }

    /// The next notification of `sub_id`. `None` ends its task.
    pub fn next(&mut self, sub_id: &str) -> Option<Vec<Value>> {
        let next = self.0.get_mut(sub_id)?.pop_front();
        if next.is_none() {
            self.0.remove(sub_id);
        }
        next
    }

    pub fn clear(&mut self, sub_id: &str) {
        self.0.remove(sub_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::BsfContext;

    const SUPI: &str = "imsi-001010000003014";

    fn subscription() -> BsfSubscription {
        BsfSubscription {
            sub_id: "s-1".to_string(),
            supi: SUPI.to_string(),
            events: EVENTS.iter().map(|e| e.to_string()).collect(),
            pairs: vec![SnssaiDnnPair {
                snssai: SNssai::new(1, None),
                dnn: "internet".to_string(),
            }],
            ..Default::default()
        }
    }

    fn session(ipv4: &str) -> BsfSess {
        let mut sess = BsfContext::sess_of_addresses(Some(ipv4), None, None).unwrap();
        sess.supi = Some(SUPI.to_string());
        sess.dnn = Some("internet".to_string());
        // The same slice as in the subscription: "no SD".
        sess.s_nssai = SNssai::new(1, Some(0xFF_FFFF));
        sess
    }

    fn add(ctx: &BsfContext, sess: BsfSess) -> BsfSess {
        ctx.sess_add_same_pcf(sess, None, 0).unwrap().unwrap()
    }

    /// The names of the events that wait.
    fn waiting(ctx: &BsfContext) -> Vec<String> {
        let _ = ctx.queue_session_events();
        let mut events = Vec::new();
        while let Some((_, more)) = ctx.next_notification("s-1") {
            events.extend(
                more.iter()
                    .map(|e| e["event"].as_str().unwrap().to_string()),
            );
        }
        events
    }

    #[test]
    fn stored_bindings_count_after_a_restart_3014() {
        let ctx = BsfContext::new();
        let mut stored = session("10.18.0.1");
        stored.id = 7;
        ctx.install_loaded_binding(stored);
        assert!(ctx.subscription_add(subscription()));
        // It was told in the answer, not as something new.
        let (sessions, _) = ctx.bindings_of(SUPI);
        let known = known_sessions(&subscription(), &sessions, 0);
        let names: Vec<&str> = known.iter().map(|e| e["event"].as_str().unwrap()).collect();
        assert_eq!(names, [SESSION_REGISTERED, COMBINATION_REGISTERED]);
        assert!(waiting(&ctx).is_empty());

        let new = add(&ctx, session("10.18.0.2"));
        assert_eq!(waiting(&ctx), [SESSION_REGISTERED], "not the first one");
        ctx.sess_remove(new.id);
        assert_eq!(waiting(&ctx), [SESSION_DEREGISTERED], "not the last one");
        ctx.sess_remove(7);
        assert_eq!(
            waiting(&ctx),
            [SESSION_DEREGISTERED, COMBINATION_DEREGISTERED]
        );
    }

    /// A binding that has expired is in use until it is taken out of the table, for a
    /// new subscription, for the next session and for the end.
    #[test]
    fn an_expired_binding_ends_its_combination_once_3014() {
        let ctx = BsfContext::new();
        assert!(ctx.subscription_add(subscription()));
        let mut old = session("10.18.1.1");
        old.expiry = Some("1970-01-01T00:00:10Z".to_string());
        old.expiry_epoch = Some(10);
        add(&ctx, old.clone());
        let begin = [SESSION_REGISTERED, COMBINATION_REGISTERED];
        assert_eq!(waiting(&ctx), begin);

        let (sessions, _) = ctx.bindings_of(SUPI);
        let known = known_sessions(&subscription(), &sessions, 20);
        assert_eq!(known.len(), 1);
        assert_eq!(known[0]["event"], COMBINATION_REGISTERED);

        let new = add(&ctx, session("10.18.1.2"));
        assert_eq!(ctx.sweep_expired(20).len(), 1);
        assert_eq!(waiting(&ctx), [SESSION_REGISTERED, SESSION_DEREGISTERED]);
        ctx.sess_remove(new.id);
        let end = [SESSION_DEREGISTERED, COMBINATION_DEREGISTERED];
        assert_eq!(waiting(&ctx), end);
        add(&ctx, old);
        ctx.sweep_expired(20);
        assert_eq!(waiting(&ctx), [begin, end].concat());
    }

    /// The subscription that is gone takes with it what waited.
    #[test]
    fn nothing_waits_for_a_subscription_that_is_gone_3014() {
        let ctx = BsfContext::new();
        assert!(ctx.subscription_add(subscription()));
        add(&ctx, session("10.18.2.1"));
        assert_eq!(
            ctx.queue_session_events(),
            ["s-1"],
            "a task is to be started"
        );
        add(&ctx, session("10.18.2.2"));
        assert!(ctx.queue_session_events().is_empty(), "it runs");
        assert!(ctx.next_notification("s-1").is_some());
        ctx.subscription_remove("s-1");
        assert!(ctx.next_notification("s-1").is_none());
        // Without a subscription nothing is written down.
        add(&ctx, session("10.18.2.3"));
        assert!(ctx.subscription_add(subscription()));
        assert!(waiting(&ctx).is_empty());
    }
}
