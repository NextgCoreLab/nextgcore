//! #2848: `ueInitResReq` through pcfd's real router.

use super::tests::{make_request, sm_create_1541};
use super::*;
use crate::ue_rules;
use serde_json::{json, Value};

const FLOW: &str = "permit out 17 from 192.0.2.1 5004 to assigned";

struct Policy {
    id: String,
    _guard: std::sync::MutexGuard<'static, ()>,
}

impl Drop for Policy {
    fn drop(&mut self) {
        ue_rules::set(Vec::new());
    }
}

impl Policy {
    /// The SM policy of a subscriber with these limits, and an operator who lets UEs ask for
    /// the 5QIs 1 and 9.
    #[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
    async fn new(supi: &str, limits: Value) -> Self {
        let _guard = crate::test_support::CONTEXT_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::test_support::init_context();
        ue_rules::set(vec![1, 9]);
        let (status, body, id) = sm_create_1541(supi, "0", None).await;
        assert_eq!(status, 201, "{body}");
        let policy = Policy { id, _guard };
        policy.change(|s| s.policy_dnn_data = Some(limits));
        policy
    }

    fn change<T>(&self, change: impl FnOnce(&mut crate::context::PcfSess) -> T) -> T {
        let pcf = pcf_self();
        let ctx = pcf.read().unwrap();
        let id = ctx.sess_find_by_sm_policy_id(&self.id).unwrap().id;
        ctx.sess_modify(id, change).unwrap()
    }

    async fn update(&self, body: Value) -> (u16, Value) {
        let path = format!("/npcf-smpolicycontrol/v1/sm-policies/{}/update", self.id);
        let resp = pcf_sbi_request_handler(make_request("POST", &path, Some(body))).await;
        let body = resp.http.content.as_deref().unwrap_or("null");
        (resp.status, serde_json::from_str(body).unwrap())
    }

    /// The answer to a request of the UE.
    async fn asks(&self, request: Value) -> (u16, Value) {
        let triggers = json!(["RES_MO_RE"]);
        let body = json!({ "repPolicyCtrlReqTriggers": triggers, "ueInitResReq": request });
        self.update(body).await
    }

    /// The one PCC rule and its QoS decision in the answer to `request`.
    async fn gets(&self, request: Value) -> (String, Value, Value) {
        let (status, answer) = self.asks(request).await;
        assert_eq!(status, 200, "{answer}");
        let rules = answer["pccRules"].as_object().unwrap();
        let decisions = answer["qosDecs"].as_object().unwrap();
        assert_eq!((rules.len(), decisions.len()), (1, 1), "{answer}");
        let (id, rule) = rules.iter().next().unwrap();
        let qos = decisions.values().next().unwrap();
        (id.clone(), rule.clone(), qos.clone())
    }

    /// The cause of the refusal, which changes nothing.
    async fn refuses(&self, request: Value) -> (u16, String) {
        let before = self.change(|s| s.ue_rules.clone());
        let (status, answer) = self.asks(request).await;
        assert_eq!(self.change(|s| s.ue_rules.clone()), before);
        assert!(answer["pccRules"].is_null(), "{answer}");
        (status, answer["cause"].as_str().unwrap_or_default().into())
    }
}

fn create(five_qi: u8, rate: &str) -> Value {
    json!({
        "ruleOp": "CREATE_PCC_RULE",
        "precedence": 80,
        "packFiltInfo": [{ "packFiltCont": FLOW, "flowDirection": "UPLINK" }],
        "reqQos": { "5qi": five_qi, "gbrUl": rate, "gbrDl": rate },
    })
}

fn denied() -> (u16, String) {
    (403, "POLICY_CONTEXT_DENIED".into())
}

/// Each operation, on a rule of its own.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn each_operation_changes_the_rule_it_names_2848() {
    let limits = json!({ "gbrUl": "10 Mbps", "gbrDl": "10 Mbps" });
    let p = Policy::new("imsi-001010000028481", limits).await;
    let (a, rule, qos) = p.gets(create(1, "2 Mbps")).await;
    assert_eq!(rule["pccRuleId"], json!(a));
    assert_eq!(rule["precedence"], 81, "80 is reserved");
    assert_eq!(rule["refQosData"], json!([qos["qosId"]]));
    let first = &rule["flowInfos"][0];
    assert_eq!(
        (&first["flowDescription"], &first["flowDirection"]),
        (&json!(FLOW), &json!("UPLINK"))
    );
    assert_eq!(
        (&qos["5qi"], &qos["gbrUl"], &qos["maxbrDl"]),
        (&json!(1), &json!("2 Mbps"), &json!("2 Mbps"))
    );
    assert!(qos["arp"]["priorityLevel"].is_u64(), "{qos}");

    let (b, rule, _) = p.gets(create(9, "1 Mbps")).await;
    assert_ne!(a, b);
    assert_eq!(rule["precedence"], 82, "81 is taken");

    let other = "permit out 6 from 192.0.2.2 to assigned";
    let filters =
        |op: &str, info: Value| json!({ "ruleOp": op, "pccRuleId": a, "packFiltInfo": [info] });
    let new = json!({ "packFiltCont": other });
    let add = filters("MODIFY_PCC_RULE_AND_ADD_PACKET_FILTERS", new.clone());
    let (id, rule, qos) = p.gets(add).await;
    assert_eq!(id, a);
    let infos = rule["flowInfos"].as_array().unwrap();
    assert_eq!((infos.len(), &infos[0]), (2, first));
    assert_eq!(
        (&infos[1]["flowDescription"], &infos[1]["flowDirection"]),
        (&json!(other), &json!("BIDIRECTIONAL"))
    );
    assert_ne!(infos[0]["packFiltId"], infos[1]["packFiltId"]);
    assert_eq!(qos["gbrUl"], "2 Mbps", "as it was");

    let named = json!({ "packFiltId": first["packFiltId"] });
    let delete = filters("MODIFY_PCC_RULE_AND_DELETE_PACKET_FILTERS", named.clone());
    let (_, rule, _) = p.gets(delete.clone()).await;
    assert_eq!(rule["flowInfos"], json!([infos[1]]));
    let rejected = (403, "ERROR_TRAFFIC_MAPPING_INFO_REJECTED".to_string());
    assert_eq!(p.refuses(delete).await, rejected, "it is gone");
    let last = json!({ "packFiltId": infos[1]["packFiltId"] });
    let last = filters("MODIFY_PCC_RULE_AND_DELETE_PACKET_FILTERS", last);
    assert_eq!(p.refuses(last).await, rejected, "the last one");

    let replace = filters("MODIFY_PCC_RULE_AND_REPLACE_PACKET_FILTERS", new);
    let (_, rule, _) = p.gets(replace).await;
    assert_eq!(rule["flowInfos"].as_array().unwrap().len(), 1);
    assert_ne!(rule["flowInfos"][0]["packFiltId"], infos[1]["packFiltId"]);

    // From a guaranteed rate to none.
    let mut change = filters(
        "MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS",
        named.clone(),
    );
    change["reqQos"] = json!({ "5qi": 9 });
    let (_, _, qos) = p.gets(change).await;
    assert_eq!(qos["5qi"], 9);
    for rate in ["gbrUl", "gbrDl", "maxbrUl", "maxbrDl"] {
        assert_eq!(
            qos.get(rate),
            Some(&Value::Null),
            "{rate}: the SMF forgets it"
        );
    }

    let delete = filters("DELETE_PCC_RULE", named);
    let (id, rule, qos) = p.gets(delete.clone()).await;
    assert_eq!((id, rule, qos), (a, Value::Null, Value::Null));
    assert_eq!(p.refuses(delete).await, denied());
}

/// What the operator or the subscription does not allow, and what is malformed.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn a_ue_gets_no_more_than_it_may_have_2848() {
    let limits = json!({ "gbrUl": "3 Mbps", "gbrDl": "3 Mbps" });
    let p = Policy::new("imsi-001010000028482", limits).await;
    assert_eq!(p.refuses(create(5, "1 Mbps")).await, denied(), "5QI 5");
    assert_eq!(p.refuses(create(1, "4 Mbps")).await, denied());
    let (a, _, _) = p.gets(create(1, "2 Mbps")).await;
    assert_eq!(
        p.refuses(create(1, "2 Mbps")).await,
        denied(),
        "4 Mbps in all"
    );
    let faster = json!({
        "ruleOp": "MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS",
        "pccRuleId": a, "packFiltInfo": [{ "packFiltId": "x" }],
        "reqQos": { "5qi": 1, "gbrUl": "3 Mbps", "gbrDl": "3 Mbps" },
    });
    p.gets(faster).await;
    p.change(|s| s.policy_dnn_data = None);
    assert_eq!(
        p.refuses(create(1, "1 Kbps")).await,
        denied(),
        "no limit is known"
    );

    let with = |member: &str, value: Value| {
        let mut request = create(9, "1 Mbps");
        request[member] = value;
        request
    };
    let default_rule = format!("PccRule-default-{}", p.id);
    let mut of_the_network = with("pccRuleId", json!(default_rule));
    of_the_network["ruleOp"] = json!("DELETE_PCC_RULE");
    assert_eq!(p.refuses(of_the_network).await, denied());
    for info in [
        json!({ "packFiltCont": "permit out ip" }),
        json!({ "packFiltCont": "deny out ip from any to assigned" }),
        json!({ "packFiltCont": FLOW, "spi": "00000001" }),
        json!({}),
    ] {
        let (status, cause) = p.refuses(with("packFiltInfo", json!([info]))).await;
        assert_eq!(
            (status, &cause[..]),
            (403, "ERROR_TRAFFIC_MAPPING_INFO_REJECTED")
        );
    }
    let sixteen = vec![json!({ "packFiltCont": FLOW }); 16];
    assert_eq!(p.refuses(with("packFiltInfo", json!(sixteen))).await.0, 403);
    for (member, value) in [
        ("ruleOp", json!("DROP")),
        ("ruleOp", Value::Null),
        ("packFiltInfo", json!([])),
        ("precedence", json!("first")),
        ("reqQos", json!({ "5qi": 300 })),
        ("reqQos", json!({})),
    ] {
        let (status, cause) = p.refuses(with(member, value)).await;
        assert_eq!(
            (status, &cause[..]),
            (400, "MANDATORY_IE_INCORRECT"),
            "{member}"
        );
    }

    // After the rules of the network, whatever the UE asks for.
    p.change(|s| {
        let mut sd = crate::nudr_handler::SessionData::local_default();
        sd.pcc_rules = [120, 255]
            .map(|precedence| crate::nudr_handler::PccRule {
                precedence,
                ..Default::default()
            })
            .into();
        s.authorised_session_data = Some(sd);
    });
    let (_, rule, _) = p.gets(with("precedence", json!(1))).await;
    assert_eq!(rule["precedence"], 121);
    assert_eq!(p.refuses(with("precedence", json!(255))).await, denied());

    ue_rules::set(Vec::new());
    assert_eq!(
        p.refuses(create(9, "1 Mbps")).await,
        denied(),
        "the default"
    );
}

/// A rule the SMF could not enforce is not there any more: it does not count, and no later
/// decision brings it back.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // the process-global PCF context is one test's at a time
async fn a_failed_rule_of_a_ue_is_forgotten_2848() {
    let limits = json!({ "gbrUl": "3 Mbps", "gbrDl": "3 Mbps" });
    let p = Policy::new("imsi-001010000028483", limits).await;
    let (a, _, _) = p.gets(create(1, "3 Mbps")).await;
    let report = |status: &str| {
        json!({ "ruleReports": [{ "pccRuleIds": [a], "ruleStatus": status,
            "failureCode": "RES_ALLO_FAIL" }] })
    };
    p.update(report("ACTIVE")).await;
    assert_eq!(
        p.refuses(create(1, "1 Mbps")).await,
        denied(),
        "it is in force"
    );
    p.update(report("INACTIVE")).await;
    let faster = json!({
        "repPolicyCtrlReqTriggers": ["SE_AMBR_CH"],
        "subsSessAmbr": { "uplink": "7 Mbps", "downlink": "7 Mbps" },
    });
    let (status, answer) = p.update(faster).await;
    assert_eq!(status, 200);
    assert!(answer["pccRules"].get(&a).is_none(), "{answer}");
    let (b, _, _) = p.gets(create(1, "3 Mbps")).await;
    assert_ne!(a, b);
}

#[test]
fn the_5qis_a_ue_may_ask_for_are_a_list_2848() {
    let of = |yaml: &str| {
        let root: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        crate::session_ambr_cap::from_config_root(&root).unwrap();
        ue_rules::from_config_root(&root)
    };
    assert_eq!(of("pcf: {}"), Ok(vec![]));
    let policy = |v: &str| of(&format!("pcf: {{ policy: {{ ue_requested_5qis: {v} }} }}"));
    assert_eq!(policy("[1, 9]"), Ok(vec![1, 9]));
    for bad in ["1", "[0]", "[256]", "[\"1\"]"] {
        assert!(
            policy(bad).unwrap_err().contains("ue_requested_5qis"),
            "{bad}"
        );
    }
}
