//! Which application data a reader or a subscriber asks for (TS 29.519 §6.2, §6.4.2.12).
//!
//! The query parameters of a collection and the members of a `DataFilter` ask the same
//! thing of a document, so both are read into conditions. A document answers when it
//! meets every one of them, and it meets one when it holds one of the values named in it.

use serde_json::Value;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The document collections under `/application-data`, without the UE ID mappings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataSet {
    Pfd,
    Influence,
    BdtPolicy,
    Iptv,
    ServiceParameter,
    AmInfluence,
    AfQos,
    EasDeployment,
}

impl DataSet {
    /// The data set at `/application-data/{name}`.
    pub fn from_path(name: &str) -> Option<Self> {
        Some(match name {
            "pfds" => Self::Pfd,
            "influenceData" => Self::Influence,
            "bdtPolicyData" => Self::BdtPolicy,
            "iptvConfigData" => Self::Iptv,
            "serviceParamData" => Self::ServiceParameter,
            "am-influence-data" => Self::AmInfluence,
            "af-qos-data-sets" => Self::AfQos,
            "eas-deploy-data" => Self::EasDeployment,
            _ => return None,
        })
    }

    /// Its `DataInd` (§6.4.3.3) and its member of an `ApplicationDataChangeNotif`
    /// (§6.4.2.11). Traffic influence data has subscriptions of its own, and the EAS
    /// deployment information has neither a `DataInd` nor a member.
    pub fn reported_as(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Pfd => Some(("PFD", "pfdData")),
            Self::BdtPolicy => Some(("BDT", "bdtPolicyData")),
            Self::Iptv => Some(("IPTV", "iptvConfigData")),
            Self::ServiceParameter => Some(("SVC_PARAM", "serParamData")),
            Self::AmInfluence => Some(("AM", "amInfluData")),
            Self::AfQos => Some(("REQ_QOS", "afReqQosData")),
            Self::Influence | Self::EasDeployment => None,
        }
    }

    /// The query parameters of the collection, but for `supp-feat`.
    fn parameters(self) -> &'static [(&'static str, Param)] {
        use Param::*;
        match self {
            Self::Pfd => &[("appId", Ids)],
            Self::Influence => &[
                ("influence-Ids", Ids),
                ("dnns", Dnns),
                ("snssais", Snssais),
                ("internal-Group-Ids", Groups),
                ("internal-group-ids-Add", AllGroups),
                ("subscriber-categories", AllCategories),
                ("supis", Supis),
            ],
            Self::BdtPolicy => &[
                ("bdt-policy-ids", Ids),
                ("internal-group-ids", Groups),
                ("supis", Supis),
            ],
            Self::Iptv => &[
                ("config-ids", Ids),
                ("dnns", Dnns),
                ("snssais", Snssais),
                ("supis", Supis),
                ("inter-group-ids", Groups),
            ],
            Self::ServiceParameter => &[
                ("service-param-ids", Ids),
                ("dnns", Dnns),
                ("snssais", Snssais),
                ("internal-group-ids", Groups),
                ("supis", Supis),
                ("ue-ipv4s", Ipv4s),
                ("ue-ipv6s", Ipv6s),
                ("ue-macs", Macs),
                ("any-ue", AnyUe),
                ("roam-ue-net-descs", Networks),
            ],
            Self::AmInfluence => &[
                ("am-influence-ids", Ids),
                ("dnns", Dnns),
                ("snssais", Snssais),
                ("dnn-snssai-infos", DnnSnssais),
                ("internal-group-ids", Groups),
                ("supis", Supis),
                ("any-ue", AnyUe),
                ("roam-ue-plmn-ids", Plmns),
            ],
            Self::AfQos => &[
                ("dnns", Dnns),
                ("snssais", Snssais),
                ("int-group-ids", Groups),
                ("supis", Supis),
                ("data-set-ids", Ids),
            ],
            Self::EasDeployment => &[
                ("dnn", OneDnn),
                ("snssai", OneSnssai),
                ("internal-group-id", OneGroup),
                ("appId", OneApp),
            ],
        }
    }

    /// Of each group, a request may carry one parameter only.
    fn exclusive(self) -> &'static [&'static [&'static str]] {
        match self {
            // Table 6.2.17.3.1-1, NOTE 2.
            Self::AmInfluence => &[&["dnns", "snssais", "dnn-snssai-infos"]],
            // Table 6.2.21.3.1-1, NOTE 2 to NOTE 4.
            Self::AfQos => &[
                &["dnns", "snssais"],
                &["int-group-ids", "supis"],
                &["data-set-ids", "dnns"],
                &["data-set-ids", "snssais"],
                &["data-set-ids", "int-group-ids"],
                &["data-set-ids", "supis"],
            ],
            _ => &[],
        }
    }

    /// Whether a request without any of them is refused. The PFDs and the background
    /// data transfer policies may be read whole.
    fn needs_a_parameter(self) -> bool {
        !matches!(self, Self::Pfd | Self::BdtPolicy)
    }
}

/// How the value of a query parameter is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Param {
    Ids,
    Dnns,
    Snssais,
    Groups,
    AllGroups,
    AllCategories,
    Supis,
    Ipv4s,
    Ipv6s,
    Macs,
    AnyUe,
    DnnSnssais,
    Plmns,
    Networks,
    OneDnn,
    OneSnssai,
    OneGroup,
    OneApp,
}

/// What is asked of a document.
#[derive(Debug, Clone, PartialEq)]
enum Condition {
    /// The ID of the resource is one of these.
    Ids(Vec<String>),
    Dnns(Vec<String>),
    Snssais(Vec<Snssai>),
    Groups(Vec<String>),
    /// All of these are in its `interGroupIdList`.
    AllGroups(Vec<String>),
    /// All of these are in its `subscriberCatList`.
    AllCategories(Vec<String>),
    Supis(Vec<String>),
    Apps(Vec<String>),
    Ipv4s(Vec<Ipv4Addr>),
    Ipv6s(Vec<Ipv6Addr>),
    Macs(Vec<String>),
    /// Its `anyUeInd` is this; absent is false.
    AnyUe(bool),
    DnnSnssais(Vec<DnnSnssai>),
    Dnais,
    Plmns(Vec<(String, String)>),
    Networks(Vec<Network>),
}

/// An S-NSSAI, comparable: SD in lower case, and none for `ffffff` (TS 23.003 §28.4.2).
type Snssai = (u8, Option<String>);
/// A `DnnSnssaiInformation`, with one member at least.
type DnnSnssai = (Option<String>, Option<Snssai>);

/// A `NetworkDescription` (TS 29.522 §5.11.2.3.9).
#[derive(Debug, Clone, PartialEq)]
enum Network {
    Any,
    /// This MCC, with these MNCs or with any.
    Mcc(String, Option<Vec<String>>),
}

impl Network {
    /// Whether a PLMN is in both.
    fn meets(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Any, _) | (_, Self::Any) => true,
            (Self::Mcc(a, a_mncs), Self::Mcc(b, b_mncs)) => {
                a == b
                    && match (a_mncs, b_mncs) {
                        (Some(a), Some(b)) => a.iter().any(|mnc| b.contains(mnc)),
                        _ => true,
                    }
            }
        }
    }
}

/// A `Dnn`, comparable: the labels are compared without case (TS 23.003 §9.1).
fn dnn(v: &Value) -> Option<String> {
    text(v).map(|s| s.to_ascii_lowercase())
}

fn text(v: &Value) -> Option<String> {
    v.as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

fn snssai(v: &Value) -> Option<Snssai> {
    let sst = u8::try_from(v.get("sst")?.as_u64()?).ok()?;
    let sd = match v.get("sd") {
        None => None,
        Some(sd) => {
            let sd = sd.as_str()?.to_ascii_lowercase();
            if sd.len() != 6 || !sd.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            (sd != "ffffff").then_some(sd)
        }
    };
    Some((sst, sd))
}

fn dnn_snssai(v: &Value) -> Option<DnnSnssai> {
    let read = (
        v.get("dnn").map(|d| dnn(d).ok_or(())).transpose().ok()?,
        v.get("snssai")
            .map(|s| snssai(s).ok_or(()))
            .transpose()
            .ok()?,
    );
    (read != (None, None)).then_some(read)
}

fn ipv4(v: &Value) -> Option<Ipv4Addr> {
    v.as_str()?.parse().ok()
}

fn ipv6(v: &Value) -> Option<Ipv6Addr> {
    v.as_str()?.parse().ok()
}

fn mac(v: &Value) -> Option<String> {
    let mac = v.as_str()?.to_ascii_lowercase().replace(':', "-");
    let octets: Vec<&str> = mac.split('-').collect();
    let hex = |o: &&str| o.len() == 2 && o.bytes().all(|b| b.is_ascii_hexdigit());
    (octets.len() == 6 && octets.iter().all(hex)).then_some(mac)
}

fn plmn(v: &Value) -> Option<(String, String)> {
    Some((text(v.get("mcc")?)?, text(v.get("mnc")?)?))
}

fn network_description(v: &Value) -> Option<Network> {
    if v.get("anyPlmnInd").and_then(Value::as_bool) == Some(true) {
        return Some(Network::Any);
    }
    if let Some(id) = v.get("plmnId") {
        let (mcc, mnc) = plmn(id)?;
        return Some(Network::Mcc(mcc, Some(vec![mnc])));
    }
    let mncs = v.get("mncs").map(|m| all(m, text).ok_or(())).transpose();
    Some(Network::Mcc(text(v.get("mcc")?)?, mncs.ok()?))
}

/// Every entry of a non-empty array, each read by `read`; `None` when one cannot be.
fn all<T>(v: &Value, read: impl Fn(&Value) -> Option<T>) -> Option<Vec<T>> {
    let entries = v.as_array().filter(|a| !a.is_empty())?;
    entries.iter().map(read).collect()
}

/// The entries of the array `doc[name]` that can be read.
fn values_of<T>(doc: &Value, name: &str, read: impl Fn(&Value) -> Option<T>) -> Vec<T> {
    let entries = doc.get(name).and_then(Value::as_array);
    entries.into_iter().flatten().filter_map(read).collect()
}

/// The value of the first of `names` that `doc` has and that can be read.
fn first_of<T>(doc: &Value, names: &[&str], read: impl Fn(&Value) -> Option<T>) -> Option<T> {
    names.iter().find_map(|n| doc.get(*n).and_then(&read))
}

/// The DNN and S-NSSAI combinations of `doc`: its `dnnSnssaiInfos`, or its own two.
fn combinations(doc: &Value) -> Vec<DnnSnssai> {
    let mut found = values_of(doc, "dnnSnssaiInfos", dnn_snssai);
    let own = (
        first_of(doc, &["dnn"], dnn),
        // `sliceInfo` in an AfRequestedQosData (§6.4.2.18).
        first_of(doc, &["snssai", "sliceInfo"], snssai),
    );
    if own != (None, None) {
        found.push(own);
    }
    found
}

impl Condition {
    fn met_by(&self, id: &str, doc: &Value) -> bool {
        let one_of = |names: &[&str], wanted: &[String]| {
            first_of(doc, names, text).is_some_and(|v| wanted.contains(&v))
        };
        let all_in = |name: &str, wanted: &[String]| {
            let has = values_of(doc, name, text);
            wanted.iter().all(|w| has.contains(w))
        };
        match self {
            Self::Ids(ids) => ids.iter().any(|i| i == id),
            Self::Dnns(dnns) => combinations(doc)
                .iter()
                .any(|(dnn, _)| dnn.as_ref().is_some_and(|d| dnns.contains(d))),
            Self::Snssais(slices) => combinations(doc)
                .iter()
                .any(|(_, s)| s.as_ref().is_some_and(|s| slices.contains(s))),
            Self::DnnSnssais(wanted) => combinations(doc).iter().any(|(dnn, slice)| {
                wanted
                    .iter()
                    .any(|(d, s)| (d.is_none() || d == dnn) && (s.is_none() || s == slice))
            }),
            // `internalGroupId` in an EasDeployInfoData.
            Self::Groups(groups) => one_of(&["interGroupId", "internalGroupId"], groups),
            Self::AllGroups(groups) => all_in("interGroupIdList", groups),
            Self::AllCategories(categories) => all_in("subscriberCatList", categories),
            Self::Supis(supis) => one_of(&["supi"], supis),
            Self::Apps(apps) => {
                one_of(&["applicationId", "appId", "afAppId"], apps)
                    || values_of(doc, "appIds", text)
                        .iter()
                        .any(|a| apps.contains(a))
            }
            Self::Ipv4s(ips) => {
                first_of(doc, &["ueIpv4"], ipv4).is_some_and(|ip| ips.contains(&ip))
            }
            Self::Ipv6s(ips) => {
                first_of(doc, &["ueIpv6"], ipv6).is_some_and(|ip| ips.contains(&ip))
            }
            Self::Macs(macs) => first_of(doc, &["ueMac"], mac).is_some_and(|m| macs.contains(&m)),
            Self::AnyUe(wanted) => {
                doc.get("anyUeInd")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    == *wanted
            }
            // Only a DNAI to EAS mapping has them, and the UDR stores none.
            Self::Dnais => false,
            Self::Plmns(plmns) => values_of(doc, "roamUePlmnIds", plmn)
                .iter()
                .any(|p| plmns.contains(p)),
            Self::Networks(networks) => values_of(doc, "roamUeNetDescs", network_description)
                .iter()
                .any(|n| networks.iter().any(|w| w.meets(n))),
        }
    }
}

/// A query that is refused with 400.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryRefusal {
    pub detail: String,
    /// The protocol error of TS 29.500 Table 5.2.7.2-1.
    pub cause: &'static str,
}

/// What a GET of a collection asks for.
#[derive(Debug, Clone, PartialEq)]
pub struct Query(Vec<Condition>);

impl Query {
    /// Read the decoded query parameters of a GET of the collection `set`.
    pub fn from_params<'a>(
        set: DataSet,
        given: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, QueryRefusal> {
        let refuse = |detail: String, cause| Err(QueryRefusal { detail, cause });
        let (mut names, mut conditions) = (Vec::new(), Vec::new());
        for (name, value) in given {
            if name == "supp-feat" {
                continue;
            }
            let known = set.parameters().iter().find(|(n, _)| *n == name);
            let Some((name, param)) = known else {
                return refuse(
                    format!("Unsupported query parameter: {name}"),
                    "INVALID_QUERY_PARAM",
                );
            };
            names.push(*name);
            let Some(condition) = condition(*param, value) else {
                return refuse(
                    format!("The query parameter {name} cannot be read"),
                    "OPTIONAL_QUERY_PARAM_INCORRECT",
                );
            };
            // For AM influence data `false` is the default: "not for any non-roaming UE".
            if (set, &condition) != (DataSet::AmInfluence, &Condition::AnyUe(false)) {
                conditions.push(condition);
            }
        }
        for group in set.exclusive() {
            if group.iter().filter(|n| names.contains(n)).count() > 1 {
                return refuse(
                    format!("Only one of {} may be given", group.join(", ")),
                    "INVALID_QUERY_PARAM",
                );
            }
        }
        // Table 6.2.5.3.1-1, NOTE 1 does not count the subscriber categories.
        if set.needs_a_parameter() && names.iter().all(|n| *n == "subscriber-categories") {
            let needed: Vec<&str> = set
                .parameters()
                .iter()
                .map(|(n, _)| *n)
                .filter(|n| *n != "subscriber-categories")
                .collect();
            return refuse(
                format!("At least one of {} is needed", needed.join(", ")),
                "MANDATORY_QUERY_PARAM_MISSING",
            );
        }
        Ok(Self(conditions))
    }

    /// Whether the document `doc` with the resource ID `id` is asked for.
    pub fn asks_for(&self, id: &str, doc: &Value) -> bool {
        self.0.iter().all(|c| c.met_by(id, doc))
    }
}

/// The condition of a parameter with `value`; `None` when the value cannot be read.
fn condition(param: Param, value: &str) -> Option<Condition> {
    let list = || {
        let entries = value.split(',').map(str::trim).filter(|s| !s.is_empty());
        Some(entries.map(Value::from).collect::<Vec<_>>())
            .filter(|l| !l.is_empty())
            .map(Value::from)
    };
    let json = || serde_json::from_str::<Value>(value).ok();
    let one = || text(&Value::from(value)).map(|s| vec![s]);
    Some(match param {
        Param::Ids => Condition::Ids(all(&list()?, text)?),
        Param::Dnns => Condition::Dnns(all(&list()?, dnn)?),
        Param::Snssais => Condition::Snssais(all(&json()?, snssai)?),
        Param::Groups => Condition::Groups(all(&list()?, text)?),
        Param::AllGroups => Condition::AllGroups(all(&list()?, text)?),
        Param::AllCategories => Condition::AllCategories(all(&list()?, text)?),
        Param::Supis => Condition::Supis(all(&list()?, text)?),
        Param::Ipv4s => Condition::Ipv4s(all(&list()?, ipv4)?),
        Param::Ipv6s => Condition::Ipv6s(all(&list()?, ipv6)?),
        Param::Macs => Condition::Macs(all(&list()?, mac)?),
        Param::AnyUe => Condition::AnyUe(value.parse().ok()?),
        Param::DnnSnssais => Condition::DnnSnssais(all(&json()?, dnn_snssai)?),
        Param::Plmns => Condition::Plmns(all(&json()?, plmn)?),
        Param::Networks => Condition::Networks(all(&json()?, network_description)?),
        Param::OneDnn => Condition::Dnns(vec![dnn(&Value::from(value))?]),
        Param::OneSnssai => Condition::Snssais(vec![snssai(&json()?)?]),
        Param::OneGroup => Condition::Groups(one()?),
        Param::OneApp => Condition::Apps(one()?),
    })
}

/// The `DataInd` values of §6.4.3.3. The UDR stores no DNAI to EAS mapping, ECS address
/// or non-3GPP device information, so nothing is ever reported for those.
const DATA_INDS: [&str; 9] = [
    "PFD",
    "IPTV",
    "BDT",
    "SVC_PARAM",
    "AM",
    "DNAI_EAS",
    "REQ_QOS",
    "ECS",
    "N3GDEV",
];

/// One `DataFilter` of a subscription (§6.4.2.12).
#[derive(Debug, Clone, PartialEq)]
struct DataFilter {
    data_ind: String,
    conditions: Vec<Condition>,
}

impl DataFilter {
    /// Read a filter; the error names the member that is missing or cannot be read.
    fn from_member(filter: &Value) -> Result<Self, FilterProblem> {
        let data_ind = match filter.get("dataInd") {
            None => return Err(FilterProblem::Missing),
            Some(ind) => ind
                .as_str()
                .filter(|i| DATA_INDS.contains(i))
                .ok_or(FilterProblem::Unreadable("dataInd"))?,
        };
        let mut conditions = Vec::new();
        for (name, value) in filter.as_object().into_iter().flatten() {
            let read = match name.as_str() {
                "dnns" => ("dnns", all(value, dnn).map(Condition::Dnns)),
                "snssais" => ("snssais", all(value, snssai).map(Condition::Snssais)),
                "internalGroupIds" => ("internalGroupIds", all(value, text).map(Condition::Groups)),
                "supis" => ("supis", all(value, text).map(Condition::Supis)),
                "appIds" => ("appIds", all(value, text).map(Condition::Apps)),
                "ueIpv4s" => ("ueIpv4s", all(value, ipv4).map(Condition::Ipv4s)),
                "ueIpv6s" => ("ueIpv6s", all(value, ipv6).map(Condition::Ipv6s)),
                "ueMacs" => ("ueMacs", all(value, mac).map(Condition::Macs)),
                // "false": the request is not filtered on it.
                "anyUeInd" => match value.as_bool() {
                    Some(false) => continue,
                    any => ("anyUeInd", any.map(Condition::AnyUe)),
                },
                "dnnSnssaiInfos" => (
                    "dnnSnssaiInfos",
                    all(value, dnn_snssai).map(Condition::DnnSnssais),
                ),
                "dnais" => ("dnais", all(value, text).map(|_| Condition::Dnais)),
                "roamUePlmnIds" => ("roamUePlmnIds", all(value, plmn).map(Condition::Plmns)),
                "roamUeNetDescs" => (
                    "roamUeNetDescs",
                    all(value, network_description).map(Condition::Networks),
                ),
                // A member this UDR does not know is ignored (TS 29.500 §5.2.7.2).
                _ => continue,
            };
            match read {
                (_, Some(condition)) => conditions.push(condition),
                (name, None) => return Err(FilterProblem::Unreadable(name)),
            }
        }
        Ok(Self {
            data_ind: data_ind.to_string(),
            conditions,
        })
    }

    fn asks_for(&self, data_ind: &str, id: &str, doc: &Value) -> bool {
        self.data_ind == data_ind && self.conditions.iter().all(|c| c.met_by(id, doc))
    }
}

/// Why the `dataFilters` of a subscription are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterProblem {
    /// A filter has no `dataInd`.
    Missing,
    /// This member cannot be read.
    Unreadable(&'static str),
}

fn data_filters(subscription: &Value) -> Result<Option<Vec<DataFilter>>, FilterProblem> {
    let Some(given) = subscription.get("dataFilters") else {
        return Ok(None);
    };
    let entries = given
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or(FilterProblem::Unreadable("dataFilters"))?;
    let read: Result<Vec<_>, _> = entries.iter().map(DataFilter::from_member).collect();
    read.map(Some)
}

/// Whether the `dataFilters` of an `ApplicationDataSubs` can be applied.
pub fn check_filters(subscription: &Value) -> Result<(), FilterProblem> {
    data_filters(subscription).map(|_| ())
}

/// Whether an `ApplicationDataSubs` asks for changes of the document `doc` with the
/// resource ID `id` of `set`. Without filters it asks for every type it can be told of. A
/// filter that cannot be read, from a state file of an older UDR, asks for nothing.
pub fn subscription_asks_for(subscription: &Value, set: DataSet, id: &str, doc: &Value) -> bool {
    let Some((data_ind, _)) = set.reported_as() else {
        return false;
    };
    match data_filters(subscription) {
        Ok(None) => true,
        Ok(Some(filters)) => filters.iter().any(|f| f.asks_for(data_ind, id, doc)),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn asks(filter: Value, set: DataSet, doc: Value) -> bool {
        subscription_asks_for(&json!({ "dataFilters": [filter] }), set, "id-1", &doc)
    }

    /// #2967, §6.4.2.12: each member of a filter leaves out a document that has
    /// something else there, or nothing.
    #[test]
    fn each_member_of_a_filter_is_applied_2967() {
        use DataSet::*;
        // (set, dataInd, filter member, its value, matching, not matching)
        let cases = [
            (
                Iptv,
                "IPTV",
                "dnns",
                json!(["ims", "Internet"]),
                json!({"dnn": "internet"}),
                json!({"dnn": "x"}),
            ),
            (
                ServiceParameter,
                "SVC_PARAM",
                "snssais",
                json!([{"sst": 1, "sd": "00000A"}]),
                json!({"snssai": {"sst": 1, "sd": "00000a"}}),
                json!({"snssai": {"sst": 1}}),
            ),
            (
                ServiceParameter,
                "SVC_PARAM",
                "snssais",
                json!([{"sst": 1}]),
                json!({"snssai": {"sst": 1, "sd": "FFFFFF"}}),
                json!({"snssai": {"sst": 1, "sd": "000001"}}),
            ),
            (
                BdtPolicy,
                "BDT",
                "internalGroupIds",
                json!(["g1"]),
                json!({"interGroupId": "g1"}),
                json!({"interGroupId": "g2"}),
            ),
            (
                AfQos,
                "REQ_QOS",
                "supis",
                json!(["imsi-1"]),
                json!({"supi": "imsi-1"}),
                json!({"supi": "imsi-2"}),
            ),
            (
                AfQos,
                "REQ_QOS",
                "snssais",
                json!([{"sst": 2}]),
                json!({"sliceInfo": {"sst": 2}}),
                json!({"sliceInfo": {"sst": 1}}),
            ),
            (
                Pfd,
                "PFD",
                "appIds",
                json!(["a1"]),
                json!({"applicationId": "a1"}),
                json!({"applicationId": "a2"}),
            ),
            (
                AmInfluence,
                "AM",
                "appIds",
                json!(["a1"]),
                json!({"appIds": ["a0", "a1"]}),
                json!({"appIds": ["a2"]}),
            ),
            (
                ServiceParameter,
                "SVC_PARAM",
                "ueIpv4s",
                json!(["10.0.0.1"]),
                json!({"ueIpv4": "10.0.0.1"}),
                json!({"ueIpv4": "10.0.0.2"}),
            ),
            (
                ServiceParameter,
                "SVC_PARAM",
                "ueIpv6s",
                json!(["2001:db8::1"]),
                json!({"ueIpv6": "2001:DB8:0:0::1"}),
                json!({"ueIpv6": "2001:db8::2"}),
            ),
            (
                ServiceParameter,
                "SVC_PARAM",
                "ueMacs",
                json!(["00-00-5E-00-53-0A"]),
                json!({"ueMac": "00-00-5e-00-53-0a"}),
                json!({"ueMac": "00-00-5e-00-53-0b"}),
            ),
            (
                AmInfluence,
                "AM",
                "anyUeInd",
                json!(true),
                json!({"anyUeInd": true}),
                json!({"supi": "imsi-1"}),
            ),
            (
                AmInfluence,
                "AM",
                "dnnSnssaiInfos",
                json!([{"dnn": "d1", "snssai": {"sst": 1}}]),
                json!({"dnnSnssaiInfos": [{"dnn": "d2"}, {"dnn": "d1", "snssai": {"sst": 1}}]}),
                json!({"dnnSnssaiInfos": [{"dnn": "d1", "snssai": {"sst": 2}}, {"dnn": "d2", "snssai": {"sst": 1}}]}),
            ),
            (
                AmInfluence,
                "AM",
                "dnns",
                json!(["d1"]),
                json!({"dnnSnssaiInfos": [{"dnn": "d1"}]}),
                json!({"dnnSnssaiInfos": [{"dnn": "d2"}]}),
            ),
            (
                AmInfluence,
                "AM",
                "roamUePlmnIds",
                json!([{"mcc": "001", "mnc": "01"}]),
                json!({"roamUePlmnIds": [{"mcc": "001", "mnc": "01"}]}),
                json!({"roamUePlmnIds": [{"mcc": "001", "mnc": "02"}]}),
            ),
            (
                ServiceParameter,
                "SVC_PARAM",
                "roamUeNetDescs",
                json!([{"mcc": "001", "mncs": ["01", "02"]}]),
                json!({"roamUeNetDescs": [{"plmnId": {"mcc": "001", "mnc": "02"}}]}),
                json!({"roamUeNetDescs": [{"plmnId": {"mcc": "001", "mnc": "03"}}, {"mcc": "002"}]}),
            ),
        ];
        for (set, ind, member, value, yes, no) in cases {
            let filter = json!({ "dataInd": ind, member: value });
            assert!(asks(filter.clone(), set, yes.clone()), "{filter}: {yes}");
            assert!(!asks(filter.clone(), set, no.clone()), "{filter}: {no}");
            assert!(!asks(filter.clone(), set, json!({})), "{filter}: empty");
            let other = json!({ "dataInd": "ECS", member: value });
            assert!(!asks(other, set, yes), "{ind} for another type");
        }
        // "false" does not filter, a DNAI is in no document the UDR stores.
        let supi = json!({"supi": "imsi-1"});
        assert!(asks(
            json!({"dataInd": "AM", "anyUeInd": false}),
            AmInfluence,
            supi.clone()
        ));
        assert!(!asks(
            json!({"dataInd": "AM", "dnais": ["d"]}),
            AmInfluence,
            supi
        ));
    }

    /// §6.4.2.12: the members of one filter must all match, one filter of several is enough.
    /// Without filters every type is reported that can be, §6.4.2.10.
    #[test]
    fn members_are_joined_by_and_filters_by_or_2967() {
        let doc = json!({"dnn": "d1", "supi": "imsi-1"});
        let ask = |filters: Value| {
            let sub = json!({ "dataFilters": filters });
            subscription_asks_for(&sub, DataSet::Iptv, "i", &doc)
        };
        assert!(ask(
            json!([{"dataInd": "IPTV", "dnns": ["d1"], "supis": ["imsi-1"]}])
        ));
        assert!(!ask(
            json!([{"dataInd": "IPTV", "dnns": ["d1"], "supis": ["imsi-2"]}])
        ));
        assert!(ask(json!([{"dataInd": "PFD"}, {"dataInd": "IPTV"}])));
        assert!(!ask(json!([{"dnns": ["d1"]}])), "not readable: nothing");
        for (set, told) in [
            (DataSet::Pfd, true),
            (DataSet::AfQos, true),
            (DataSet::Influence, false),
            (DataSet::EasDeployment, false),
        ] {
            assert_eq!(
                subscription_asks_for(&json!({}), set, "i", &doc),
                told,
                "{set:?}"
            );
        }
    }

    #[test]
    fn a_filter_that_cannot_be_read_is_refused_2967() {
        use FilterProblem::*;
        for (filters, problem) in [
            (json!([{"dnns": ["d"]}]), Missing),
            (json!([{"dataInd": "PFD"}, {}]), Missing),
            (json!([]), Unreadable("dataFilters")),
            (json!({"dataInd": "PFD"}), Unreadable("dataFilters")),
            (json!([{"dataInd": 1}]), Unreadable("dataInd")),
            (json!([{"dataInd": "PFDS"}]), Unreadable("dataInd")),
            (json!([{"dataInd": "AM", "dnns": []}]), Unreadable("dnns")),
            (json!([{"dataInd": "AM", "dnns": "d"}]), Unreadable("dnns")),
            (
                json!([{"dataInd": "AM", "supis": ["imsi-1", 2]}]),
                Unreadable("supis"),
            ),
            (
                json!([{"dataInd": "AM", "snssais": [{"sst": 256}]}]),
                Unreadable("snssais"),
            ),
            (
                json!([{"dataInd": "AM", "snssais": [{"sst": 1, "sd": "1"}]}]),
                Unreadable("snssais"),
            ),
            (
                json!([{"dataInd": "AM", "dnnSnssaiInfos": [{}]}]),
                Unreadable("dnnSnssaiInfos"),
            ),
            (
                json!([{"dataInd": "SVC_PARAM", "ueMacs": ["00"]}]),
                Unreadable("ueMacs"),
            ),
            (
                json!([{"dataInd": "AM", "anyUeInd": "true"}]),
                Unreadable("anyUeInd"),
            ),
        ] {
            let sub = json!({ "dataFilters": filters });
            assert_eq!(check_filters(&sub), Err(problem), "{sub}");
        }
        let unknown = json!({"dataFilters": [{"dataInd": "AM", "later": 1}]});
        assert_eq!(check_filters(&unknown), Ok(()));
        assert_eq!(check_filters(&json!({})), Ok(()));
    }

    /// #2970: every query parameter of the OpenAPI file leaves out what it does not
    /// name. The first document of each collection is asked for, the second is not.
    #[test]
    fn every_query_parameter_is_applied_2970() {
        let any = r#"[{"anyPlmnInd":true}]"#;
        let cases: &[(DataSet, Value, Value, &[(&str, &str)])] = &[
            (
                DataSet::Pfd,
                json!({}),
                json!({}),
                &[("appId", "one,three")],
            ),
            (
                DataSet::Influence,
                json!({"dnn": "d1", "snssai": {"sst": 1}, "interGroupId": "AnyUE", "supi": "imsi-1", "interGroupIdList": ["g1", "g2", "g3"], "subscriberCatList": ["c1", "c2"]}),
                json!({"dnn": "d2", "snssai": {"sst": 1, "sd": "000001"}, "interGroupId": "g1", "supi": "imsi-2", "interGroupIdList": ["g1", "g4"], "subscriberCatList": ["c1"]}),
                &[
                    ("influence-Ids", "one"),
                    ("dnns", "d1,d3"),
                    ("snssais", r#"[{"sst":1},{"sst":2}]"#),
                    ("internal-Group-Ids", "AnyUE"),
                    ("internal-group-ids-Add", "g1,g2"),
                    ("supis", "imsi-1"),
                ],
            ),
            (
                DataSet::BdtPolicy,
                json!({"interGroupId": "g1", "supi": "imsi-1"}),
                json!({"interGroupId": "g2", "supi": "imsi-2"}),
                &[
                    ("bdt-policy-ids", "one"),
                    ("internal-group-ids", "g1"),
                    ("supis", "imsi-1"),
                ],
            ),
            (
                DataSet::Iptv,
                json!({"dnn": "d1", "snssai": {"sst": 1}, "interGroupId": "g1", "supi": "imsi-1"}),
                json!({"dnn": "d2", "snssai": {"sst": 2}, "interGroupId": "g2", "supi": "imsi-2"}),
                &[
                    ("config-ids", "one"),
                    ("dnns", "d1"),
                    ("snssais", r#"[{"sst":1}]"#),
                    ("inter-group-ids", "g1"),
                    ("supis", "imsi-1"),
                ],
            ),
            (
                DataSet::ServiceParameter,
                json!({"dnn": "d1", "snssai": {"sst": 1}, "interGroupId": "g1", "supi": "imsi-1", "ueIpv4": "10.0.0.1", "ueIpv6": "2001:db8::1", "ueMac": "00-00-5e-00-53-01", "anyUeInd": true, "roamUeNetDescs": [{"mcc": "001"}]}),
                json!({"dnn": "d2", "snssai": {"sst": 2}, "interGroupId": "g2", "supi": "imsi-2", "ueIpv4": "10.0.0.2", "ueIpv6": "2001:db8::2", "ueMac": "00-00-5e-00-53-02"}),
                &[
                    ("service-param-ids", "one"),
                    ("dnns", "d1"),
                    ("snssais", r#"[{"sst":1}]"#),
                    ("internal-group-ids", "g1"),
                    ("supis", "imsi-1"),
                    ("ue-ipv4s", "10.0.0.1"),
                    ("ue-ipv6s", "2001:db8:0::1"),
                    ("ue-macs", "00-00-5E-00-53-01"),
                    ("any-ue", "true"),
                    ("roam-ue-net-descs", any),
                ],
            ),
            (
                DataSet::AmInfluence,
                json!({"dnnSnssaiInfos": [{"dnn": "d1", "snssai": {"sst": 1}}], "interGroupId": "g1", "supi": "imsi-1", "anyUeInd": true, "roamUePlmnIds": [{"mcc": "001", "mnc": "01"}]}),
                json!({"dnnSnssaiInfos": [{"dnn": "d2", "snssai": {"sst": 2}}], "interGroupId": "g2", "supi": "imsi-2", "roamUePlmnIds": [{"mcc": "001", "mnc": "02"}]}),
                &[
                    ("am-influence-ids", "one"),
                    ("dnns", "d1"),
                    ("snssais", r#"[{"sst":1}]"#),
                    ("dnn-snssai-infos", r#"[{"dnn":"d1","snssai":{"sst":1}}]"#),
                    ("internal-group-ids", "g1"),
                    ("supis", "imsi-1"),
                    ("any-ue", "true"),
                    ("roam-ue-plmn-ids", r#"[{"mcc":"001","mnc":"01"}]"#),
                ],
            ),
            (
                DataSet::AfQos,
                json!({"dnn": "d1", "sliceInfo": {"sst": 1}, "interGroupId": "g1", "supi": "imsi-1"}),
                json!({"dnn": "d2", "sliceInfo": {"sst": 2}, "interGroupId": "g2", "supi": "imsi-2"}),
                &[
                    ("data-set-ids", "one"),
                    ("dnns", "d1"),
                    ("snssais", r#"[{"sst":1}]"#),
                    ("int-group-ids", "g1"),
                    ("supis", "imsi-1"),
                ],
            ),
            (
                DataSet::EasDeployment,
                json!({"dnn": "d1", "snssai": {"sst": 1}, "internalGroupId": "g1", "appId": "a1"}),
                json!({"dnn": "d2", "snssai": {"sst": 2}, "internalGroupId": "g2", "appId": "a2"}),
                &[
                    ("dnn", "d1"),
                    ("snssai", r#"{"sst":1}"#),
                    ("internal-group-id", "g1"),
                    ("appId", "a1"),
                ],
            ),
        ];
        for (set, one, two, params) in cases {
            for (name, value) in *params {
                let given = [(*name, *value), ("supp-feat", "0")];
                let query = Query::from_params(*set, given)
                    .unwrap_or_else(|e| panic!("{set:?} {name}: {e:?}"));
                assert!(query.asks_for("one", one), "{set:?} {name}");
                assert!(!query.asks_for("two", two), "{set:?} {name}");
                let bad = Query::from_params(*set, [(*name, "")]).expect_err(name);
                assert_eq!(
                    bad.cause, "OPTIONAL_QUERY_PARAM_INCORRECT",
                    "{set:?} {name}"
                );
            }
            let tested: Vec<&str> = params.iter().map(|(n, _)| *n).collect();
            for (name, _) in set.parameters() {
                let alone = *name == "subscriber-categories";
                assert!(alone || tested.contains(name), "{set:?} {name} has no case");
            }
            let unknown = Query::from_params(*set, [("dnnz", "d1")]).expect_err("unknown");
            assert_eq!(unknown.cause, "INVALID_QUERY_PARAM");
            assert!(unknown.detail.contains("dnnz"), "{unknown:?}");
            match Query::from_params(*set, []) {
                Ok(all) => {
                    assert!(matches!(set, DataSet::Pfd | DataSet::BdtPolicy), "{set:?}");
                    assert!(all.asks_for("two", two));
                }
                Err(e) => assert_eq!(e.cause, "MANDATORY_QUERY_PARAM_MISSING", "{set:?}"),
            }
        }
    }

    #[test]
    fn several_query_parameters_2970() {
        let read = |set, given: &[(&str, &str)]| Query::from_params(set, given.iter().copied());
        // All of them must match, and all the categories.
        let doc = json!({"dnn": "d1", "supi": "imsi-1", "subscriberCatList": ["c1"]});
        for (given, found) in [
            ([("dnns", "d1,d2"), ("supis", "imsi-1")], true),
            ([("dnns", "d1"), ("supis", "imsi-2")], false),
            ([("dnns", "d1"), ("subscriber-categories", "c1")], true),
            ([("dnns", "d1"), ("subscriber-categories", "c1,c2")], false),
        ] {
            let query = read(DataSet::Influence, &given).expect("read");
            assert_eq!(query.asks_for("i", &doc), found, "{given:?}");
        }
        let alone = read(DataSet::Influence, &[("subscriber-categories", "c1")]);
        assert_eq!(alone.unwrap_err().cause, "MANDATORY_QUERY_PARAM_MISSING");
        for (set, given) in [
            (
                DataSet::AmInfluence,
                [("dnns", "d1"), ("snssais", r#"[{"sst":1}]"#)],
            ),
            (
                DataSet::AfQos,
                [("supis", "imsi-1"), ("int-group-ids", "g1")],
            ),
            (
                DataSet::AfQos,
                [("data-set-ids", "one"), ("supis", "imsi-1")],
            ),
        ] {
            assert_eq!(read(set, &given).unwrap_err().cause, "INVALID_QUERY_PARAM");
        }
        // Table 6.2.15.3.1-1: "false" asks for data that is not for any UE;
        // Table 6.2.17.3.1-1: it is the default, so it asks for nothing.
        let any = json!({"anyUeInd": true});
        let not_any = [("any-ue", "false")];
        assert!(!read(DataSet::ServiceParameter, &not_any)
            .unwrap()
            .asks_for("i", &any));
        assert!(read(DataSet::ServiceParameter, &not_any)
            .unwrap()
            .asks_for("i", &doc));
        assert!(read(DataSet::AmInfluence, &not_any)
            .unwrap()
            .asks_for("i", &any));
    }
}
