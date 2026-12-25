//! The tracking areas of an NSSAI availability document or subscription, and what the NSSF
//! says about them (TS 29.531 §5.3).
//!
//! An [`Area`] is what `tai`, `taiList` and `taiRangeList` name together. The selection, the
//! subscriptions, the notifications and the answers all read it, so a range means the same in
//! each of them (#2988).

use crate::context::{self, PlmnId, SNssai, Tai};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Longest `pattern` of a `TacRange` that is compiled.
const MAX_PATTERN_LEN: usize = 256;
/// Compiled-program and lazy-DFA budget of one pattern.
const PATTERN_SIZE_LIMIT: usize = 256 * 1024;
/// Largest range that is compared with a pattern TAC by TAC. Beyond it the two are taken to
/// overlap, which at worst sends a notification that says nothing new.
const PATTERN_PROBE_LIMIT: u32 = 4096;
const MAX_TAC: u32 = 0xFF_FFFF;

/// The network a TAC belongs to: a PLMN, or an SNPN when `nid` is there.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Network {
    mcc: String,
    mnc: String,
    nid: Option<String>,
}

impl Network {
    fn from_json(v: &Value) -> Option<Self> {
        let plmn = v.get("plmnId")?;
        let digits = |key: &str| Some(plmn.get(key)?.as_str()?.to_string());
        Some(Self {
            mcc: digits("mcc")?,
            mnc: digits("mnc")?,
            nid: v.get("nid").and_then(Value::as_str).map(String::from),
        })
    }

    /// The NSSF does not read a `nid` in a selection request, so one that is missing on
    /// either side does not tell two networks apart.
    fn is(&self, other: &Network) -> bool {
        self.mcc == other.mcc
            && self.mnc == other.mnc
            && (self.nid.is_none() || other.nid.is_none() || self.nid == other.nid)
    }

    fn put_into(&self, v: &mut Value) {
        v["plmnId"] = json!({ "mcc": self.mcc, "mnc": self.mnc });
        if let Some(nid) = &self.nid {
            v["nid"] = json!(nid);
        }
    }
}

/// One tracking area.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ta {
    network: Network,
    tac: u32,
}

impl Ta {
    fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            network: Network::from_json(v)?,
            tac: parse_tac(v.get("tac")?)?,
        })
    }

    fn to_json(&self) -> Value {
        let mut v = json!({ "tac": tac_text(self.tac) });
        self.network.put_into(&mut v);
        v
    }
}

impl From<&Tai> for Ta {
    fn from(tai: &Tai) -> Self {
        Self {
            network: Network {
                mcc: tai.plmn_id.mcc.clone(),
                mnc: tai.plmn_id.mnc.clone(),
                nid: None,
            },
            tac: tai.tac,
        }
    }
}

/// The TACs `start..=end` of one network.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Span {
    network: Network,
    start: u32,
    end: u32,
}

/// The TACs of one network whose string fully matches `text`.
#[derive(Debug, Clone)]
struct Pattern {
    network: Network,
    text: String,
    regex: Arc<regex::bytes::Regex>,
}

impl Pattern {
    fn matches(&self, tac: u32) -> bool {
        // TS 29.571 `Tac`: 4 or 6 hexadecimal digits, in either case.
        let hit = |s: String| self.regex.is_match(s.as_bytes());
        hit(format!("{tac:06x}"))
            || hit(format!("{tac:06X}"))
            || (tac <= 0xFFFF && (hit(format!("{tac:04x}")) || hit(format!("{tac:04X}"))))
    }

    fn may_overlap(&self, span: &Span) -> bool {
        self.network.is(&span.network)
            && (span.end - span.start >= PATTERN_PROBE_LIMIT
                || (span.start..=span.end).any(|tac| self.matches(tac)))
    }

    fn same(&self, other: &Pattern) -> bool {
        self.network == other.network && self.text == other.text
    }
}

fn parse_tac(v: &Value) -> Option<u32> {
    let s = v.as_str()?;
    if !matches!(s.len(), 4 | 6) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

fn tac_text(tac: u32) -> String {
    format!("{tac:06x}")
}

/// `^<hex digits>[0-9a-fA-F]{n}$`, the pattern of TS 29.510's own example, as the range of
/// TACs that it is.
fn pattern_as_range(pattern: &str) -> Option<(u32, u32)> {
    let body = pattern.strip_prefix('^')?.strip_suffix('$')?;
    let split = body
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(body.len());
    let (prefix, rest) = body.split_at(split);
    let free: usize = if rest.is_empty() {
        0
    } else {
        ["[0-9a-fA-F]", "[0-9A-Fa-f]", "[a-fA-F0-9]", "[A-Fa-f0-9]"]
            .iter()
            .find_map(|class| rest.strip_prefix(class))?
            .strip_prefix('{')?
            .strip_suffix('}')?
            .parse()
            .ok()?
    };
    if !matches!(prefix.len().checked_add(free)?, 4 | 6) {
        return None;
    }
    let low = u32::from_str_radix(&format!("{prefix}{}", "0".repeat(free)), 16).ok()?;
    Some((low, low + ((1u32 << (4 * free)) - 1)))
}

/// The pattern compiled for a full match, or `None` when it cannot be evaluated: too long,
/// too big, or with ECMA-262 syntax that a linear-time engine does not have.
fn compile(pattern: &str) -> Option<Arc<regex::bytes::Regex>> {
    if pattern.is_empty() || pattern.len() > MAX_PATTERN_LEN {
        return None;
    }
    let build = |re: &str| {
        regex::bytes::RegexBuilder::new(re)
            .unicode(false)
            .size_limit(PATTERN_SIZE_LIMIT)
            .dfa_size_limit(PATTERN_SIZE_LIMIT)
            .nest_limit(32)
            .build()
            .ok()
    };
    // On its own first: an unbalanced `)` would otherwise close the wrapping group.
    build(pattern)?;
    build(&format!("^(?:{pattern})$")).map(Arc::new)
}

/// What `tai`, `taiList` and `taiRangeList` of one JSON object name.
#[derive(Debug, Clone, Default)]
pub struct Area {
    tas: Vec<Ta>,
    spans: Vec<Span>,
    patterns: Vec<Pattern>,
}

impl Area {
    /// The areas that can be read, and what is wrong with each one that cannot.
    pub fn from_json(v: &Value) -> (Area, Vec<String>) {
        let mut area = Area::default();
        let mut wrong = Vec::new();
        if let Some(tai) = v.get("tai") {
            match Ta::from_json(tai) {
                Some(ta) => area.add_ta(ta),
                None => wrong.push("tai is not a valid Tai".to_string()),
            }
        }
        for (i, tai) in members(v, "taiList", &mut wrong).iter().enumerate() {
            match Ta::from_json(tai) {
                Some(ta) => area.add_ta(ta),
                None => wrong.push(format!("taiList[{i}] is not a valid Tai")),
            }
        }
        for (i, range) in members(v, "taiRangeList", &mut wrong).iter().enumerate() {
            let tacs = range.get("tacRangeList").and_then(Value::as_array);
            match (Network::from_json(range), tacs) {
                (Some(network), Some(tacs)) if !tacs.is_empty() => {
                    for (j, tac_range) in tacs.iter().enumerate() {
                        if let Err(why) = area.add_tac_range(&network, tac_range) {
                            wrong.push(format!("taiRangeList[{i}].tacRangeList[{j}] {why}"));
                        }
                    }
                }
                _ => wrong.push(format!("taiRangeList[{i}] is not a valid TaiRange")),
            }
        }
        (area, wrong)
    }

    fn add_ta(&mut self, ta: Ta) {
        if !self.tas.contains(&ta) {
            self.tas.push(ta);
        }
    }

    fn add_tac_range(&mut self, network: &Network, v: &Value) -> Result<(), String> {
        let network = network.clone();
        let (start, end) = match (v.get("start"), v.get("end"), v.get("pattern")) {
            (Some(start), Some(end), None) => match (parse_tac(start), parse_tac(end)) {
                (Some(start), Some(end)) if start <= end => (start, end),
                _ => return Err("has no valid start and end".to_string()),
            },
            (None, None, Some(pattern)) => {
                let text = pattern.as_str().ok_or("has a pattern that is no string")?;
                match pattern_as_range(text) {
                    Some(range) => range,
                    None => {
                        let regex = compile(text).ok_or("has a pattern that is not supported")?;
                        self.patterns.push(Pattern {
                            network,
                            text: text.to_string(),
                            regex,
                        });
                        return Ok(());
                    }
                }
            }
            _ => return Err("needs start and end, or pattern".to_string()),
        };
        self.spans.push(Span {
            network,
            start,
            end,
        });
        Ok(())
    }

    /// `taiList` and `taiRangeList` of this area, as [`Area::from_json`] reads them.
    pub fn put_into(&self, v: &mut Value) {
        v["taiList"] = self.tas.iter().map(Ta::to_json).collect();
        if !self.spans.is_empty() || !self.patterns.is_empty() {
            v["taiRangeList"] = ranges_json(&self.spans, &self.patterns);
        }
    }

    #[cfg(test)]
    pub fn of(tais: &[Tai]) -> Area {
        let mut area = Area::default();
        for tai in tais {
            area.add_ta(Ta::from(tai));
        }
        area
    }

    pub fn is_empty(&self) -> bool {
        self.tas.is_empty() && self.spans.is_empty() && self.patterns.is_empty()
    }

    /// Whether the area was given with ranges.
    pub fn has_ranges(&self) -> bool {
        !self.spans.is_empty() || !self.patterns.is_empty()
    }

    pub fn contains(&self, tai: &Tai) -> bool {
        self.has(&Ta::from(tai))
    }

    fn has(&self, ta: &Ta) -> bool {
        self.tas
            .iter()
            .any(|t| t.tac == ta.tac && t.network.is(&ta.network))
            || self
                .spans
                .iter()
                .any(|s| s.network.is(&ta.network) && (s.start..=s.end).contains(&ta.tac))
            || self
                .patterns
                .iter()
                .any(|p| p.network.is(&ta.network) && p.matches(ta.tac))
    }

    fn may_have_of(&self, pattern: &Pattern) -> bool {
        self.tas
            .iter()
            .any(|t| t.network.is(&pattern.network) && pattern.matches(t.tac))
            || self.spans.iter().any(|s| pattern.may_overlap(s))
            || self.patterns.iter().any(|p| p.network.is(&pattern.network))
    }

    /// Whether the two have a tracking area in common. Two patterns of one network, and a
    /// pattern and a large range, are taken to.
    pub fn overlaps(&self, other: &Area) -> bool {
        self.tas.iter().any(|t| other.has(t))
            || other.tas.iter().any(|t| self.has(t))
            || self.spans.iter().any(|a| {
                other
                    .spans
                    .iter()
                    .any(|b| a.network.is(&b.network) && a.start <= b.end && b.start <= a.end)
            })
            || self.patterns.iter().any(|p| other.may_have_of(p))
            || other.patterns.iter().any(|p| self.may_have_of(p))
    }
}

/// The members of the array `key`; absent and `null` are none.
fn members<'a>(v: &'a Value, key: &str, wrong: &mut Vec<String>) -> &'a [Value] {
    match v.get(key) {
        None | Some(Value::Null) => &[],
        Some(Value::Array(a)) => a,
        Some(_) => {
            wrong.push(format!("{key} is not an array"));
            &[]
        }
    }
}

/// A `taiRangeList`, with one `TaiRange` per network.
fn ranges_json(spans: &[Span], patterns: &[Pattern]) -> Value {
    let mut by_network: BTreeMap<&Network, Vec<Value>> = BTreeMap::new();
    for s in spans {
        by_network
            .entry(&s.network)
            .or_default()
            .push(json!({ "start": tac_text(s.start), "end": tac_text(s.end) }));
    }
    for p in patterns {
        by_network
            .entry(&p.network)
            .or_default()
            .push(json!({ "pattern": p.text }));
    }
    by_network
        .into_iter()
        .map(|(network, tacs)| {
            let mut v = json!({ "tacRangeList": tacs });
            network.put_into(&mut v);
            v
        })
        .collect()
}

/// One `SupportedNssaiAvailabilityData`.
#[derive(Debug, Clone)]
pub struct Entry {
    pub area: Area,
    pub snssais: Vec<SNssai>,
    /// `supportedSnssaiList` as it is sent on, each with its S-NSSAI.
    supported: Vec<(SNssai, Value)>,
    nsag_infos: Vec<Value>,
}

/// The entries of an `NssaiAvailabilityInfo`. What cannot be read is left out: a document is
/// checked with [`area_errors`] before it is stored.
pub fn entries(doc: &Value) -> Vec<Entry> {
    let list = |v: &Value, key: &str| -> Vec<Value> {
        v.get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    list(doc, "supportedNssaiAvailabilityData")
        .iter()
        .map(|entry| {
            let supported: Vec<(SNssai, Value)> = list(entry, "supportedSnssaiList")
                .into_iter()
                .filter_map(|v| {
                    let s = context::snssai_from_json(&v)?;
                    // One spelling per S-NSSAI; an ExtSnssai with more members stays.
                    let plain = v
                        .as_object()
                        .is_some_and(|o| o.keys().all(|k| k == "sst" || k == "sd"));
                    let sent = if plain {
                        context::snssai_to_json(&s)
                    } else {
                        v
                    };
                    Some((s, sent))
                })
                .collect();
            Entry {
                area: Area::from_json(entry).0,
                snssais: supported.iter().map(|(s, _)| s.clone()).collect(),
                supported,
                nsag_infos: list(entry, "nsagInfos"),
            }
        })
        .collect()
}

/// The slice groups (NSAG) that `entries` have for `tai` and the S-NSSAIs of `configured`
/// (TS 29.531 Table 6.1.6.2.14-1, #2990).
///
/// An association that names no area of its own is one of the areas of its entry, and says so
/// in the answer: without an area it would be for the whole PLMN.
pub fn nsag_infos(entries: &[Entry], tai: &Tai, configured: &[SNssai]) -> Vec<Value> {
    let mut found: Vec<Value> = Vec::new();
    for entry in entries.iter().filter(|e| e.area.contains(tai)) {
        for info in &entry.nsag_infos {
            let Some(told) = nsag_info(info, &entry.area, tai, configured) else {
                continue;
            };
            if !found.contains(&told) {
                found.push(told);
            }
        }
    }
    found
}

/// `info` for `tai` and `configured`; `None` when it has nothing for them or cannot be read.
fn nsag_info(info: &Value, around: &Area, tai: &Tai, configured: &[SNssai]) -> Option<Value> {
    // TS 29.571 `NsagId`: 0 to 255.
    let ids = info.get("nsagIds")?.as_array()?;
    if ids.is_empty() || !ids.iter().all(|id| id.as_u64().is_some_and(|n| n <= 255)) {
        return None;
    }
    let mut snssais: Vec<Value> = Vec::new();
    for snssai in info.get("snssaiList")?.as_array()? {
        let snssai = context::snssai_from_json(snssai)?;
        let v = context::snssai_to_json(&snssai);
        if configured.contains(&snssai) && !snssais.contains(&v) {
            snssais.push(v);
        }
    }
    let (own, wrong) = Area::from_json(info);
    if snssais.is_empty() || !wrong.is_empty() || !(own.is_empty() || own.contains(tai)) {
        return None;
    }
    let area = if own.is_empty() { around } else { &own };
    let mut told = json!({ "nsagIds": ids, "snssaiList": snssais });
    if !area.tas.is_empty() {
        told["taiList"] = area.tas.iter().map(Ta::to_json).collect();
    }
    if area.has_ranges() {
        told["taiRangeList"] = ranges_json(&area.spans, &area.patterns);
    }
    Some(told)
}

/// What is wrong with the areas of one `SupportedNssaiAvailabilityData`.
pub fn area_errors(entry: &Value) -> Vec<String> {
    Area::from_json(entry).1
}

/// What some entries say together about one area.
#[derive(Debug, Clone, Default)]
struct Status {
    supported: Vec<Value>,
    nsag_infos: Vec<Value>,
}

impl Status {
    /// `allowed` is the configured set of the PLMN, if there is one.
    fn of<'a>(entries: impl Iterator<Item = &'a Entry>, allowed: Option<&[SNssai]>) -> Self {
        let mut status = Status::default();
        for entry in entries {
            for (snssai, v) in &entry.supported {
                if allowed.is_none_or(|a| a.contains(snssai)) && !status.supported.contains(v) {
                    status.supported.push(v.clone());
                }
            }
            for v in &entry.nsag_infos {
                if !status.nsag_infos.contains(v) {
                    status.nsag_infos.push(v.clone());
                }
            }
        }
        status
    }

    /// Equal for two statuses that differ in the order only.
    fn key(&self) -> (BTreeSet<String>, BTreeSet<String>) {
        let texts = |l: &[Value]| l.iter().map(Value::to_string).collect();
        (texts(&self.supported), texts(&self.nsag_infos))
    }
}

/// The ranges of `entries` cut at each edge, so that every entry has a piece whole or not at
/// all. `edges` are further ranges to cut at.
fn pieces(entries: &[&Entry], edges: &[Span]) -> Vec<Span> {
    let spans: Vec<&Span> = entries.iter().flat_map(|e| &e.area.spans).collect();
    let mut cuts: BTreeMap<&Network, BTreeSet<u32>> = BTreeMap::new();
    for s in &spans {
        cuts.entry(&s.network)
            .or_default()
            .extend([s.start, s.end + 1]);
    }
    for (network, at) in &mut cuts {
        for s in spans.iter().copied().chain(edges) {
            if s.network.is(network) {
                at.extend([s.start, s.end + 1]);
            }
        }
    }
    let mut result = Vec::new();
    for (network, at) in cuts {
        let at: Vec<u32> = at.into_iter().collect();
        for pair in at.windows(2) {
            let piece = Span {
                network: network.clone(),
                start: pair[0],
                end: pair[1] - 1,
            };
            if spans
                .iter()
                .any(|s| s.network == *network && s.start <= piece.start && piece.end <= s.end)
            {
                result.push(piece);
            }
        }
    }
    result
}

fn covers(entry: &Entry, piece: &Span) -> bool {
    entry
        .area
        .spans
        .iter()
        .any(|s| s.network.is(&piece.network) && s.start <= piece.start && piece.end <= s.end)
}

/// Joins neighbours, so that a cut that made no difference is not seen.
fn join(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by(|a, b| (&a.network, a.start).cmp(&(&b.network, b.start)));
    let mut result: Vec<Span> = Vec::new();
    for s in spans {
        match result.last_mut() {
            Some(last) if last.network == s.network && last.end + 1 == s.start => last.end = s.end,
            _ => result.push(s),
        }
    }
    result
}

/// The areas whose S-NSSAIs differ between two versions of an AMF's document (#2987).
pub fn changed_area(old: &[Entry], new: &[Entry]) -> Area {
    let both: Vec<&Entry> = old.iter().chain(new).collect();
    let differs = |covered: &dyn Fn(&Entry) -> bool| {
        let status = |l: &[Entry]| Status::of(l.iter().filter(|e| covered(e)), None).key();
        status(old) != status(new)
    };
    let mut changed = Area::default();
    for ta in both.iter().flat_map(|e| &e.area.tas) {
        if differs(&|e| e.area.has(ta)) {
            changed.add_ta(ta.clone());
        }
    }
    changed.spans = join(
        pieces(&both, &[])
            .into_iter()
            .filter(|piece| differs(&|e| covers(e, piece)))
            .collect(),
    );
    for pattern in both.iter().flat_map(|e| &e.area.patterns) {
        if !changed.patterns.iter().any(|p| p.same(pattern))
            && differs(&|e| e.area.patterns.iter().any(|p| p.same(pattern)))
        {
            changed.patterns.push(pattern.clone());
        }
    }
    changed
}

/// Who is told, and what the operator configured.
pub struct Authorization<'a> {
    /// The areas asked for; empty for all.
    pub scope: &'a Area,
    /// Whether the consumer has the ONSSAI feature: `taiList` and `taiRangeList` are for
    /// those only (TS 29.531 Table 6.2.6.2.4-1).
    pub onssai: bool,
    /// The configured S-NSSAIs of the PLMN, if there are any.
    pub plmn_snssais: Option<Vec<SNssai>>,
    /// The S-NSSAIs that are closed for a home PLMN.
    pub restrictions: Vec<(PlmnId, Vec<SNssai>)>,
}

/// The areas that have one status.
struct Group {
    status: Status,
    area: Area,
}

/// `authorizedNssaiAvailabilityData` for `entries` (TS 29.531 §5.3.2.2.2, §5.3.2.5.1): each
/// area once, with what all the entries say about it and with the restrictions per home
/// PLMN, and no area that has no S-NSSAI left (#2991).
///
/// Two `pattern`s are one area only if they are the same text. A pattern of the form
/// `^<digits>[0-9a-fA-F]{n}$` is a range here and has no such limit.
pub fn authorized_data(entries: &[&Entry], how: &Authorization<'_>) -> Vec<Value> {
    let scope = how.scope;
    let allowed = how.plmn_snssais.as_deref();
    let mut groups: Vec<Group> = Vec::new();
    let mut group_of = |status: Status, alone: bool| -> usize {
        let key = status.key();
        if !alone {
            if let Some(i) = groups.iter().position(|g| g.status.key() == key) {
                return i;
            }
        }
        groups.push(Group {
            status,
            area: Area::default(),
        });
        groups.len() - 1
    };

    // A tracking area that is asked for by itself is told by itself, also when an AMF
    // reports it in a range.
    let mut tas: Vec<Ta> = Vec::new();
    for ta in entries.iter().flat_map(|e| &e.area.tas).chain(&scope.tas) {
        if !tas.contains(ta) && (scope.is_empty() || scope.has(ta)) {
            tas.push(ta.clone());
        }
    }
    let mut placed: Vec<(usize, Ta)> = Vec::new();
    for ta in tas {
        let status = Status::of(entries.iter().copied().filter(|e| e.area.has(&ta)), allowed);
        if !status.supported.is_empty() {
            placed.push((group_of(status, !how.onssai), ta));
        }
    }
    let mut spans: Vec<(usize, Span)> = Vec::new();
    let mut patterns: Vec<(usize, Pattern)> = Vec::new();
    if how.onssai {
        for piece in pieces(entries, &scope.spans) {
            let asked = scope.is_empty()
                || scope.patterns.iter().any(|p| p.may_overlap(&piece))
                || scope.spans.iter().any(|s| {
                    s.network.is(&piece.network) && s.start <= piece.start && piece.end <= s.end
                });
            let status = Status::of(
                entries.iter().copied().filter(|e| covers(e, &piece)),
                allowed,
            );
            if asked && !status.supported.is_empty() {
                spans.push((group_of(status, false), piece));
            }
        }
        for pattern in entries.iter().flat_map(|e| &e.area.patterns) {
            if patterns.iter().any(|(_, p)| p.same(pattern))
                || !(scope.is_empty() || scope.may_have_of(pattern))
            {
                continue;
            }
            let same = |e: &&Entry| e.area.patterns.iter().any(|p| p.same(pattern));
            let status = Status::of(entries.iter().copied().filter(same), allowed);
            if !status.supported.is_empty() {
                patterns.push((group_of(status, false), pattern.clone()));
            }
        }
    }
    for (i, ta) in placed {
        groups[i].area.tas.push(ta);
    }
    for (i, span) in spans {
        groups[i].area.spans.push(span);
    }
    for (i, pattern) in patterns {
        groups[i].area.patterns.push(pattern);
    }

    let restricted: Vec<Value> = how
        .restrictions
        .iter()
        .filter(|(_, snssais)| !snssais.is_empty())
        .map(|(plmn, snssais)| {
            json!({
                "homePlmnId": { "mcc": plmn.mcc, "mnc": plmn.mnc },
                "sNssaiList": snssais.iter().map(context::snssai_to_json).collect::<Vec<_>>(),
            })
        })
        .collect();
    groups
        .into_iter()
        .filter_map(|g| g.into_json(&restricted))
        .collect()
}

impl Group {
    fn into_json(mut self, restricted: &[Value]) -> Option<Value> {
        self.area.spans = join(std::mem::take(&mut self.area.spans));
        // `tai` is mandatory: a group that has ranges only is named by an area in them,
        // which the ranges "may encompass" (Table 6.2.6.2.4-1 NOTE).
        let first = match self.area.tas.first() {
            Some(ta) => ta.clone(),
            None => match self.area.some_ta() {
                Some(ta) => ta,
                None => {
                    log::warn!("a taiRangeList pattern matches no TAC and is not reported");
                    return None;
                }
            },
        };
        let mut v = json!({
            "tai": first.to_json(),
            "supportedSnssaiList": self.status.supported,
        });
        if self.area.tas.len() > 1 {
            v["taiList"] = self.area.tas[1..].iter().map(Ta::to_json).collect();
        }
        if self.area.has_ranges() {
            v["taiRangeList"] = ranges_json(&self.area.spans, &self.area.patterns);
        }
        if !self.status.nsag_infos.is_empty() {
            v["nsagInfos"] = json!(self.status.nsag_infos);
        }
        if !restricted.is_empty() {
            v["restrictedSnssaiList"] = json!(restricted);
        }
        Some(v)
    }
}

impl Area {
    /// A tracking area in the ranges.
    fn some_ta(&self) -> Option<Ta> {
        if let Some(s) = self.spans.first() {
            return Some(Ta {
                network: s.network.clone(),
                tac: s.start,
            });
        }
        self.patterns.iter().find_map(|p| {
            // The digits the pattern starts with, filled up, or a low TAC.
            let digits: String = p
                .text
                .trim_start_matches('^')
                .chars()
                .take_while(char::is_ascii_hexdigit)
                .take(6)
                .collect();
            let filled = [4, 6]
                .into_iter()
                .filter_map(|n| u32::from_str_radix(&format!("{digits:0<n$}"), 16).ok())
                .filter(|tac| *tac <= MAX_TAC);
            let tac = filled.chain(0..=0xFFFF).find(|tac| p.matches(*tac))?;
            Some(Ta {
                network: p.network.clone(),
                tac,
            })
        })
    }
}
