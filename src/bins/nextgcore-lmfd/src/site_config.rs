//! Cell and TRP coordinates from configuration (issue #103).
//!
//! # What was missing
//!
//! `LmfContext::cell_registry` is what every geometric solver reads: with it empty,
//! `try_real_solve` returns `None` and a DetermineLocation ends in
//! `SolverFailed` → 500. And **the only writer was
//! `LmfContext::set_cell_coord`, called exclusively from `#[cfg(test)]` code**.
//! So a deployed LMF had an empty registry and could never produce a fix, no matter
//! how many measurements arrived.
//!
//! The gap was a *configuration surface*, not a solver: the maths, the ENU
//! conversion and the E-CID/Multi-RTT solvers were all already there and tested,
//! reading a registry nothing in production ever filled.
//!
//! # Where the coordinates come from
//!
//! `lmf.positioning.cells` and `lmf.positioning.trps` in the same YAML file the
//! daemon already reads for `lmf.sbi.oauth2.require`. Reading it there rather than
//! adding a flag or a second file, because the file exists, the reader exists, and
//! a deployment that already mounts `lmf.yaml` gains this without a compose change.
//!
//! ```yaml
//! lmf:
//!   positioning:
//!     # Serving-cell coordinates, keyed by the id the measurement reports use.
//!     cells:
//!       - id: pci-42          # or an NR-CGI; whatever the reports key on
//!         lat: 37.5665
//!         lon: 126.9780
//!         height: 38.0        # optional, metres above the WGS-84 ellipsoid
//!         # Optional, both or none: the Cell ID method (#3085).
//!         nrCgi: 001-01-000000010   # <mcc>-<mnc>-<nrCellId, 9 hex digits>
//!         coverageRadius: 800       # metres
//!     # TRP reference points. Same shape; kept as a separate list because
//!     # TS 38.455 §8.2.6 makes TRP information its own exchange, and an operator
//!     # provisioning one is not necessarily provisioning the other.
//!     trps:
//!       - id: trp-1
//!         lat: 37.5670
//!         lon: 126.9790
//! ```
//!
//! # What is validated, and what a bad entry does
//!
//! An entry with a latitude outside ±90, a longitude outside ±180, or an empty id
//! is **rejected individually and named**, and the rest of the list still loads.
//! Rejecting the whole file would make one typo cost every cell; accepting a
//! nonsense coordinate would put a solver's output somewhere impossible and report
//! it as a fix, which is the failure mode #103 exists to remove.
//!
//! Loading nothing is not an error: an LMF with no coordinates configured is a
//! valid (if non-functional) deployment, and it already fails loudly at
//! positioning time rather than fabricating an answer.

use crate::positioning::TrpCoord;

/// One configured reference point.
#[derive(Debug, Clone, PartialEq)]
pub struct SiteCoord {
    /// The key measurement reports use for this point — an NR-CGI, a `pci-<n>`, or
    /// a TRP id. Not interpreted: whatever a report says is what the registry is
    /// looked up by, so the operator's spelling has to match the RAN's. The PLMN of an NR-CGI is
    /// the hex of its 3 octets as the gNB sends them: `134001-…` for 310/410 (#3738).
    pub id: String,
    /// The coordinate.
    pub coord: TrpCoord,
    /// The NR cell this point serves, for the Cell ID method (#3085).
    pub serves: Option<ServingCell>,
}

/// What the Cell ID method needs of a cell besides its position (#3085).
#[derive(Debug, Clone, PartialEq)]
pub struct ServingCell {
    /// `nrCgi`, in the form of [`crate::nlmf::InputData::serving_cell`].
    pub key: String,
    /// `coverageRadius` in metres: no UE that the cell serves is farther away.
    pub radius_m: f64,
}

/// An NG-RAN node (gNB) the LMF sends non-UE-associated NRPPa to (#807): TRP
/// Information Exchange and the Measurement procedure. TS 29.518 §5.2.2.4.1.2 has
/// the LMF name the target nodes of a NonUeN2MessageTransfer, so it has to know
/// them; this is where it learns them.
///
/// ```yaml
/// lmf:
///   positioning:
///     ngRanNodes:
///       - mcc: "001"
///         mnc: "01"
///         gnbId: "000001"     # hex, TS 29.571 GNbId.gNBValue
///         bitLength: 22       # 22..32, TS 38.413 gNB-ID
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NgRanNode {
    pub mcc: String,
    pub mnc: String,
    pub gnb_id: u32,
    pub bit_length: u8,
}

impl NgRanNode {
    /// The TS 29.571 `GlobalRanNodeId` of the node.
    pub fn global_ran_node_id(&self) -> serde_json::Value {
        let digits = usize::from(self.bit_length).div_ceil(4).max(6);
        serde_json::json!({
            "plmnId": { "mcc": self.mcc, "mnc": self.mnc },
            "gNbId": {
                "bitLength": self.bit_length,
                "gNBValue": format!("{:0digits$x}", self.gnb_id),
            },
        })
    }
}

/// One `ngRanNodes` entry.
fn parse_ng_ran_node(entry: &serde_yaml::Value) -> Result<NgRanNode, String> {
    let text = |k: &str| {
        entry
            .get(k)
            .and_then(|v| {
                v.as_str()
                    .map(str::to_string)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            })
            .map(|s| s.trim().to_string())
    };
    // #2115: the PLMN digits must be quoted strings. A YAML number has lost any
    // leading zeros it had (a YAML 1.1 re-dump turns "070" into 56), so it is
    // refused rather than read: the node would be addressed in the wrong PLMN.
    let plmn = |part: nextgcore_core::plmn::PlmnPart| {
        let value = entry
            .get(part.key())
            .ok_or_else(|| format!("missing '{}'", part.key()))?;
        nextgcore_core::plmn::config_digits(part.key(), part, value)
    };
    let mcc = plmn(nextgcore_core::plmn::PlmnPart::Mcc)?;
    let mnc = plmn(nextgcore_core::plmn::PlmnPart::Mnc)?;
    let gnb = text("gnbId").ok_or("missing 'gnbId'")?;
    let gnb_id = u32::from_str_radix(&gnb, 16).map_err(|_| format!("gnbId '{gnb}' is not hex"))?;
    let bit_length = entry
        .get("bitLength")
        .and_then(|v| v.as_u64())
        .unwrap_or(22);
    if !(22..=32).contains(&bit_length) {
        return Err(format!(
            "bitLength {bit_length} is outside 22..32 (TS 38.413 gNB-ID)"
        ));
    }
    if bit_length < 32 && u64::from(gnb_id) >> bit_length != 0 {
        return Err(format!("gnbId {gnb} does not fit in {bit_length} bits"));
    }
    Ok(NgRanNode {
        mcc,
        mnc,
        gnb_id,
        bit_length: bit_length as u8,
    })
}

/// Everything `lmf.positioning` yielded, plus what it rejected.
#[derive(Debug, Default, PartialEq)]
pub struct SiteConfig {
    /// Serving-cell coordinates.
    pub cells: Vec<SiteCoord>,
    /// TRP reference points.
    pub trps: Vec<SiteCoord>,
    /// The NG-RAN nodes whose TRPs measure the gNB half of Multi-RTT (#807).
    pub ng_ran_nodes: Vec<NgRanNode>,
    /// `lmf.positioning.srsBandwidthMhz`: the FR1 SRS bandwidth the Positioning
    /// Information Request asks for (#903 review). `None` keeps the default.
    pub srs_bandwidth_mhz: Option<u16>,
    /// One message per rejected entry, so a mistyped coordinate is visible in the
    /// startup log rather than silently absent from the registry.
    pub rejected: Vec<String>,
}

impl SiteConfig {
    /// How many reference points loaded, across both lists.
    pub fn len(&self) -> usize {
        self.cells.len() + self.trps.len()
    }

    /// Whether nothing loaded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Parse `lmf.positioning` out of an already-parsed YAML document.
///
/// Split from the file read so it is testable without a filesystem, which is what
/// lets the round trip be asserted against a literal document.
///
/// Root-key agnostic, like `oauth2_required`: any top-level section may carry
/// `positioning`. The shipped files use `lmf`, but an overlay that renames the
/// section should not silently lose its coordinates.
pub fn parse_site_config(doc: &serde_yaml::Value) -> SiteConfig {
    let mut out = SiteConfig::default();
    let Some(map) = doc.as_mapping() else {
        return out;
    };
    for section in map.values() {
        let Some(positioning) = section.get("positioning") else {
            continue;
        };
        collect(
            positioning.get("cells"),
            "cells",
            &mut out.cells,
            &mut out.rejected,
        );
        collect(
            positioning.get("trps"),
            "trps",
            &mut out.trps,
            &mut out.rejected,
        );
        if let Some(v) = positioning.get("srsBandwidthMhz") {
            match v.as_u64().and_then(|m| u16::try_from(m).ok()) {
                Some(mhz) if crate::nrppa_downlink::fr1_srs_bandwidth(mhz).is_some() => {
                    out.srs_bandwidth_mhz = Some(mhz)
                }
                _ => out.rejected.push(format!(
                    "lmf.positioning.srsBandwidthMhz: {v:?} is not a TS 38.455 FR1 SRS \
                     bandwidth (5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 60, 70, 80, 90, 100, 160, 200)"
                )),
            }
        }
        if let Some(seq) = positioning.get("ngRanNodes").and_then(|n| n.as_sequence()) {
            for (idx, entry) in seq.iter().enumerate() {
                match parse_ng_ran_node(entry) {
                    Ok(node) => out.ng_ran_nodes.push(node),
                    Err(reason) => out
                        .rejected
                        .push(format!("lmf.positioning.ngRanNodes[{idx}]: {reason}")),
                }
            }
        }
    }
    out
}

/// Read one list, appending accepted entries and rejection reasons.
fn collect(
    node: Option<&serde_yaml::Value>,
    what: &str,
    into: &mut Vec<SiteCoord>,
    rejected: &mut Vec<String>,
) {
    let Some(seq) = node.and_then(|n| n.as_sequence()) else {
        return;
    };
    for (idx, entry) in seq.iter().enumerate() {
        match parse_entry(entry) {
            Ok(site) => into.push(site),
            Err(reason) => rejected.push(format!("lmf.positioning.{what}[{idx}]: {reason}")),
        }
    }
}

/// `nrCgi` and `coverageRadius` of an entry (#3085). One without the other is an
/// error: a cell without a radius would give a position of unknown accuracy.
fn parse_serving_cell(entry: &serde_yaml::Value) -> Result<Option<ServingCell>, String> {
    use nextgcore_core::plmn::{config_digits, PlmnPart};
    let (cgi, radius) = match (entry.get("nrCgi"), entry.get("coverageRadius")) {
        (None, None) => return Ok(None),
        (Some(cgi), Some(radius)) => (cgi, radius),
        _ => return Err("'nrCgi' and 'coverageRadius' are given together or not at all".into()),
    };
    let form = || format!("nrCgi {cgi:?} is not <mcc>-<mnc>-<nrCellId, 9 hex digits>");
    let parts: Vec<&str> = cgi.as_str().ok_or_else(form)?.trim().split('-').collect();
    let [mcc, mnc, cell] = parts[..] else {
        return Err(form());
    };
    let digits = |part: PlmnPart, v: &str| config_digits(part.key(), part, &v.into());
    let (mcc, mnc) = (digits(PlmnPart::Mcc, mcc)?, digits(PlmnPart::Mnc, mnc)?);
    if cell.len() != 9 || !cell.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(form());
    }
    let radius_m = number(Some(radius))
        .filter(|r| r.is_finite() && *r > 0.0)
        .ok_or_else(|| format!("coverageRadius {radius:?} is not a distance in metres"))?;
    Ok(Some(ServingCell {
        key: format!("nr-{mcc}-{mnc}-{}", cell.to_lowercase()),
        radius_m,
    }))
}

/// One entry: `{ id, lat, lon, height?, nrCgi?, coverageRadius? }`.
fn parse_entry(entry: &serde_yaml::Value) -> Result<SiteCoord, String> {
    let id = entry
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing or empty 'id'".to_string())?
        .to_string();
    let lat =
        number(entry.get("lat")).ok_or_else(|| format!("{id}: missing or non-numeric 'lat'"))?;
    let lon =
        number(entry.get("lon")).ok_or_else(|| format!("{id}: missing or non-numeric 'lon'"))?;
    // Height is optional: an operator who does not know a mast's altitude should
    // not have to invent one, and the 2-D solvers do not read it.
    let height = number(entry.get("height")).unwrap_or(0.0);

    if !(-90.0..=90.0).contains(&lat) {
        return Err(format!("{id}: latitude {lat} is outside ±90"));
    }
    if !(-180.0..=180.0).contains(&lon) {
        return Err(format!("{id}: longitude {lon} is outside ±180"));
    }
    if !lat.is_finite() || !lon.is_finite() || !height.is_finite() {
        return Err(format!("{id}: a coordinate component is not finite"));
    }
    let serves = parse_serving_cell(entry).map_err(|e| format!("{id}: {e}"))?;
    Ok(SiteCoord {
        id,
        coord: TrpCoord::new(lat, lon, height),
        serves,
    })
}

/// A YAML scalar as `f64`, accepting an integer as well as a float — `lat: 37`
/// is a legitimate way to write a coordinate and refusing it would be a trap.
fn number(node: Option<&serde_yaml::Value>) -> Option<f64> {
    let node = node?;
    node.as_f64().or_else(|| node.as_i64().map(|i| i as f64))
}

/// Read the configuration file and load every accepted coordinate into the global
/// LMF context's registry.
///
/// Returns the parsed configuration, so the caller can log what happened. An
/// unreadable or unparsable file yields an empty configuration rather than an
/// error: the daemon already tolerates that for `oauth2_required`, and failing
/// startup over a missing optional section would be a behaviour change for every
/// existing deployment.
pub fn load_into_context(config_path: &str) -> SiteConfig {
    let Ok(content) = std::fs::read_to_string(config_path) else {
        log::info!(
            "LMF positioning: no readable config at {config_path}; the cell/TRP registry is \
             EMPTY, so DetermineLocation will report no fix rather than a fabricated one"
        );
        return SiteConfig::default();
    };
    let doc = match serde_yaml::from_str::<serde_yaml::Value>(&content) {
        Ok(v) => v,
        Err(e) => {
            log::warn!(
                "LMF positioning: {config_path} is not valid YAML ({e}); no coordinates loaded"
            );
            return SiteConfig::default();
        }
    };
    let cfg = parse_site_config(&doc);
    for reason in &cfg.rejected {
        log::error!("LMF positioning: rejected {reason}");
    }
    if let Some(mhz) = cfg.srs_bandwidth_mhz {
        crate::nrppa_downlink::set_srs_bandwidth_mhz(mhz);
    }
    if !cfg.ng_ran_nodes.is_empty() {
        log::info!(
            "LMF positioning: {} NG-RAN node(s) configured for the Multi-RTT gNB half (#807)",
            cfg.ng_ran_nodes.len()
        );
        if let Ok(guard) = crate::context::lmf_self().read() {
            guard.set_ng_ran_nodes(cfg.ng_ran_nodes.clone());
        }
    }
    if cfg.is_empty() {
        log::warn!(
            "LMF positioning: no lmf.positioning.cells or .trps configured. Every geometric \
             solver reads this registry, so DetermineLocation will report NO FIX (500 \
             POSITIONING_FAILED) until coordinates are provisioned. See the LMF configuration \
             docs for the YAML shape."
        );
        return cfg;
    }
    apply(&cfg);
    log::info!(
        "LMF positioning: loaded {} cell(s) and {} TRP(s) into the reference-point registry{}",
        cfg.cells.len(),
        cfg.trps.len(),
        if cfg.rejected.is_empty() {
            String::new()
        } else {
            format!(
                " ({} entry/entries rejected, see above)",
                cfg.rejected.len()
            )
        }
    );
    cfg
}

/// Write an already-parsed configuration into the global registry.
///
/// Separate from [`load_into_context`] so a test can exercise the context side
/// without a file, and so the file side can be exercised without the global.
pub fn apply(cfg: &SiteConfig) {
    let ctx = crate::context::lmf_self();
    let Ok(guard) = ctx.read() else {
        log::error!("LMF positioning: context lock poisoned; coordinates NOT loaded");
        return;
    };
    for site in cfg.cells.iter().chain(cfg.trps.iter()) {
        guard.set_cell_coord(site.id.clone(), site.coord);
        if let Some(cell) = &site.serves {
            guard.set_serving_cell_area(cell.key.clone(), site.coord, cell.radius_m);
        }
    }
    guard.set_ng_ran_nodes(cfg.ng_ran_nodes.clone());
    if let Some(mhz) = cfg.srs_bandwidth_mhz {
        crate::nrppa_downlink::set_srs_bandwidth_mhz(mhz);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(yaml: &str) -> serde_yaml::Value {
        serde_yaml::from_str(yaml).expect("test YAML parses")
    }

    #[test]
    fn cells_and_trps_are_parsed_with_an_optional_height() {
        let cfg = parse_site_config(&doc(r#"
lmf:
  positioning:
    cells:
      - id: pci-42
        lat: 37.5665
        lon: 126.9780
        height: 38.0
      - id: pci-43
        lat: 37
        lon: 127
    trps:
      - id: trp-1
        lat: -33.8688
        lon: 151.2093
"#));
        assert!(cfg.rejected.is_empty(), "{:?}", cfg.rejected);
        assert_eq!(cfg.cells.len(), 2);
        assert_eq!(cfg.trps.len(), 1);
        assert_eq!(cfg.cells[0].id, "pci-42");
        assert_eq!(cfg.cells[0].coord, TrpCoord::new(37.5665, 126.9780, 38.0));
        assert_eq!(
            cfg.cells[1].coord,
            TrpCoord::new(37.0, 127.0, 0.0),
            "an INTEGER latitude is a legitimate way to write a coordinate, and height \
             defaults to 0 rather than being required"
        );
        assert_eq!(cfg.trps[0].id, "trp-1");
    }

    /// A bad entry is rejected INDIVIDUALLY and named; the rest still load.
    /// Rejecting the file would make one typo cost every cell.
    /// **#2115** (R41 on #2127): an `ngRanNodes` PLMN must be quoted digits. A
    /// YAML number is refused even when its length is right (`999`, or `56`
    /// from a YAML 1.1 re-dump of "070"): its leading zeros are gone. The entry
    /// is named in `rejected`, and the quoted sibling still loads as written.
    ///
    /// REVERT-VERIFIED: with the number read as its digits again
    /// (`as_u64().map(to_string)`), the `999` and `56` nodes load and the
    /// `ng_ran_nodes` assertion fails.
    /// #3085: `nrCgi` has the form of a request's serving cell, whatever `id` is,
    /// and a cell that Cell ID could not use is rejected and named.
    #[test]
    fn a_serving_cell_is_configured_with_its_radius_3085() {
        let cfg = parse_site_config(&doc(r#"
lmf:
  positioning:
    cells:
      - { id: pci-1, lat: 1, lon: 2, nrCgi: 001-01-00000001A, coverageRadius: 800 }
      - { id: pci-2, lat: 1, lon: 2 }
      - { id: pci-3, lat: 1, lon: 2, nrCgi: 001-01-00000001B }
      - { id: pci-4, lat: 1, lon: 2, coverageRadius: 800 }
      - { id: pci-5, lat: 1, lon: 2, nrCgi: 001-01-1B, coverageRadius: 800 }
      - { id: pci-6, lat: 1, lon: 2, nrCgi: 001-01-00000001C, coverageRadius: 0 }
"#));
        let input: crate::nlmf::InputData = serde_json::from_str(
            r#"{"ncgi":{"plmnId":{"mcc":"001","mnc":"01"},"nrCellId":"00000001a"}}"#,
        )
        .unwrap();
        assert_eq!(cfg.cells.len(), 2);
        assert_eq!(
            cfg.cells[0].serves,
            Some(ServingCell {
                key: input.serving_cell(),
                radius_m: 800.0
            })
        );
        assert_eq!(cfg.cells[1].serves, None);
        for (n, reason) in ["pci-3", "pci-4", "pci-5", "pci-6"].iter().enumerate() {
            assert!(cfg.rejected[n].contains(reason), "{:?}", cfg.rejected);
        }
    }

    #[test]
    fn an_ng_ran_node_plmn_must_be_quoted_digits_2115() {
        let doc: serde_yaml::Value = serde_yaml::from_str(
            "lmf:\n  positioning:\n    ngRanNodes:\n      \
             - { mcc: 999, mnc: \"70\", gnbId: \"000001\" }\n      \
             - { mcc: \"999\", mnc: 56, gnbId: \"000002\" }\n      \
             - { mcc: \"1\", mnc: \"01\", gnbId: \"000003\" }\n      \
             - { mcc: \"001\", mnc: \"070\", gnbId: \"000004\" }\n",
        )
        .expect("yaml");
        let cfg = parse_site_config(&doc);
        let nodes: Vec<(String, String, u32)> = cfg
            .ng_ran_nodes
            .iter()
            .map(|n| (n.mcc.clone(), n.mnc.clone(), n.gnb_id))
            .collect();
        assert_eq!(nodes, [("001".to_string(), "070".to_string(), 4)]);
        for want in [
            "lmf.positioning.ngRanNodes[0]: mcc=999 reached the configuration as a number",
            "lmf.positioning.ngRanNodes[1]: mnc=56 reached the configuration as a number",
            "lmf.positioning.ngRanNodes[2]: mcc=\"1\": an MCC is 3 digits",
        ] {
            assert!(
                cfg.rejected.iter().any(|r| r.starts_with(want)),
                "{want}: {:?}",
                cfg.rejected
            );
        }
    }

    #[test]
    fn a_bad_entry_is_named_and_the_rest_still_load() {
        let cfg = parse_site_config(&doc(r#"
lmf:
  positioning:
    cells:
      - id: good
        lat: 10.0
        lon: 20.0
      - id: too-far-north
        lat: 91.0
        lon: 20.0
      - id: too-far-east
        lat: 10.0
        lon: 181.0
      - lat: 10.0
        lon: 20.0
      - id: no-lat
        lon: 20.0
"#));
        assert_eq!(
            cfg.cells.len(),
            1,
            "only the good entry loads, got {:?}",
            cfg.cells
        );
        assert_eq!(cfg.cells[0].id, "good");
        assert_eq!(cfg.rejected.len(), 4, "{:?}", cfg.rejected);
        // Every rejection names the list, the index and the reason, so an operator
        // can find the line rather than being told "some entry was bad".
        assert!(cfg.rejected[0].contains("cells[1]") && cfg.rejected[0].contains("±90"));
        assert!(cfg.rejected[1].contains("cells[2]") && cfg.rejected[1].contains("±180"));
        assert!(cfg.rejected[2].contains("cells[3]") && cfg.rejected[2].contains("'id'"));
        assert!(cfg.rejected[3].contains("cells[4]") && cfg.rejected[3].contains("'lat'"));
    }

    #[test]
    fn an_absent_positioning_section_yields_nothing_and_is_not_an_error() {
        let cfg = parse_site_config(&doc("lmf:\n  sbi:\n    server: []\n"));
        assert!(cfg.is_empty());
        assert!(cfg.rejected.is_empty());
    }

    /// Root-key agnostic, like `oauth2_required`: an overlay that renames the
    /// top-level section must not silently lose its coordinates.
    #[test]
    fn the_section_is_found_under_any_top_level_key() {
        let cfg = parse_site_config(&doc(
            "some_other_root:\n  positioning:\n    cells:\n      - id: c\n        lat: 1\n        lon: 2\n",
        ));
        assert_eq!(cfg.cells.len(), 1);
    }

    /// The exact boundaries load rather than being rejected off-by-one.
    #[test]
    fn the_coordinate_extremes_are_accepted() {
        let cfg = parse_site_config(&doc(r#"
lmf:
  positioning:
    cells:
      - id: north-pole
        lat: 90
        lon: 180
      - id: south-pole
        lat: -90
        lon: -180
"#));
        assert!(cfg.rejected.is_empty(), "{:?}", cfg.rejected);
        assert_eq!(cfg.cells.len(), 2);
    }
}
