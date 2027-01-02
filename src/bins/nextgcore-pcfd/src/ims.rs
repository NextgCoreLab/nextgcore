//! The N5 procedures of a P-CSCF (#3866), behind the setting `pcf.ims`.
//!
//! With the setting the PCF offers the features IMS_SBI and ProvAFsignalFlow (TS 29.514
//! Table 5.8-1). What is here is done for an app session whose AF agreed on IMS_SBI; those of
//! the other AFs, and all of them without the setting, are handled as without this module.
//!
//! - A media component with the flows of the AF's own signalling (`AF_SIGNALLING`): flow
//!   number 0 names no flow (§4.2.6.7), and the PCF makes no PCC rule of it. Named flows get a
//!   rule with the 5QI of IMS signalling (§4.2.2.16, §4.2.3.17).
//! - An AF that subscribed to the state of the signalling path is told when it is lost, also
//!   when the rules are not its own (§4.2.5.10).
//! - Preliminary service information installs nothing. The PCF checks and keeps it until it
//!   is final (§4.2.2.15, §4.2.3.15).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use serde_json::Value;

use crate::af_service_info::{Patched, Touched};
use crate::context::PcfApp;
use crate::npcf_handler::{AscReqData, FlowUsage, MediaSubComponent, MediaType};

/// IMS_SBI, feature 5.
const PA_FEATURE_IMS_SBI: u64 = 1 << 4;
/// ProvAFsignalFlow, feature 7.
const PA_FEATURE_PROV_AF_SIGNAL_FLOW: u64 = 1 << 6;

/// The 5QI of IMS signalling (TS 23.501 Table 5.7.4-1).
pub(crate) const SIGNALLING_5QI: u8 = 5;

/// The setting in force. Written once at start-up.
static IMS: AtomicBool = AtomicBool::new(false);

/// Serialises tests that change the setting, through [`crate::test_support::ims`].
pub static IMS_LOCK: Mutex<()> = Mutex::new(());

pub fn get() -> bool {
    IMS.load(Ordering::Relaxed)
}

pub fn set(on: bool) {
    IMS.store(on, Ordering::Relaxed);
}

/// `pcf.ims`, false when absent or null. Anything else but a boolean is an error, and
/// start-up fails on it.
pub fn from_config_root(root: &serde_yaml::Value) -> Result<bool, String> {
    match root.get("pcf").and_then(|p| p.get("ims")) {
        None | Some(serde_yaml::Value::Null) => Ok(false),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| format!("pcf.ims: {v:?} is not true or false")),
    }
}

/// The PolicyAuthorization features the setting adds to those the PCF supports.
pub(crate) fn offered() -> u64 {
    if get() {
        PA_FEATURE_IMS_SBI | PA_FEATURE_PROV_AF_SIGNAL_FLOW
    } else {
        0
    }
}

/// `features`, which both sides support, without ProvAFsignalFlow when IMS_SBI is not among
/// them: "The IMS_SBI feature shall be supported in order to support this feature".
pub(crate) fn consistent(features: u64) -> u64 {
    if features & PA_FEATURE_IMS_SBI == 0 {
        features & !PA_FEATURE_PROV_AF_SIGNAL_FLOW
    } else {
        features
    }
}

/// Whether the AF of `app` agreed on IMS_SBI.
pub(crate) fn agreed(app: &PcfApp) -> bool {
    app.pa_features & PA_FEATURE_IMS_SBI != 0
}

/// Make the signalling components of `asc` ready for PCC rules: only the flows they name
/// stay, a component without one goes, and the others have the media type of signalling.
/// Returns the numbers of the components that are left.
pub(crate) fn signalling_components(asc: &mut AscReqData) -> BTreeSet<u32> {
    let mut signalling = BTreeSet::new();
    asc.med_components.retain_mut(|component| {
        let subs = &mut component.med_sub_comps;
        if subs.is_empty() || subs.iter().any(|s| s.flow_usage != FlowUsage::Af) {
            return true;
        }
        // "When the "fNum" attribute is set to "0", the rest of attributes within the related
        // media component and media subcomponent shall not be used" (§4.2.6.7).
        subs.retain(|s: &MediaSubComponent| s.f_num != 0 && !s.f_descs.is_empty());
        if subs.is_empty() {
            return false;
        }
        component.med_type = MediaType::Control;
        signalling.insert(component.med_comp_n);
        true
    });
    signalling
}

/// Whether the media component `c` is for the AF's own signalling.
pub(crate) fn is_signalling(c: &Value) -> bool {
    c["medSubComps"].as_object().is_some_and(|subs| {
        !subs.is_empty() && subs.values().all(|s| s["flowUsage"] == "AF_SIGNALLING")
    })
}

/// The media component of `app` by which it is subscribed to the state of the signalling path.
pub(crate) fn path_component(app: &PcfApp) -> Option<u32> {
    let components = app.service_info.as_ref()?["medComponents"].as_object()?;
    let component = components.iter().find(|(_, c)| is_signalling(c));
    let (key, component) = component.filter(|_| agreed(app))?;
    crate::af_service_info::med_comp_n(key, component)
}

/// Whether the service information `info` still has to be negotiated.
pub(crate) fn preliminary(info: &Value) -> bool {
    info["servInfStatus"] == "PRELIMINARY"
}

/// The media components whose PCC rules follow from `patched`, the service information
/// `before` with `change` merged. None while it is preliminary: what is installed stays until
/// the next final information, which then counts as a whole.
///
/// "FINAL" need not be stated: §4.2.3.15 says "may" for it and "shall" for "PRELIMINARY". So
/// media components without a status are final, also after preliminary ones.
pub(crate) fn settle_status(before: &Value, patched: &mut Patched, change: &Value) {
    let media = change.get("medComponents").is_some();
    if media && change.get("servInfStatus").is_none() {
        if let Some(info) = patched.info.as_object_mut() {
            info.remove("servInfStatus");
        }
    }
    if preliminary(&patched.info) {
        patched.touched = Touched::These(BTreeSet::new());
    } else if preliminary(before) {
        patched.touched = Touched::All;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_setting_is_a_boolean_and_off_by_default_3866() {
        let root = |yaml: &str| serde_yaml::from_str::<serde_yaml::Value>(yaml).unwrap();
        for (yaml, want) in [
            ("{}", false),
            ("pcf: { policy: {} }", false),
            ("pcf: { ims: ~ }", false),
            ("pcf: { ims: false }", false),
            ("pcf: { ims: true }", true),
        ] {
            assert_eq!(from_config_root(&root(yaml)), Ok(want), "{yaml}");
        }
        for yaml in [
            "pcf: { ims: 1 }",
            "pcf: { ims: \"true\" }",
            "pcf: { ims: {} }",
        ] {
            let why = from_config_root(&root(yaml)).expect_err(yaml);
            assert!(why.contains("pcf.ims"), "{why}");
        }
    }

    #[test]
    fn signalling_flows_need_ims_sbi_3866() {
        let (ims, flows) = (PA_FEATURE_IMS_SBI, PA_FEATURE_PROV_AF_SIGNAL_FLOW);
        assert_eq!((ims, flows), (0x10, 0x40));
        assert_eq!(consistent(ims | flows | 1), ims | flows | 1);
        assert_eq!(consistent(ims), ims);
        assert_eq!(consistent(flows | 1), 1);
    }

    fn patched(before: &Value, change: Value) -> Patched {
        let mut p = crate::af_service_info::patch(before, &change, |_| true).unwrap();
        settle_status(before, &mut p, &change);
        p
    }

    #[test]
    fn what_a_patch_installs_depends_on_its_status_3866() {
        let media = json!({ "1": { "medCompN": 1, "medType": "AUDIO",
            "medSubComps": { "1": { "fNum": 1, "fDescs": ["a"] } } } });
        let (none, one) = (BTreeSet::new(), BTreeSet::from([1]));
        let (offer, answer) = (
            json!({ "servInfStatus": "PRELIMINARY", "medComponents": media }),
            json!({ "servInfStatus": "FINAL", "medComponents": media }),
        );
        let plain = json!({ "medComponents": media });
        for (before, change, touched, still_open) in [
            (&plain, offer.clone(), Touched::These(none.clone()), true),
            (&offer, answer.clone(), Touched::All, false),
            (&offer, plain.clone(), Touched::All, false),
            (
                &offer,
                json!({ "servInfStatus": "FINAL" }),
                Touched::All,
                false,
            ),
            (
                &offer,
                json!({ "servInfStatus": null }),
                Touched::All,
                false,
            ),
            (
                &offer,
                json!({ "resPrio": "PRIO_1" }),
                Touched::These(none.clone()),
                true,
            ),
            (&answer, plain.clone(), Touched::These(one.clone()), false),
            (&plain, plain.clone(), Touched::These(one), false),
            (
                &plain,
                json!({ "resPrio": "PRIO_1" }),
                Touched::These(none),
                false,
            ),
        ] {
            let p = patched(before, change.clone());
            assert_eq!(p.touched, touched, "{before} and {change}");
            assert_eq!(preliminary(&p.info), still_open, "{before} and {change}");
        }
    }
}
