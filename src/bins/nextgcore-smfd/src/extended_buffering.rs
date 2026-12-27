//! Extended buffering in the UPF of downlink data for a UE that cannot be paged for a while
//! (#3241, TS 23.502 §4.2.3.3 step 3c, TS 29.244 §5.2.4.2).
//!
//! The AMF says how long, the Estimated Maximum Wait time, if the transfer that asked for the
//! UE said that extended buffering is possible (`extBufSupport`). The time goes to the UPF in
//! a BAR. When it is over, or the UE is reachable before, the UPF is told to stop: it then
//! reports what it still holds, and the UE is paged again.

use crate::n4_build::SessionModificationParams;
use crate::ue_reachability::{upf_policy, UpfPolicy};
use std::time::Duration;

/// The one BAR of a session, and the downlink FAR that it is for.
const BAR_ID: u8 = 1;
const DL_FAR_ID: u32 = 2;

/// The Extended Buffering time is "larger or equal to the Estimated Maximum Wait time" (TS
/// 23.502 §4.2.3.3): by this, for the SMF to stop it before the UPF drops the packets.
const MARGIN: Duration = Duration::from_secs(10);

/// The `maxWaitingTime` of `body` (TS 29.518 Tables 6.1.6.2.30-1 and 6.1.6.2.32-1).
pub(crate) fn wait_in(body: Option<&serde_json::Value>) -> Option<Duration> {
    let secs = body?.get("maxWaitingTime")?.as_u64()?;
    (secs > 0).then(|| Duration::from_secs(secs))
}

/// The DL Buffering Duration of at least `time` (TS 29.244 Table 8.2.29.1).
fn duration_octet(time: Duration) -> u8 {
    const UNITS: [(u8, u64); 5] = [(0, 2), (1, 60), (2, 600), (3, 3600), (4, 36_000)];
    let secs = time.as_secs().max(1);
    let fitting = UNITS.iter().map(|(unit, of)| (unit, secs.div_ceil(*of)));
    let mut fitting = fitting.filter(|(_, value)| *value <= 0x1f);
    fitting.next().map_or(0x9f, |(unit, n)| unit << 5 | n as u8)
}

/// Whether the UPF of `sm_context_ref` takes a buffering time in a Session Modification
/// Request (DBDM), and the network policy lets it buffer.
pub(crate) async fn is_possible(sm_context_ref: &str) -> bool {
    if upf_policy() == UpfPolicy::Discard {
        return false;
    }
    let smf_seid = crate::smf_n4_seid_for(sm_context_ref);
    match crate::pfcp_path::client_for_session(smf_seid) {
        Some(client) => {
            let features = client.association().await.up_function_features;
            features.is_some_and(|f| f.dbdm)
        }
        None => false,
    }
}

/// Have the UPF buffer for `wait`, the caller holding the `dl_far_locks` entry.
pub(crate) async fn start(
    sm_context_ref: &str,
    (smf_seid, upf_seid): (u64, u64),
    wait: Duration,
) -> anyhow::Result<()> {
    let binding = crate::lookup_policy_binding(sm_context_ref);
    if binding.and_then(|b| b.bar_at) != Some(upf_seid) {
        // A BAR gets a time only when it is there (Table 7.5.2.6-1).
        let params = SessionModificationParams {
            create_bar: Some(BAR_ID),
            far_bars: vec![(DL_FAR_ID, BAR_ID)],
            ..Default::default()
        };
        crate::pfcp_modify_with(smf_seid, upf_seid, &params).await?;
        set_bar_at(sm_context_ref, Some(upf_seid));
    }
    let octet = duration_octet(wait.saturating_add(MARGIN));
    if let Err(e) = set_duration(smf_seid, upf_seid, octet).await {
        // It may have lost the BAR.
        set_bar_at(sm_context_ref, None);
        return Err(e);
    }
    log::info!("ref={sm_context_ref}: the UPF buffers downlink data for {wait:?}");
    Ok(())
}

fn set_bar_at(sm_context_ref: &str, upf_seid: Option<u64>) {
    if let Ok(ctx) = crate::smf_self().read() {
        if let Ok(mut bindings) = ctx.policy_bindings.write() {
            if let Some(binding) = bindings.get_mut(sm_context_ref) {
                binding.bar_at = upf_seid;
            }
        }
    }
}

/// End it, the caller holding the `dl_far_locks` entry.
pub(crate) async fn stop(smf_seid: u64, upf_seid: u64) -> anyhow::Result<()> {
    set_duration(smf_seid, upf_seid, 0).await
}

async fn set_duration(smf_seid: u64, upf_seid: u64, octet: u8) -> anyhow::Result<()> {
    let params = SessionModificationParams {
        far_bars: vec![(DL_FAR_ID, BAR_ID)],
        buffering_duration: Some((BAR_ID, octet)),
        ..Default::default()
    };
    crate::pfcp_modify_with(smf_seid, upf_seid, &params).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_duration_is_not_shorter_than_the_wait_3241() {
        for (secs, octet) in [
            (0, 0x01),
            (3, 0x02),
            (62, 0x1f),
            (63, 0x22),
            (31 * 60, 0x3f),
            (31 * 60 + 1, 0x44),
            (310 * 60 + 1, 0x66),
            (31 * 3600 + 1, 0x84),
            (u64::MAX, 0x9f),
        ] {
            let time = Duration::from_secs(secs);
            assert_eq!(duration_octet(time), octet, "{secs} s");
        }
    }

    #[test]
    fn a_wait_is_a_number_of_seconds_3241() {
        let wait =
            |v: serde_json::Value| wait_in(Some(&serde_json::json!({ "maxWaitingTime": v })));
        assert_eq!(wait(600.into()), Some(Duration::from_secs(600)));
        for other in [0.into(), (-1).into(), "600".into(), serde_json::Value::Null] {
            assert_eq!(wait(other), None);
        }
        assert_eq!(wait_in(None), None);
    }
}
