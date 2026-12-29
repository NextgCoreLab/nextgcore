//! MICO mode and extended DRX at the NGAP task (#3632): what a UE gets with its Registration
//! Accept, and the timers that run while it is idle.

use super::*;
use crate::power_saving::{self, Mico};

impl NgapServer {
    /// Set what the UE of `state` gets with the Registration Accept that is about to be sent.
    pub(super) fn negotiate_power_saving(&self, state: &mut UeNasContext, amf_ue_ngap_id: u64) {
        let is_emergency = state.is_emergency();
        let uses_emergency = is_emergency || self.has_emergency_session(amf_ue_ngap_id);
        let (settings, drx_settings, t3512, rat) = {
            let ctx = crate::context::amf_self();
            let ctx = ctx.read().unwrap_or_else(|e| e.into_inner());
            // The store does not have the UE in the meantime.
            let rat = ctx.rat_of_association(state.association_id());
            let drx = ctx.extended_drx.clone();
            (ctx.mico.clone(), drx, ctx.t3512_value, rat)
        };
        let ue = &mut state.amf_ue;
        ue.mico = power_saving::negotiate(ue, uses_emergency, &settings, t3512);
        if let Some(Mico {
            active_time, t3512, ..
        }) = ue.mico
        {
            log::info!(
                "UE {amf_ue_ngap_id}: MICO mode, active time {:?} s, T3512 {} s",
                active_time.map(|timer| timer.secs()),
                t3512.secs()
            );
        }
        // The coded values are those of NR. An emergency session does not hinder it (TS 24.501
        // §5.3.16), an emergency registration does.
        ue.extended_drx = None;
        if rat == crate::context::RatType::Nr && !is_emergency {
            ue.extended_drx = crate::extended_drx::negotiate(ue, &drx_settings);
        }
        if let Some(drx) = ue.extended_drx {
            log::info!(
                "UE {amf_ue_ngap_id}: extended DRX, cycle {:?}, Paging Time Window {:?}",
                drx.cycle(),
                drx.window()
            );
        }
    }

    /// The registered UE becomes idle. With an emergency session "the UE and AMF follow regular
    /// discontinuous reception" (TS 23.501 §5.31.7.2.1), until it has been connected without one.
    pub(super) fn pause_extended_drx(&self, amf_ue_ngap_id: u64) {
        let is_paused = self.has_emergency_session(amf_ue_ngap_id);
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            if let Some(drx) = &mut s.amf_ue.extended_drx {
                drx.is_paused = is_paused;
            }
        });
    }

    fn has_emergency_session(&self, amf_ue_ngap_id: u64) -> bool {
        self.emergency.emergency_context(amf_ue_ngap_id).is_some()
            || self.held_and_emergency_sessions(amf_ue_ngap_id).1 != 0
    }

    /// "When an emergency PDU session is successfully established after the MICO mode was
    /// enabled, the UE and the AMF shall locally disable MICO mode" until the next registration
    /// (TS 24.501 §5.3.6).
    pub(super) fn end_mico_with_emergency(&self, amf_ue_ngap_id: u64) {
        let in_use = |s: &mut UeNasContext| power_saving::in_use(&s.amf_ue).is_some();
        if self.ue_auth_state.with_mut(amf_ue_ngap_id, in_use) != Some(true)
            || !self.has_emergency_session(amf_ue_ngap_id)
        {
            return;
        }
        log::info!("UE {amf_ue_ngap_id}: an emergency session ends MICO mode");
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            if let Some(mico) = &mut s.amf_ue.mico {
                mico.is_over = true;
            }
        });
    }

    /// The registered UE became idle. Start the timers of MICO mode, if it is in use.
    pub(super) fn supervise_mico(&self, amf_ue_ngap_id: u64) -> bool {
        let started = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            let mico = power_saving::in_use(&s.amf_ue).filter(|_| s.registered)?;
            if let Some(active) = mico.active_time {
                s.reachability = Some(Reachability {
                    phase: ReachabilityPhase::ActiveTime,
                    deadline: Instant::now() + Duration::from_secs(active.secs()),
                });
                s.mobile_reachable_expired = false;
            }
            Some((mico, s.amf_ue.clone()))
        });
        let Some((mico, ue)) = started.flatten() else {
            return false;
        };
        crate::namf_server::fire_connectivity_state_report(&ue, false);
        if mico.active_time.is_none() {
            self.falls_asleep(amf_ue_ngap_id);
        }
        true
    }

    /// The UE cannot be paged from now on. It registers when its T3512 ends, which began when it
    /// became idle, as the active time did.
    pub(super) fn falls_asleep(&self, amf_ue_ngap_id: u64) {
        let ue = self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            let mico = s.amf_ue.mico?;
            let active = mico.active_time.map_or(0, |timer| timer.secs());
            let left = Duration::from_secs(mico.t3512.secs().saturating_sub(active));
            s.reachability = Some(Reachability {
                phase: ReachabilityPhase::Asleep,
                deadline: Instant::now() + left,
            });
            s.mobile_reachable_expired = true;
            Some(s.amf_ue.clone())
        });
        if let Some(ue) = ue.flatten() {
            log::info!("UE {amf_ue_ngap_id}: asleep in MICO mode, not paged until it is back");
            // TS 29.518 §5.3.1: it "enters CM IDLE in MICO mode".
            crate::namf_server::fire_reachability_change(&ue, "UNREACHABLE");
        }
    }

    /// The UE has not registered by T3512: it is deregistered when the implicit deregistration
    /// timer has passed too, and kept without that timer.
    pub(super) fn is_late(&self, amf_ue_ngap_id: u64) {
        let timer = self.timer_configs.get(AmfTimerId::ImplicitDeregistration);
        let timer = timer.filter(|config| config.enabled);
        log::info!("UE {amf_ue_ngap_id}: in MICO mode, late with its registration");
        self.ue_auth_state.with_mut(amf_ue_ngap_id, |s| {
            s.reachability = timer.map(|config| Reachability {
                phase: ReachabilityPhase::ImplicitDeregistration,
                deadline: Instant::now() + config.duration,
            });
        });
    }
}
