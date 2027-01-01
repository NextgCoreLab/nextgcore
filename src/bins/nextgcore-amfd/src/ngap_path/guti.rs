//! The two 5G-GUTIs of a UE: `current_guti`, which it certainly has, and `next_guti`, the
//! newest one it was sent. While they differ the UE may have either, and both are valid
//! (TS 24.501 §5.4.4.6 b), §5.5.1.3.8 a)).

use super::ue_context_store::ServedGuami;
use super::*;

impl UeNasContext {
    /// Whether the UE was sent a 5G-GUTI that it has neither acknowledged nor used.
    pub(super) fn guti_is_pending(&self) -> bool {
        let ue = &self.amf_ue;
        ue.next_guti.tmsi != 0 && ue.next_guti != ue.current_guti
    }

    /// Whether a page can name the UE. One that another AMF handed over cannot be paged before
    /// it was sent a 5G-GUTI of this AMF: it has the one of the other AMF, whose 5G-S-TMSI is
    /// not known here.
    pub(crate) fn has_paging_identity(&self) -> bool {
        self.from_amf != peer_handover::FromAmf::Arrived || self.amf_ue.paging_guti().tmsi != 0
    }

    /// Whether a Configuration Update Command has to tell the UE something.
    pub(super) fn has_update_owed(&self) -> bool {
        self.guti_reallocation_owed
            || self.service_area_owed
            || self.amf_ue.sms.owed.is_some()
            || self.slice_groups_owed.is_some()
            || self.slice_change.owed.is_some()
    }

    /// Whether `guti` is one of the valid ones.
    pub(super) fn has_guti(&self, guti: &Guti5gs) -> bool {
        self.amf_ue.current_guti == *guti
            || (self.guti_is_pending() && self.amf_ue.next_guti == *guti)
    }

    /// The registered UE, when the 5G-S-TMSI (AMF Set ID, AMF Pointer, 5G-TMSI) belongs to
    /// one of the valid ones.
    pub(super) fn is_registered_with(&self, s_tmsi: (u16, u8, u32)) -> bool {
        let of = |guti: &Guti5gs| (guti.amf_set_id, guti.amf_pointer, guti.tmsi) == s_tmsi;
        self.registered
            && !self.is_provisional()
            && (of(&self.amf_ue.current_guti)
                || (self.guti_is_pending() && of(&self.amf_ue.next_guti)))
    }

    /// The UE has the new 5G-GUTI: only that one is valid now.
    pub(super) fn guti_is_accepted(&mut self) {
        if self.guti_is_pending() {
            self.amf_ue.current_guti = self.amf_ue.next_guti.clone();
        }
        self.amf_ue.current_m_tmsi = Some(self.amf_ue.current_guti.tmsi);
    }

    /// A message that is verified to be the UE's had the 5G-TMSI `tmsi`.
    pub(super) fn guti_was_used(&mut self, tmsi: u32) {
        if self.guti_is_pending() && self.amf_ue.next_guti.tmsi == tmsi {
            self.guti_is_accepted();
        }
    }

    /// A message had the 5G-TMSI `tmsi` in clear, and is not verified yet.
    pub(super) fn note_guti_in_clear(&mut self, tmsi: u32) {
        if self.guti_is_pending() && self.amf_ue.next_guti.tmsi == tmsi {
            self.pending_guti_in_clear = true;
        }
    }

    /// The registration ends without a REGISTRATION COMPLETE: both 5G-GUTIs stay valid. Not
    /// the old one when the UE had none, or one that another AMF assigned
    /// (TS 24.501 §5.5.1.2.8 a) and c), §5.5.1.3.8 a) and c)).
    pub(super) fn registration_is_not_acknowledged(&mut self) {
        self.registered = true;
        let ue = &self.amf_ue;
        if ue.current_guti.tmsi == 0 || guami_of(&ue.current_guti) != guami_of(&ue.next_guti) {
            self.guti_is_accepted();
        }
    }

    /// Have a new 5G-GUTI ready to be sent, of a GUAMI in `served` (TS 33.501 §6.12.3). One
    /// that is pending already goes again, unless it was sent in clear.
    pub(super) fn prepare_new_guti(&mut self, served: &[ServedGuami]) {
        self.guti_reallocation_owed = false;
        let in_clear = std::mem::take(&mut self.pending_guti_in_clear);
        let ours = |guti: &Guti5gs| served.is_empty() || served.contains(&guami_of(guti));
        if self.guti_is_pending() && !in_clear && ours(&self.amf_ue.next_guti) {
            return;
        }
        let ue = &mut self.amf_ue;
        ue.next_guti = ue.current_guti.clone();
        ue.generate_new_guti();
        // TS 23.501 §5.21.2.3: not of the GUAMI of a failed AMF the UE was taken over from.
        if !ours(&ue.next_guti) {
            if let Some((plmn, region, set, pointer)) = served.first().cloned() {
                ue.next_guti.plmn_id = plmn;
                ue.next_guti.amf_region_id = region;
                ue.next_guti.amf_set_id = set;
                ue.next_guti.amf_pointer = pointer;
            }
        }
    }
}

impl NgapServer {
    /// A REGISTRATION REQUEST that may still be refused named `guti`. It is noted for the UE
    /// that is waited for to take it, and for a copy of its record.
    pub(super) fn guti_was_named_in_clear(&self, guti: &Guti5gs) {
        let named = self
            .ue_auth_state
            .read_matching(|s| (s.guti_is_pending() && s.amf_ue.next_guti == *guti).then_some(()));
        for (id, ()) in named {
            self.ue_auth_state
                .with_mut(id, |s| s.note_guti_in_clear(guti.tmsi));
        }
    }

    /// A UE in CM-IDLE that was `found` sent a message with the 5G-TMSI `tmsi`, which is not
    /// verified yet.
    pub(super) fn guti_was_sent_in_clear(
        &self,
        found: &Option<(u64, UeNasContext)>,
        tmsi: Option<u32>,
    ) {
        if let (Some((id, _)), Some(tmsi)) = (found, tmsi) {
            self.ue_auth_state
                .with_mut(*id, |s| s.note_guti_in_clear(tmsi));
        }
    }
}

fn guami_of(guti: &Guti5gs) -> ServedGuami {
    (
        guti.plmn_id.clone(),
        guti.amf_region_id,
        guti.amf_set_id,
        guti.amf_pointer,
    )
}
