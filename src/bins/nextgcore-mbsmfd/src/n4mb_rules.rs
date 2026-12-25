//! The PDRs, FARs and QERs of an N4mb session (TS 29.244 §5.34.2): what an MB-UPF is
//! given when the session is established, and what a Session Modification changes.

use crate::n4mb::MediaSource;
use crate::service_info::MbsQosFlow;
use nextgcore_pfcp::mbs::{
    IpMulticastAddressing, LocalIngressTunnel, MbsMulticastParameters, MbsUnicastParameters,
};
use nextgcore_pfcp::message::SessionModificationRequest;
use nextgcore_pfcp::types::{
    ApplyAction, Bitrate, CreateFar, CreatePdr, CreateQer, DestinationInterface, GateStatus,
    OuterHeaderCreation, Pdi, RemoveFar, RemovePdr, RemoveQer, SourceInterface, UpdateFar,
    UpdateQer,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// A GTP-U tunnel by which an NG-RAN node or a UPF takes the media, at its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tunnel {
    pub addr: IpAddr,
    pub teid: u32,
}

/// What the MB-UPF does with the media it receives (TS 29.244 §5.34.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Media {
    Forward,
    /// The session is inactive until there is media: keep it, and report it.
    AwaitData,
    /// The session is inactive until its consumer activates it.
    Drop,
}

/// What an N4mb session is to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forwarding {
    pub media: Media,
    /// The QoS flows, each with the flow descriptions of its media component.
    pub flows: Vec<(MbsQosFlow, Vec<String>)>,
    /// Several NG-RAN nodes may share one (TS 23.247 §7.3.3 step 6a).
    pub tunnels: BTreeSet<Tunnel>,
}

/// What stays the same for the life of an N4mb session.
#[derive(Debug, Clone, Copy)]
pub struct Fixed {
    pub source: MediaSource,
    /// Whether N3mb and N19mb use multicast transport too.
    pub multicast_transport: bool,
    /// The ingress tunnel, unless the MB-UPF is still to assign it.
    pub ingress: Option<(IpAddr, u16)>,
}

/// The rules of one QoS flow. Its QER and its FAR have the QFI as their ID.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowRules {
    flow: MbsQosFlow,
    descriptions: Vec<String>,
    /// One PDR for each description, or a single one without a filter.
    pdr_ids: Vec<u16>,
}

/// The rules an MB-UPF has for a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    media: Media,
    flows: Vec<FlowRules>,
    /// The ID of each tunnel in every FAR (MBS Unicast Parameters ID).
    tunnels: BTreeMap<Tunnel, u16>,
}

/// Precedence of a PDR with an SDF filter, and of one that takes what is left.
pub const PRECEDENCE_FILTER: u32 = 100;
pub const PRECEDENCE_REST: u32 = 200;

/// The IDs from 1 on that are not in `used`. After the last one it is the last one
/// again: an MB-UPF refuses a session with so many rules.
fn free_ids(used: BTreeSet<u16>) -> impl Iterator<Item = u16> {
    (1..u16::MAX)
        .filter(move |id| !used.contains(id))
        .chain(std::iter::repeat(u16::MAX))
}

impl Rules {
    /// The rules for `wanted`. What `self` has already keeps its ID, and nothing gets the
    /// ID of something that `self` has and `wanted` has not.
    fn next(current: Option<&Self>, wanted: &Forwarding) -> Self {
        let had = |t: &Tunnel| current.and_then(|c| c.tunnels.get(t).copied());
        let used = current.iter().flat_map(|c| c.tunnels.values().copied());
        let mut free = free_ids(used.collect());
        let tunnels = wanted
            .tunnels
            .iter()
            .filter_map(|t| Some((*t, had(t).or_else(|| free.next())?)))
            .collect();

        let old: &[FlowRules] = current.map_or(&[], |c| &c.flows);
        let mut free = free_ids(old.iter().flat_map(|f| f.pdr_ids.clone()).collect());
        let flows = wanted
            .flows
            .iter()
            .map(|(flow, descriptions)| FlowRules {
                flow: *flow,
                descriptions: descriptions.clone(),
                pdr_ids: old
                    .iter()
                    .find(|o| o.flow.qfi == flow.qfi && o.descriptions == *descriptions)
                    .map(|o| o.pdr_ids.clone())
                    .unwrap_or_else(|| free.by_ref().take(descriptions.len().max(1)).collect()),
            })
            .collect();
        Self {
            media: wanted.media,
            flows,
            tunnels,
        }
    }

    /// The rules of a session that is to be established.
    pub fn new(wanted: &Forwarding) -> Self {
        Self::next(None, wanted)
    }

    /// The Create PDR, FAR and QER for each QoS flow (TS 29.244 §5.34.2.2).
    pub fn create(&self, fixed: &Fixed) -> (Vec<CreatePdr>, Vec<CreateFar>, Vec<CreateQer>) {
        let pdrs = self.flows.iter().flat_map(|f| f.create_pdrs(fixed));
        let fars = self.flows.iter().map(|f| self.create_far(f, fixed));
        let qers = self.flows.iter().map(FlowRules::create_qer);
        (pdrs.collect(), fars.collect(), qers.collect())
    }

    /// The rules for `wanted`, and the request that turns `self` into them. No request
    /// when the MB-UPF has no part in the change, such as one of the 5QI.
    pub fn change(
        &self,
        wanted: &Forwarding,
        fixed: &Fixed,
    ) -> (Option<SessionModificationRequest>, Self) {
        let next = Self::next(Some(self), wanted);
        let mut req = SessionModificationRequest::new();
        for old in &self.flows {
            if !next.flows.iter().any(|f| f.flow.qfi == old.flow.qfi) {
                req.remove_fars.push(RemoveFar::new(old.rule_id()));
                req.remove_qers.push(RemoveQer::new(old.rule_id()));
            }
            let kept = next.flows.iter().any(|f| f.pdr_ids == old.pdr_ids);
            if !kept {
                let gone = old.pdr_ids.iter().map(|id| RemovePdr::new(*id));
                req.remove_pdrs.extend(gone);
            }
        }
        let action = next.action(fixed);
        for new in &next.flows {
            let Some(old) = self.flows.iter().find(|f| f.flow.qfi == new.flow.qfi) else {
                req.create_pdrs.extend(new.create_pdrs(fixed));
                req.create_fars.push(next.create_far(new, fixed));
                req.create_qers.push(new.create_qer());
                continue;
            };
            if new.pdr_ids != old.pdr_ids {
                req.create_pdrs.extend(new.create_pdrs(fixed));
            }
            if new.flow.gbr != old.flow.gbr {
                req.update_qers.push(new.update_qer());
            }
            let mut far = UpdateFar::new(new.rule_id());
            far.apply_action = (action != self.action(fixed)).then_some(action);
            far.add_mbs_unicast = next.peers_not_in(self);
            far.remove_mbs_unicast = self.peers_not_in(&next).iter().map(|p| p.id).collect();
            if far != UpdateFar::new(new.rule_id()) {
                req.update_fars.push(far);
            }
        }
        (
            (req != SessionModificationRequest::new()).then_some(req),
            next,
        )
    }

    pub fn has_tunnel(&self, tunnel: &Tunnel) -> bool {
        self.tunnels.contains_key(tunnel)
    }

    fn action(&self, fixed: &Fixed) -> ApplyAction {
        match self.media {
            Media::Drop => ApplyAction::drop(),
            Media::AwaitData => ApplyAction {
                buff: true,
                nocp: true,
                ..Default::default()
            },
            // With unicast transport only, and no tunnel yet: DROP until there is one.
            Media::Forward if !fixed.multicast_transport && self.tunnels.is_empty() => {
                ApplyAction::drop()
            }
            Media::Forward => ApplyAction {
                fssm: fixed.multicast_transport,
                mbsu: !self.tunnels.is_empty(),
                ..Default::default()
            },
        }
    }

    fn create_far(&self, flow: &FlowRules, fixed: &Fixed) -> CreateFar {
        let mut far = CreateFar::new(flow.rule_id(), self.action(fixed));
        far.mbs_multicast = fixed.multicast_transport.then(|| MbsMulticastParameters {
            destination_interface: DestinationInterface::Access,
            outer_header_creation: OuterHeaderCreation::new_low_layer_ssm(),
        });
        far.mbs_unicast = self.peers().collect();
        far
    }

    fn peers(&self) -> impl Iterator<Item = MbsUnicastParameters> + '_ {
        self.tunnels
            .iter()
            .map(|(tunnel, id)| MbsUnicastParameters {
                id: *id,
                destination_interface: DestinationInterface::Access,
                outer_header_creation: match tunnel.addr {
                    IpAddr::V4(a) => OuterHeaderCreation::new_gtpu_ipv4(tunnel.teid, a.octets()),
                    IpAddr::V6(a) => OuterHeaderCreation::new_gtpu_ipv6(tunnel.teid, a.octets()),
                },
            })
    }

    fn peers_not_in(&self, other: &Self) -> Vec<MbsUnicastParameters> {
        let theirs: Vec<_> = other.peers().collect();
        self.peers().filter(|p| !theirs.contains(p)).collect()
    }
}

impl FlowRules {
    fn rule_id(&self) -> u32 {
        u32::from(self.flow.qfi)
    }

    fn create_pdrs(&self, fixed: &Fixed) -> Vec<CreatePdr> {
        let ingress = match fixed.ingress {
            Some((addr, port)) => LocalIngressTunnel::Assigned { addr, port },
            None => LocalIngressTunnel::Choose { ipv6: false },
        };
        let create = |(i, id): (usize, &u16)| {
            // N6mb and Nmb9 are the core side of the MB-UPF.
            let mut pdi = Pdi::new(SourceInterface::Core);
            let filter = self.descriptions.get(i);
            pdi.sdf_filter = filter.map(|f| sdf_filter(f));
            if fixed.source == MediaSource::Tunnel {
                pdi.local_ingress_tunnel = Some(ingress);
            }
            let precedence = match filter {
                Some(_) => PRECEDENCE_FILTER,
                None => PRECEDENCE_REST,
            };
            let mut pdr = CreatePdr::new(*id, precedence, pdi);
            if let MediaSource::Multicast(ssm) = fixed.source {
                pdr.ip_multicast = Some(IpMulticastAddressing {
                    group: ssm.group,
                    source: Some(ssm.source),
                });
            }
            pdr.far_id = Some(self.rule_id());
            pdr.qer_id = Some(self.rule_id());
            pdr
        };
        self.pdr_ids.iter().enumerate().map(create).collect()
    }

    fn create_qer(&self) -> CreateQer {
        let mut qer = CreateQer::new(self.rule_id(), GateStatus::both_open());
        if let Some(gbr) = self.flow.gbr {
            qer.maximum_bitrate = Some(Bitrate::new(0, gbr.maximum));
            qer.guaranteed_bitrate = Some(Bitrate::new(0, gbr.guaranteed));
        }
        qer.qfi = Some(self.flow.qfi);
        qer.insert_dl_mbs_qfi_sn = true;
        qer
    }

    /// The rates of the flow. An Update QER cannot take a rate away, so a flow that has
    /// none any more gets the highest there is, and none guaranteed.
    fn update_qer(&self) -> UpdateQer {
        let (maximum, guaranteed) = match self.flow.gbr {
            Some(gbr) => (gbr.maximum, gbr.guaranteed),
            None => (NO_LIMIT, 0),
        };
        let mut qer = UpdateQer::new(self.rule_id());
        qer.maximum_bitrate = Some(Bitrate::new(0, maximum));
        qer.guaranteed_bitrate = Some(Bitrate::new(0, guaranteed));
        qer
    }
}

/// The highest rate of an MBR IE, five octets of kbit/s, in bit/s.
const NO_LIMIT: u64 = 0xFF_FFFF_FFFF * 1000;

/// An SDF Filter with a Flow Description only (TS 29.244 §8.2.5).
fn sdf_filter(description: &str) -> Vec<u8> {
    let mut v = vec![0x01, 0x00];
    v.extend_from_slice(&(description.len() as u16).to_be_bytes());
    v.extend_from_slice(description.as_bytes());
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_info::GbrRates;

    const FIXED: Fixed = Fixed {
        source: MediaSource::Tunnel,
        multicast_transport: false,
        ingress: Some((IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 4000)),
    };

    fn wanted(flows: &[(u8, &[&str])], tunnels: &[u32]) -> Forwarding {
        let flow = |(qfi, filters): &(u8, &[&str])| {
            let descriptions = filters.iter().map(|f| f.to_string()).collect();
            (MbsQosFlow::non_gbr(*qfi, 9), descriptions)
        };
        let addr = IpAddr::from([10, 0, 0, 1]);
        Forwarding {
            media: Media::Forward,
            flows: flows.iter().map(flow).collect(),
            tunnels: tunnels.iter().map(|&teid| Tunnel { addr, teid }).collect(),
        }
    }

    /// The IDs of the PDRs and of the tunnels.
    fn ids(rules: &Rules) -> (Vec<Vec<u16>>, Vec<u16>) {
        let pdrs = rules.flows.iter().map(|f| f.pdr_ids.clone()).collect();
        (pdrs, rules.tunnels.values().copied().collect())
    }

    /// What stays keeps its ID, and what is new does not get one that is taken away in the
    /// same request.
    #[test]
    fn a_change_keeps_the_ids_and_takes_none_that_is_in_use() {
        let first = Rules::new(&wanted(&[(1, &["a", "b"]), (2, &[])], &[7, 8]));
        assert_eq!(ids(&first), (vec![vec![1, 2], vec![3]], vec![1, 2]));

        let (request, second) = first.change(&wanted(&[(2, &[]), (3, &["c"])], &[8, 9]), &FIXED);
        assert_eq!(ids(&second), (vec![vec![3], vec![4]], vec![2, 3]));
        let request = request.unwrap();
        assert_eq!(request.remove_pdrs, [1, 2].map(RemovePdr::new));
        assert_eq!(request.remove_fars, [RemoveFar::new(1)]);
        assert_eq!(request.remove_qers, [RemoveQer::new(1)]);
        assert_eq!(request.create_pdrs.len(), 1);
        assert_eq!(request.create_pdrs[0].pdr_id, 4);
        // The new FAR has all the tunnels, the one that stays gets the difference.
        let peers = |l: &[MbsUnicastParameters]| l.iter().map(|p| p.id).collect::<Vec<_>>();
        assert_eq!(peers(&request.create_fars[0].mbs_unicast), [2, 3]);
        let [far] = &request.update_fars[..] else {
            panic!("one Update FAR")
        };
        assert_eq!((far.far_id, far.apply_action), (2, None));
        assert_eq!(peers(&far.add_mbs_unicast), [3]);
        assert_eq!(far.remove_mbs_unicast, [1]);

        // An ID that nothing has any more is free again.
        let (_, third) = second.change(&wanted(&[(2, &[]), (3, &["c", "d"])], &[8, 9, 10]), &FIXED);
        assert_eq!(ids(&third), (vec![vec![3], vec![1, 2]], vec![2, 3, 1]));
        assert_eq!(
            third
                .change(&wanted(&[(2, &[]), (3, &["c", "d"])], &[8, 9, 10]), &FIXED)
                .0,
            None
        );
    }

    /// A flow that loses its rates is not limited by the old ones, and a 5QI is no matter
    /// of the MB-UPF.
    #[test]
    fn the_rates_of_a_flow_change_in_its_qer_only() {
        let mut with_rates = wanted(&[(1, &[])], &[]);
        with_rates.flows[0].0.gbr = Some(GbrRates {
            guaranteed: 1_000,
            maximum: 2_000,
            averaging_window: None,
        });
        let rules = Rules::new(&with_rates);
        let (request, _) = rules.change(&wanted(&[(1, &[])], &[]), &FIXED);
        let mut expected = SessionModificationRequest::new();
        let mut qer = UpdateQer::new(1);
        qer.maximum_bitrate = Some(Bitrate::new(0, NO_LIMIT));
        qer.guaranteed_bitrate = Some(Bitrate::new(0, 0));
        expected.update_qers.push(qer);
        assert_eq!(request, Some(expected));

        with_rates.flows[0].0.five_qi = 7;
        assert_eq!(rules.change(&with_rates, &FIXED).0, None);
    }
}
