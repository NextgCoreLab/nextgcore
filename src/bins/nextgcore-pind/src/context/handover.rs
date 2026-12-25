//! Handing over the role of PEMC or PEGC on request (#3368; TS 23.542 §8.5.10.2.2,
//! §8.5.10.2.3). What the server does on its own when a holder is gone is `settle_roles`.

use super::*;

/// How many elements the server asks, one after the other, when none is proposed.
const MOST_ASKED: usize = 3;

/// A PIN configuration request (Table 8.5.10.3.2-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleChange {
    /// The element of the caller that makes the request.
    pub requester: String,
    /// `Pemc` or `Pegc`.
    pub role: PinElementRole,
    /// The element that has the role now.
    pub predecessor: String,
    pub successor: Option<String>,
    /// More elements that the requester wants to manage the PIN.
    pub additional_pemcs: Vec<String>,
}

/// An element that can take the role, with the address it is asked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub element_id: String,
    pub uri: Option<String>,
}

/// What a role change did.
#[derive(Debug, Clone)]
pub struct RoleChanged {
    pub pin: PersonalIotNetwork,
    pub additional_pemcs: Vec<String>,
    /// For the other members of the PIN.
    pub notice: PinNotice,
}

/// The capability by which an element says at its registration that it can take `role`.
fn capability(role: PinElementRole) -> &'static str {
    match role {
        PinElementRole::Pegc => "PEGC",
        _ => "PEMC",
    }
}

/// Whether `element` has `role`, or is a plain element that can take it.
fn can_take(element: &PinElement, role: PinElementRole) -> bool {
    let wanted = match role {
        PinElementRole::Pegc => PinElementType::Gateway,
        _ => PinElementType::ManagementEntity,
    };
    element.role == role
        || element.role == PinElementRole::Regular
            && (element.element_type == wanted
                || element
                    .capabilities
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(capability(role))))
}

fn holder(pin: &PersonalIotNetwork, role: PinElementRole) -> Option<&str> {
    match role {
        PinElementRole::Pegc => pin.default_pegc_id.as_deref(),
        _ => pin.primary_pemc_id.as_deref(),
    }
}

/// The elements to ask, in this order. A plain element is asked only when the request names
/// it: nobody gets a right over the PIN that its owner or a PEMC did not mean to give.
fn candidates(
    pin: &PersonalIotNetwork,
    elements: &HashMap<String, PinElement>,
    change: &RoleChange,
    caller: &str,
) -> Result<Vec<Candidate>, PinContextError> {
    if !caller_is_owner_or_pemc(pin, caller, elements) {
        return Err(PinContextError::PemcRequiresOwner);
    }
    let member = |id: &str| {
        let known = pin.member_ids.iter().any(|m| m == id);
        elements.get(id).filter(|_| known)
    };
    if member(&change.requester).is_none_or(|e| e.host_supi.as_deref() != Some(caller)) {
        return Err(PinContextError::PemcRequiresOwner);
    }
    if holder(pin, change.role) != Some(change.predecessor.as_str()) {
        return Err(PinContextError::NotInRole);
    }
    let candidate = |e: &PinElement| Candidate {
        element_id: e.element_id.clone(),
        uri: e.notification_uri.clone(),
    };
    let usable = |e: &&PinElement| {
        e.element_id != change.predecessor && e.is_available() && can_take(e, change.role)
    };
    let found: Vec<Candidate> = match &change.successor {
        Some(id) => member(id)
            .filter(usable)
            .map(candidate)
            .into_iter()
            .collect(),
        None => {
            let mut able: Vec<&PinElement> = pin
                .member_ids
                .iter()
                .filter_map(|id| elements.get(id))
                .filter(|e| e.role == change.role)
                .filter(usable)
                .collect();
            able.sort_by_key(|e| id_seq(&e.element_id));
            able.into_iter().take(MOST_ASKED).map(candidate).collect()
        }
    };
    if found.is_empty() {
        return Err(PinContextError::NoSuccessor);
    }
    Ok(found)
}

impl PinContext {
    /// Whom to ask for `change`, if `caller` may ask for it.
    pub fn role_candidates(
        &self,
        pin_id: &str,
        change: &RoleChange,
        caller: Option<&str>,
    ) -> Result<Vec<Candidate>, PinContextError> {
        let pins = self.pin_networks.read();
        let pins = pins.map_err(|_| PinContextError::NotFound)?;
        let elements = self.elements.read();
        let elements = elements.map_err(|_| PinContextError::NotFound)?;
        let pin = pins.get(pin_id).ok_or(PinContextError::NotFound)?;
        candidates(pin, &elements, change, caller.unwrap_or(""))
    }

    /// Give the role to `successor`, which accepted it. Everything is checked again: the PIN
    /// may have changed while the element was asked.
    pub fn role_hand_over(
        &self,
        pin_id: &str,
        change: &RoleChange,
        successor: &str,
        caller: Option<&str>,
    ) -> Result<RoleChanged, PinContextError> {
        let pins = self.pin_networks.write();
        let mut pins = pins.map_err(|_| PinContextError::NotFound)?;
        let elements = self.elements.write();
        let mut elements = elements.map_err(|_| PinContextError::NotFound)?;
        let pin = pins.get_mut(pin_id).ok_or(PinContextError::NotFound)?;
        let named = RoleChange {
            successor: Some(successor.to_string()),
            ..change.clone()
        };
        candidates(pin, &elements, &named, caller.unwrap_or(""))?;

        let holds = match change.role {
            PinElementRole::Pegc => &mut pin.default_pegc_id,
            _ => &mut pin.primary_pemc_id,
        };
        *holds = Some(successor.to_string());
        let mut additional = Vec::new();
        for id in &change.additional_pemcs {
            let able = elements
                .get(id)
                .is_some_and(|e| can_take(e, PinElementRole::Pemc));
            if able && id != successor && pin.member_ids.contains(id) && !additional.contains(id) {
                additional.push(id.clone());
            }
        }
        let owner = pin.owner_supi.clone();
        let now = now_epoch_secs();
        let additional_roles = additional
            .iter()
            .map(|id| (id.as_str(), PinElementRole::Pemc));
        for (id, role) in additional_roles.chain([(successor, change.role)]) {
            if let Some(element) = elements.get_mut(id) {
                // The server expects the heartbeats of a new PEMC from now on.
                if element.role != role {
                    element.last_heartbeat = now;
                }
                element.role = role;
            }
        }
        settle_roles(&mut pins, &mut elements, &owner);
        log::info!(
            "PIN {pin_id}: {successor} is the {} now, on request (was {})",
            capability(change.role),
            change.predecessor
        );

        let pin = pins.get(pin_id).ok_or(PinContextError::NotFound)?.clone();
        let new = elements.get(successor).ok_or(PinContextError::NotFound)?;
        let mut uris: Vec<String> = pin.notification_uri.iter().cloned().collect();
        let told = |id: &&String| *id != successor && **id != change.requester;
        for uri in pin
            .member_ids
            .iter()
            .filter(told)
            .filter_map(|id| elements.get(id)?.notification_uri.as_ref())
        {
            if !uris.contains(uri) {
                uris.push(uri.clone());
            }
        }
        let event = PinEvent::RoleChanged {
            role: change.role,
            element_id: successor.to_string(),
            address: new.pine_address.clone(),
            port: new.port,
        };
        Ok(RoleChanged {
            notice: PinNotice {
                pin_id: pin_id.to_string(),
                uris,
                event,
            },
            pin,
            additional_pemcs: additional,
        })
    }
}
