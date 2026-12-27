//! Another gateway for one element, on request of a PEMC (#3137; TS 23.542 §8.9.2.1.4).

use super::*;

/// What a PIN configuration service continuity update request changes (Table 8.9.3.6-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayChange {
    /// The PEMC that makes the request.
    pub requester: String,
    /// The element whose session goes through another gateway.
    pub element: String,
    pub source: String,
    pub target: String,
}

/// Whether `id` is a gateway that elements of `pin` can use now. The default one can be in
/// another PIN of the owner (#3134).
pub(super) fn serves(
    pin: &PersonalIotNetwork,
    elements: &HashMap<String, PinElement>,
    id: &str,
) -> bool {
    let of_pin =
        pin.member_ids.iter().any(|m| m == id) || pin.default_pegc_id.as_deref() == Some(id);
    of_pin
        && elements
            .get(id)
            .is_some_and(|e| e.role == PinElementRole::Pegc && e.is_available())
}

impl PinContext {
    /// Give the element the target as its gateway, if `caller` is the UE of the PEMC that asks.
    /// It keeps that one while it serves the PIN, whoever is the default PEGC.
    pub fn gateway_change(
        &self,
        pin_id: &str,
        change: &GatewayChange,
        caller: Option<&str>,
    ) -> Result<(), PinContextError> {
        let pins = self.pin_networks.read();
        let pins = pins.map_err(|_| PinContextError::NotFound)?;
        let elements = self.elements.write();
        let mut elements = elements.map_err(|_| PinContextError::NotFound)?;
        let pin = pins.get(pin_id).ok_or(PinContextError::NotFound)?;
        let member = |id: &str| {
            let known = pin.member_ids.iter().any(|m| m == id);
            elements.get(id).filter(|_| known)
        };
        let is_pemc_of_caller = |e: &PinElement| {
            e.role == PinElementRole::Pemc && caller.is_some() && e.host_supi.as_deref() == caller
        };
        if !member(&change.requester).is_some_and(is_pemc_of_caller) {
            return Err(PinContextError::PemcRequired);
        }
        if !pin.active {
            return Err(PinContextError::PinNotActive);
        }
        let element = member(&change.element).ok_or(PinContextError::ElementNotFound)?;
        let target = &change.target;
        if *target == change.source || *target == change.element || !serves(pin, &elements, target)
        {
            return Err(PinContextError::NoTargetGateway);
        }
        // The source may be gone already, and another session of the element may have moved it.
        let now = element.gateway_id.as_ref();
        if now != Some(&change.source)
            && now != Some(target)
            && serves(pin, &elements, &change.source)
        {
            return Err(PinContextError::NotItsGateway);
        }
        let element = elements.get_mut(&change.element);
        let element = element.ok_or(PinContextError::ElementNotFound)?;
        element.gateway_id = Some(target.clone());
        element.given_gateway = Some(target.clone());
        log::info!(
            "PIN {pin_id}: {} goes through the gateway {target} now, on request of a PEMC",
            change.element
        );
        Ok(())
    }

    /// Tests: set the UE of an element, or say that none is known.
    #[cfg(test)]
    pub(crate) fn set_host_for_test(&self, id: &str, host: Option<&str>) {
        let mut elements = self.elements.write().unwrap();
        elements.get_mut(id).unwrap().host_supi = host.map(str::to_string);
    }
}
