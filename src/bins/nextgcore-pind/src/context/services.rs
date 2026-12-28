//! The services that an element offers (#3731; TS 23.542 §8.5.11).

use super::*;

/// The most services of one element.
pub const MAX_SERVICES: usize = 64;

/// A service of an element (Table 8.5.11.3.2-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementService {
    pub service_id: String,
    pub service_type: Option<String>,
    pub description: Option<String>,
    /// Until when (epoch seconds) it is available.
    pub valid_until: Option<u64>,
}

impl ElementService {
    fn is_available_at(&self, now: u64) -> bool {
        self.valid_until.is_none_or(|end| end > now)
    }
}

impl PinElement {
    /// The services whose time is not over.
    pub fn services_at(&self, now: u64) -> impl Iterator<Item = &ElementService> {
        self.services.iter().filter(move |s| s.is_available_at(now))
    }
}

/// What a PEMC tells about the services of an element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceChange {
    /// They are offered now. One with a known identifier takes the place of the old one.
    Register(Vec<ElementService>),
    /// The services with these identifiers are not offered any more.
    Deregister(Vec<String>),
}

impl PinContext {
    /// Change the services of an element, for the owner or a PEMC of its PIN. All of the
    /// change is made, or nothing.
    pub fn services_change(
        &self,
        pin_id: &str,
        element_id: &str,
        change: ServiceChange,
        caller: Option<&str>,
        now: u64,
    ) -> Result<PinElement, PinContextError> {
        let pins = self.pin_networks.read();
        let pins = pins.map_err(|_| PinContextError::NotFound)?;
        let elements = self.elements.write();
        let mut elements = elements.map_err(|_| PinContextError::NotFound)?;
        let pin = pins.get(pin_id).ok_or(PinContextError::NotFound)?;
        if !caller_is_owner_or_pemc(pin, caller.unwrap_or(""), &elements) {
            return Err(PinContextError::PemcRequiresOwner);
        }
        let element = elements.get_mut(element_id);
        let element = element
            .filter(|e| e.pin_id == pin_id)
            .ok_or(PinContextError::ElementNotFound)?;
        let mut services: Vec<_> = element.services_at(now).cloned().collect();
        match change {
            ServiceChange::Register(new) => {
                if !pin.active {
                    return Err(PinContextError::PinNotActive);
                }
                services.retain(|s| new.iter().all(|n| n.service_id != s.service_id));
                services.extend(new);
                if services.len() > MAX_SERVICES {
                    return Err(PinContextError::MaxServicesReached);
                }
            }
            ServiceChange::Deregister(gone) => {
                services.retain(|s| !gone.contains(&s.service_id));
            }
        }
        element.services = services;
        log::info!(
            "PIN Element {element_id} offers {} services now",
            element.services.len()
        );
        Ok(element.clone())
    }
}
