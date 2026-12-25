//! The update of an element's registration (#3372; TS 23.542 §8.4.2.2.7).

use super::*;

/// What a PINE update registration request changes (Table 8.4.2.3.6-1). `None` leaves a
/// member as it is, and `Some(None)` removes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElementChange {
    pub pine_address: Option<String>,
    pub port: Option<u16>,
    pub mac_address: Option<Option<String>>,
    pub vendor_name: Option<Option<String>>,
    pub device_description: Option<Option<String>>,
    pub capabilities: Option<Vec<String>>,
    pub notification_uri: Option<Option<String>>,
}

impl PinContext {
    /// Change the registration of an element, for the element itself, the owner of its PIN or
    /// a PEMC. Its identifiers and its role stay.
    pub fn element_update(
        &self,
        pin_id: &str,
        element_id: &str,
        change: ElementChange,
        caller: Option<&str>,
    ) -> Result<PinElement, PinContextError> {
        let pins = self
            .pin_networks
            .read()
            .map_err(|_| PinContextError::NotFound)?;
        let mut elements = self
            .elements
            .write()
            .map_err(|_| PinContextError::NotFound)?;
        authorize_element_caller(&pins, &elements, Some(pin_id), element_id, caller)?;
        let element = elements
            .get_mut(element_id)
            .ok_or(PinContextError::NotFound)?;
        if let Some(address) = change.pine_address {
            element.pine_address = Some(address);
        }
        if let Some(port) = change.port {
            element.port = Some(port);
        }
        if let Some(capabilities) = change.capabilities {
            element.capabilities = capabilities;
        }
        for (member, new) in [
            (&mut element.mac_address, change.mac_address),
            (&mut element.vendor_name, change.vendor_name),
            (&mut element.device_description, change.device_description),
            (&mut element.notification_uri, change.notification_uri),
        ] {
            if let Some(new) = new {
                *member = new;
            }
        }
        log::info!("PIN Element updated: {element_id}");
        Ok(element.clone())
    }
}
